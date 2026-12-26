#!/usr/bin/env bash
# rules-test.sh — check the chart's alert and recording rules with the pinned promtool, offline.
#
# Renders the chart with the rules on in both monitoring flavours (prometheus-operator: the
# PrometheusRule; gmp: the Rules and the ClusterRules), extracts every spec.groups into one Prometheus
# rule file per flavour and runs `promtool check rules` on it. Then runs `promtool test rules` on each
# unit-test file in <chart>/tests/rules (*.test.yaml, whose rule_files is `rules.yaml`) once per
# flavour, against that flavour's file, and those in <chart>/tests/rules/<flavour> against that
# flavour's alone (a series layout only one flavour sees). The render is release `svc` in namespace `app`, which the
# test files' series use, with the certificate alerts (off by default) on.
#
# Usage: rules-test.sh [-h|--help]. Needs helm, promtool and yq (make tools; the pinned ones come first on PATH).
# The project is PROJECT_ROOT (default: the current folder). Env: CHART, the chart's folder (default charts/app;
# relative to PROJECT_ROOT).
# Exit codes: 0 both flavours pass; 1 no chart folder, a render failed, holds no rule group, or there is no unit test
# file; promtool's own status when it fails; 2 an argument or a PROJECT_ROOT that is no folder; 127 a tool is missing.
# RULES_TEST_RELEASE and RULES_TEST_NAMESPACE (default svc, app): the render that the test files' series use.
# CHART_RULE_FLAVOURS: the flavours to check (default: prometheus-operator gmp). CHART_SWITCHES=false: no --set flag.
# CHART_RULES_SET and CHART_GMP_SET: the helm --set flags (k=v,k=v) that turn the rules on and choose the gmp flavour
# (defaults: the template chart's; empty: none).
set -Eeuo pipefail

own="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck source=/dev/null
source "${own}/scripts/lib/common.sh"
# shellcheck source=/dev/null
source "${own}/scripts/lib/chart.sh"
trap 'lib_err_trap "rules-test" "${LINENO}" "${BASH_COMMAND}" "$?"' ERR

case "${1:-}" in
  "") ;;
  -h | --help)
    sed -n '2,/^set -/p' "${BASH_SOURCE[0]}" | sed -e '/^set -/d' -e 's/^# \{0,1\}//'; exit 0
    ;;
  *)
    fail "unknown argument: $1; run rules-test.sh --help"; exit 2
    ;;
esac

PROJECT_ROOT="${PROJECT_ROOT:-.}"
if [[ ! -d "${PROJECT_ROOT}" ]]; then
  echo "rules-test: PROJECT_ROOT is not a folder: ${PROJECT_ROOT}" >&2
  exit 2
fi
PROJECT_ROOT="$(CDPATH='' cd -- "${PROJECT_ROOT}" && pwd)"
# in_project PATH: a setting's path; a relative one is below PROJECT_ROOT.
in_project() { [[ "$1" == /* ]] && printf '%s\n' "$1" || printf '%s\n' "${PROJECT_ROOT}/$1"; }
CHART="$(in_project "${CHART:-charts/app}")"
export PATH="${own}/.tools/bin:${PATH}"
WORK="$(mktemp -d)"
exit_hook_add rm -rf "${WORK}"

need_tool helm promtool yq
[[ -d "${CHART}" ]] || die "rules-test: no chart folder ${CHART}"
link="$(chart::link_out "${CHART}")"
[[ -z "${link}" ]] || die "rules-test: a link leads out of the chart, or its Chart.yaml is a link, and Helm would read what it leads to: ${link#"${PROJECT_ROOT}"/}"
shopt -s nullglob
tests=("${CHART}"/tests/rules/*.test.yaml)
((${#tests[@]})) || die "rules-test: no rule unit tests in ${CHART}/tests/rules"

# extract FLAVOUR KINDS HELM-ARGS...: render, keep the spec.groups of the KINDS (a yq condition on .kind).
extract() {
  local flavour="$1" kinds="$2" dir="${WORK}/$1"
  shift 2
  mkdir -p "${dir}"
  # ci/identity.yaml, when there: the host and the runbook link values.yaml does not hold.
  helm template "${RULES_TEST_RELEASE:-svc}" "${CHART}" -n "${RULES_TEST_NAMESPACE:-app}" ${identity[@]+"${identity[@]}"} \
    ${rules_set[@]+"${rules_set[@]}"} "$@" >"${dir}/render.yaml" ||
    die "rules-test: ${flavour}: the render failed"
  yq ea "[select(${kinds}) | .spec.groups[]] | {\"groups\": .}" "${dir}/render.yaml" >"${dir}/rules.yaml"
  [[ "$(yq '.groups | length' "${dir}/rules.yaml")" -gt 0 ]] || die "rules-test: ${flavour}: the render holds no rule group"
  echo "== ${flavour}: promtool check rules"
  promtool check rules "${dir}/rules.yaml"
  local own=("${CHART}/tests/rules/${flavour}"/*.test.yaml)
  cp "${tests[@]}" "${own[@]}" "${dir}/"
  echo "== ${flavour}: promtool test rules"
  (cd "${dir}" && promtool test rules ./*.test.yaml)
  count=$((count + ${#tests[@]} + ${#own[@]}))
}

identity=()
[[ ! -e "${CHART}/ci/identity.yaml" ]] || identity=(-f "${CHART}/ci/identity.yaml")
rules_set=() gmp_set=()
value="${CHART_RULES_SET-monitoring.prometheusRule=true,monitoring.alerts.certificateExpiry.enabled=true}"
[[ -z "${value}" ]] || rules_set=(--set "${value}")
value="${CHART_GMP_SET-monitoring.flavour=gmp,monitoring.gmp.clusterRules.enabled=true}"
[[ -z "${value}" ]] || gmp_set=(--set "${value}")

if [[ "${CHART_SWITCHES:-true}" == false ]]; then
  rules_set=() gmp_set=()
fi
read -r -a flavours <<<"${CHART_RULE_FLAVOURS-prometheus-operator gmp}"
((${#flavours[@]})) || die "rules-test: CHART_RULE_FLAVOURS names no flavour"
count=0
for flavour in "${flavours[@]}"; do
  case "${flavour}" in
    prometheus-operator) extract "${flavour}" '.kind == "PrometheusRule"' ;;
    gmp) extract "${flavour}" '.kind == "Rules" or .kind == "ClusterRules" or .kind == "GlobalRules"' ${gmp_set[@]+"${gmp_set[@]}"} ;;
    *) die "rules-test: unknown flavour ${flavour}" ;;
  esac
done
named="both flavours"
((${#flavours[@]} > 1)) || named="${flavours[0]}"
echo "rules-test: the rules of ${named} pass promtool check and ${count} unit-test file runs"
