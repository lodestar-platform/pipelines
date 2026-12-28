#!/usr/bin/env bash
# chart-values.sh — lint and render the project's chart with every values file it has.
#
# Each <chart>/values.*.yaml renders with its own file alone; each <chart>/ci/*-values.yaml renders on top of
# <chart>/ci/identity.yaml (the placeholder host and repository) when the chart has one. The default values render
# too. One line per render goes to GITHUB_STEP_SUMMARY.
#
# Usage: chart-values.sh [-h|--help]
# Env: PROJECT_ROOT (default: the current folder), CHART (default charts/app, relative to PROJECT_ROOT),
#      DEPLOY_RELEASE (default: the name in project.yaml), GITHUB_STEP_SUMMARY (optional),
#      CHART_EVERY_VALUES (true: every <chart>/ci/*.yaml is a values file, not only *-values.yaml).
# Exit codes: 0 every file lints and renders; 1 no chart folder, a link that leads out of the chart; 2 an argument, a PROJECT_ROOT that is no folder or an unreadable project.yaml; 127 helm is
# missing; otherwise helm's own status.
set -Eeuo pipefail

own="$(CDPATH='' cd -- "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck source=/dev/null
source "${own}/scripts/lib/common.sh"
# shellcheck source=/dev/null
source "${own}/scripts/lib/chart.sh"
trap 'lib_err_trap "chart-values" "${LINENO}" "${BASH_COMMAND}" "$?"' ERR

case "${1:-}" in
  "") ;;
  -h | --help)
    sed -n '2,/^set -/p' "${BASH_SOURCE[0]}" | sed -e '/^set -/d' -e 's/^# \{0,1\}//'; exit 0
    ;;
  *)
    fail "unknown argument: $1; run chart-values.sh --help"; exit 2
    ;;
esac
PROJECT_ROOT="${PROJECT_ROOT:-.}"
if [[ ! -d "${PROJECT_ROOT}" ]]; then
  echo "chart-values: PROJECT_ROOT is not a folder: ${PROJECT_ROOT}" >&2
  exit 2
fi
PROJECT_ROOT="$(CDPATH='' cd -- "${PROJECT_ROOT}" && pwd)"
CHART="${CHART:-charts/app}"
[[ "${CHART}" == /* ]] || CHART="${PROJECT_ROOT}/${CHART}"
export PATH="${own}/.tools/bin:${PATH}"
need_tool helm
[[ -d "${CHART}" ]] || die "chart-values: no chart folder ${CHART}"
link="$(chart::link_out "${CHART}")"
[[ -z "${link}" ]] || die "chart-values: a link leads out of the chart, or its Chart.yaml is a link, and Helm would read what it leads to: ${link#"${PROJECT_ROOT}"/}"
identity=()
[[ ! -f "${CHART}/ci/identity.yaml" ]] || identity=(-f "${CHART}/ci/identity.yaml")
# shellcheck disable=SC2034 # read by lib_default_release
LIB_REPO_ROOT="${PROJECT_ROOT}"
lib_default_release
: "${DEPLOY_RELEASE?set by lib_default_release}"

shopt -s nullglob
files=("${CHART}"/values.*.yaml "${CHART}"/ci/*-values.yaml)
if [[ "${CHART_EVERY_VALUES:-false}" == true ]]; then
  files=("${CHART}"/values.*.yaml)
  for f in "${CHART}"/ci/*.yaml; do [[ "${f##*/}" == identity.yaml ]] || files+=("${f}"); done
fi
work="$(mktemp -d)"
exit_hook_add rm -rf "${work}"
# render NAME HELM-VALUES...: lint and template.
render() {
  local name="$1"
  shift
  echo "== ${name}"
  helm lint "${CHART}" "$@"
  helm template "${DEPLOY_RELEASE}" "${CHART}" "$@" >"${work}/rendered.yaml"
  echo "- \`${name}\`: lint and template ok ($(wc -l <"${work}/rendered.yaml") lines)" >>"${GITHUB_STEP_SUMMARY:-/dev/null}"
}
helm version --short
render "default values" ${identity[@]+"${identity[@]}"}
for f in ${files[@]+"${files[@]}"}; do
  values=(-f "${f}")
  [[ "${f}" != "${CHART}"/ci/* ]] || values=(${identity[@]+"${identity[@]}"} -f "${f}")
  render "$(basename "${f}" .yaml)" "${values[@]}"
done
