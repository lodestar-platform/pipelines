#!/usr/bin/env bash
# chart-values.sh — lint and render the project's chart with every values file it has.
#
# Each <chart>/values.*.yaml renders with its own file alone; each <chart>/ci/*-values.yaml renders on top of
# <chart>/ci/identity.yaml (the placeholder host and repository). One line per file goes to GITHUB_STEP_SUMMARY.
#
# Usage: chart-values.sh [-h|--help]
# Env: PROJECT_ROOT (default: the current folder), CHART (default charts/app, relative to PROJECT_ROOT),
#      DEPLOY_RELEASE (default: the name in project.yaml), GITHUB_STEP_SUMMARY (optional).
# Exit codes: 0 every file lints and renders; 1 no chart folder, no values file or no ci/identity.yaml, a link that
# leads out of the chart; 2 an argument, a PROJECT_ROOT that is no folder or an unreadable project.yaml; 127 helm is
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
identity="${CHART}/ci/identity.yaml"
[[ -f "${identity}" ]] || die "chart-values: no ${identity#"${PROJECT_ROOT}"/}"
# shellcheck disable=SC2034 # read by lib_default_release
LIB_REPO_ROOT="${PROJECT_ROOT}"
lib_default_release
: "${DEPLOY_RELEASE?set by lib_default_release}"

shopt -s nullglob
environments=("${CHART}"/values.*.yaml)
files=(${environments[@]+"${environments[@]}"} "${CHART}"/ci/*-values.yaml)
((${#files[@]})) || die "chart-values: no values file in ${CHART#"${PROJECT_ROOT}"/}"
work="$(mktemp -d)"
exit_hook_add rm -rf "${work}"
helm version --short
helm lint "${CHART}" -f "${identity}"
for f in "${files[@]}"; do
  name="$(basename "${f}" .yaml)"
  echo "== ${name}"
  values=(-f "${f}")
  [[ "${f}" != "${CHART}"/ci/* ]] || values=(-f "${identity}" -f "${f}")
  helm lint "${CHART}" "${values[@]}"
  helm template "${DEPLOY_RELEASE}" "${CHART}" "${values[@]}" >"${work}/rendered.yaml"
  echo "- \`${name}\`: lint and template ok ($(wc -l <"${work}/rendered.yaml") lines)" >>"${GITHUB_STEP_SUMMARY:-/dev/null}"
done
