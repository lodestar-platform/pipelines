#!/usr/bin/env bash
# push-chart.sh — push the packaged chart to the OCI registry, again when the registry is late.
#
# GHCR can answer "not found" when helm tags the manifest it has just accepted. A new run packages a new
# digest and meets the same delay, so the same package is pushed again here, at most 4 attempts. A refusal of
# permission is not retried. Every attempt's helm output goes to stderr; stdout is only the pushed digest.
# The library's retry is not used: it is for reads (S53), and it only doubles its delay.
#
# Credentials come only from HELM_REGISTRY_CONFIG (helm registry login): the repository may not hold any.
#
# Env: PROJECT_ROOT (default: the current folder; PACKAGE counts from it), PUSH_CHART_GUIDE (where the errors point;
# default "wiki/releasing.md, The chart"), PUSH_CHART_WAIT_SECONDS (the three waits between attempts, in seconds; default "10 30 60");
# HELM_REGISTRY_CONFIG (read by helm).
#
# Usage: scripts/release/push-chart.sh PACKAGE OCI_REPOSITORY
#        scripts/release/push-chart.sh -h|--help
# Exit codes: 0 pushed; 1 the registry refused or did not accept the push, or helm reported no valid digest;
# 2 wrong arguments or waits, or a PROJECT_ROOT that is no folder; 127 helm is missing.
set -Eeuo pipefail
usage='usage: push-chart.sh PACKAGE OCI_REPOSITORY'
case "${1:-}" in -h | --help)
  sed -n '2,/^# 2 wrong/p' "$0"; exit 0
  ;;
esac

own="$(CDPATH='' cd -- "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck source=scripts/lib/common.sh
source "${own}/scripts/lib/common.sh"
trap 'lib_err_trap "push-chart" "${LINENO}" "${BASH_COMMAND}" "$?"' ERR

[[ $# -eq 2 ]] || {
  fail "${usage}"; exit 2
}
read -r -a waits <<<"${PUSH_CHART_WAIT_SECONDS:-10 30 60}"
[[ "${waits[*]}" =~ ^[0-9]+\ [0-9]+\ [0-9]+$ ]] || {
  fail "PUSH_CHART_WAIT_SECONDS needs three whole numbers, got '${PUSH_CHART_WAIT_SECONDS}'"; exit 2
}
PROJECT_ROOT="${PROJECT_ROOT:-.}"
if [[ ! -d "${PROJECT_ROOT}" ]]; then
  echo "push-chart: PROJECT_ROOT is not a folder: ${PROJECT_ROOT}" >&2
  exit 2
fi
export PATH="${own}/.tools/bin:${PATH}"
[[ "$1" != -* && "$2" =~ ^oci://[A-Za-z0-9][A-Za-z0-9._:/-]*$ ]] || {
  fail "${usage}: PACKAGE is a file, OCI_REPOSITORY oci://<host>/<path> without credentials"; exit 2
}
CDPATH='' cd -- "${PROJECT_ROOT}"
guide="${PUSH_CHART_GUIDE:-wiki/releasing.md, The chart}"
need_tool helm

attempts=$((${#waits[@]} + 1))
for ((i = 1; i <= attempts; i++)); do
  rc=0
  out="$(helm push "$1" "$2" 2>&1)" || rc=$?
  printf '%s\n' "${out}" >&2
  ((rc != 0)) || break
  if grep -qiE 'denied|unauthorized|forbidden' <<<"${out}"; then
    fail "helm push failed: if the chart package exists without write access for this repository, grant it in the package settings, then re-run the failed jobs (${guide})"
    exit 1
  fi
  if ((i == attempts)); then
    fail "helm push failed: the registry did not accept the push after ${attempts} attempts (${out##*$'\n'}); re-run the failed jobs (${guide})"
    exit 1
  fi
  warn_line "helm push attempt ${i}/${attempts} failed; pushing the same package again in ${waits[i - 1]}s"
  sleep "${waits[i - 1]}"
done

digest="$(sed -n 's/^Digest: //p' <<<"${out}")"
if [[ ! "${digest}" =~ ^sha256:[0-9a-f]{64}$ ]]; then
  fail "helm push reported no valid digest: ${digest}"
  exit 1
fi
printf '%s\n' "${digest}"
