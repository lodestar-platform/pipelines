#!/usr/bin/env bash
# lighthouse-collect.sh — run `lhci collect`, again only when Lighthouse lost the trace of the page load.
#
#   scripts/ci/lighthouse-collect.sh [CONFIG]    CONFIG defaults to lighthouserc.json
#   scripts/ci/lighthouse-collect.sh -h | --help print the usage
#
# PROJECT_ROOT (default: the current folder) is the frontend folder; CHROME_PATH is passed on to lhci.
# NO_NAVSTART is a fault of Lighthouse, not a finding about the page: at most two more tries, each after .lighthouseci
# is removed, so no report of a failed try counts. Every other failure ends at once.
# Exit codes: 2 more than one argument or a PROJECT_ROOT that is no folder; 127 pnpm is missing; otherwise lhci's own.
set -Eeuo pipefail
set -o errtrace

ATTEMPTS=3
LOST_TRACE='Runtime error encountered: Something went wrong with recording the trace over your page load. Please run Lighthouse again. (NO_NAVSTART)'

own="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck source=/dev/null
source "${own}/scripts/lib/common.sh"
trap 'lib_err_trap "lighthouse-collect" "${LINENO}" "${BASH_COMMAND}" "$?"' ERR

case "${1:-}" in
  -h | --help)
    echo "Usage: lighthouse-collect.sh [CONFIG]    (lhci collect in PROJECT_ROOT, default the current folder; CONFIG defaults to lighthouserc.json)"
    exit 0
    ;;
esac
if (($# > 1)); then
  fail "lighthouse-collect.sh takes at most one argument (CONFIG), not $#"
  exit 2
fi

PROJECT_ROOT="${PROJECT_ROOT:-.}"
if [[ ! -d "${PROJECT_ROOT}" ]]; then
  echo "lighthouse-collect: PROJECT_ROOT is not a folder: ${PROJECT_ROOT}" >&2
  exit 2
fi
CDPATH='' cd -- "${PROJECT_ROOT}"
config="${1:-lighthouserc.json}"

need_tool pnpm
log="$(mktemp)"
trap 'rm -f "${log}"' EXIT

for ((n = 1; ; n++)); do
  code=0
  pnpm exec lhci collect --config="${config}" 2>&1 | tee "${log}" || code=$?
  if ((code == 0)); then exit 0; fi
  if ((n >= ATTEMPTS)) || ! grep -qF -- "${LOST_TRACE}" "${log}"; then exit "${code}"; fi
  echo "::notice title=Lighthouse::lhci collect failed with NO_NAVSTART (the trace of the page load was lost); attempt $((n + 1)) of ${ATTEMPTS}"
  rm -rf .lighthouseci
done
