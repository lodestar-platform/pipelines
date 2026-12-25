#!/usr/bin/env bash
# gate-run.sh — run the check of a gate by the gate's mode. A failure is noted in `failed=true` (GITHUB_OUTPUT), so
# that the gate's report says it also when the job goes on.
#
# Usage: gate-run.sh required|advisory COMMAND [ARG...]
# Exit codes: the command's; 0 when it failed and the mode is advisory; 2 misuse.
set -Eeuo pipefail

(($# >= 2)) && [[ "$1" == required || "$1" == advisory ]] || {
  echo "usage: gate-run.sh required|advisory COMMAND [ARG...]" >&2
  exit 2
}
mode="$1"
shift
code=0
"$@" || code=$?
((code != 0)) || exit 0
echo "failed=true" >>"${GITHUB_OUTPUT:?}"
[[ "${mode}" == advisory ]] || exit "${code}"
# stderr: the command's stdout may be a report.
echo "::warning::the check failed (exit ${code}); its gate is advisory" >&2
