#!/usr/bin/env bash
# lighthouse-assert.sh — check the Lighthouse CI budgets.
#
#   scripts/ci/lighthouse-assert.sh [CONFIG]    after `lhci collect` in PROJECT_ROOT; CONFIG defaults to lighthouserc.json
#   scripts/ci/lighthouse-assert.sh -h | --help print the usage
#
# PROJECT_ROOT (default: the current folder) is the frontend folder: it holds .lighthouseci and CONFIG.
# LIGHTHOUSE_REPORTS_ARTIFACT names the artifact the summary points to (default lighthouse-reports).
# LIGHTHOUSE_REQUIRED (1, true, yes or on): the gate blocks, so a budget finding is an error. Off when unset or empty.
#
# `lhci assert` exits 1 both for a failed budget and for a tool error, and exits 0 when only budgets of level `warn`
# failed or when there is no report at all. So the script reads .lighthouseci/assertion-results.json itself:
#   - no .lighthouseci/lhr-*.json report: a tool error (exit 1, lhci does not run), "all budgets met" would be false;
#   - failed entries (passed: false), whatever lhci's code: annotations and a step-summary line; advisory: ::warning
#     and exit 0; required: ::error and exit 1;
#   - no failed entry and lhci's code 0: "all budgets met" in the step summary, exit 0;
#   - anything else (no failed entry, lhci failed): a tool error, the script exits with lhci's code;
#   - a results file jq cannot read: exit 1 when lhci ended with 0, lhci's code otherwise.
# The annotation text is escaped as GitHub asks (percent, carriage return, line break).
# Exit codes: 0 the budgets are met, or only advisory findings; 1 a finding when required, no report, or an unreadable
# results file when lhci ended
# with 0; 2 more than one argument, a mode it cannot read or a
# PROJECT_ROOT that is no folder; 127 jq or pnpm is missing; otherwise lhci's own code.
set -Eeuo pipefail
set -o errtrace

own="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck source=/dev/null
source "${own}/scripts/lib/common.sh"
trap 'lib_err_trap "lighthouse-assert" "${LINENO}" "${BASH_COMMAND}" "$?"' ERR

case "${1:-}" in
  -h | --help)
    echo "Usage: lighthouse-assert.sh [CONFIG]    (after lhci collect in PROJECT_ROOT, default the current folder; CONFIG defaults to lighthouserc.json)"
    exit 0
    ;;
esac
if (($# > 1)); then
  fail "lighthouse-assert.sh takes at most one argument (CONFIG), not $#"
  exit 2
fi

case "${LIGHTHOUSE_REQUIRED:-}" in
  1 | true | yes | on) level=error title='Lighthouse' kind='required' verdict=1 ;;
  0 | false | no | off | '') level=warning title='Lighthouse (advisory)' kind='advisory' verdict=0 ;;
  *)
    fail "LIGHTHOUSE_REQUIRED is 1, true, yes, on, 0, false, no, off or empty"
    exit 2
    ;;
esac

PROJECT_ROOT="${PROJECT_ROOT:-.}"
if [[ ! -d "${PROJECT_ROOT}" ]]; then
  echo "lighthouse-assert: PROJECT_ROOT is not a folder: ${PROJECT_ROOT}" >&2
  exit 2
fi
CDPATH='' cd -- "${PROJECT_ROOT}"
config="${1:-lighthouserc.json}"
results=.lighthouseci/assertion-results.json
summary="${GITHUB_STEP_SUMMARY:-/dev/null}"

export PATH="${own}/.tools/bin:${PATH}"
need_tool jq pnpm
if ! compgen -G '.lighthouseci/lhr-*.json' >/dev/null; then
  echo "lighthouse-assert: no .lighthouseci/lhr-*.json report: lhci collect did not run or wrote nothing: a tool error" >&2
  exit 1
fi

rm -f "${results}"
code=0
pnpm exec lhci assert --config="${config}" || code=$?

# lhci 0.16.1 always writes the results file. It lists the failed assertions only (passed ones are left out by
# default), so `[]` is what "all met" looks like. A missing file, an empty one or one jq cannot count is no result.
failed=""
reason=""
if [[ ! -f "${results}" ]]; then
  reason="${results} was not written"
elif ! failed="$(jq 'if type == "array" and all(.[]; type == "object") then [.[] | select(.passed == false)] | length else error("not a list of results") end' "${results}" 2>&1)"; then
  reason="${results} cannot be read by jq: ${failed}"
elif [[ ! "${failed}" =~ ^[0-9]+$ ]]; then
  reason="${results} holds no assertion list (jq printed: ${failed:-nothing})"
fi
if [[ -n "${reason}" ]]; then
  echo "lighthouse-assert: ${reason}" >&2
  if ((code == 0)); then exit 1; fi
  echo "lighthouse-assert: lhci assert failed (exit ${code}) without a budget finding: a tool error" >&2
  exit "${code}"
fi

if ((failed > 0)); then
  jq -r --arg head "::${level} title=${title}::" 'def esc: gsub("%"; "%25") | gsub("\r"; "%0D") | gsub("\n"; "%0A");
    .[] | select(.passed == false)
    | $head + ("\(.url) \(.auditId) \(.auditProperty // "") \(.name): expected \(.operator) \(.expected), found \(.actual)" | esc)' "${results}"
  echo "Lighthouse CI (${kind}): ${failed} budget finding(s); see the ${LIGHTHOUSE_REPORTS_ARTIFACT:-lighthouse-reports} artifact" >>"${summary}"
  exit "${verdict}"
fi

if ((code == 0)); then
  echo 'Lighthouse CI: all budgets met' >>"${summary}"
  exit 0
fi

echo "lighthouse-assert: lhci assert failed (exit ${code}) without a budget finding: a tool error" >&2
exit "${code}"
