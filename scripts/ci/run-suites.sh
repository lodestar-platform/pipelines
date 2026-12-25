#!/usr/bin/env bash
# run-suites.sh — run make targets of the project in the current folder, in order, each with a time limit.
#
# A target that make does not know, or one with nothing to do, is a failure. The first failure stops the run; the
# targets after it are named as not run. It does not count tests: a target whose tool passes without a test passes.
#
# Usage: run-suites.sh
# Env: TARGETS (names with one space between), SUITE_LIMIT (for timeout, default 30m), REQUIRED (false: a failure
#      is also a warning), GITHUB_STEP_SUMMARY.
# Exit codes: 0 every target passed; 1 a target failed, or there is none.
set -uo pipefail

limit="${SUITE_LIMIT:-30m}"
summary="${GITHUB_STEP_SUMMARY:-/dev/null}"
read -ra targets <<<"${TARGETS:-}"

say() { printf '%s\n' "$1" >>"${summary}"; }

# runs TARGET: 0 when make did something for it and that passed. There is no dry run first: `make -n` runs every
# recipe line that names $(MAKE). The output goes to a file and is followed, so that a server a target leaves
# behind holds no pipe of this step.
runs() {
  local pid rc=0
  [[ "$1" =~ ^[a-z][a-z0-9_.-]*$ ]] || {
    echo "::error::not a make target"
    return 1
  }
  LC_MESSAGES=C LANGUAGE=C timeout -k 30 "${limit}" make -- "$1" >"${log}" 2>&1 &
  pid=$!
  tail -n +1 -s 0.2 -f --pid="${pid}" "${log}"
  wait "${pid}" || rc=$?
  ((rc == 0)) || return "${rc}"
  if grep -qE "^make(\[[0-9]+\])?: (Nothing to be done for '$1'|'$1' is up to date)" "${log}"; then
    echo "::error::the target $1 has nothing to do: nothing was tested"
    return 1
  fi
}

((${#targets[@]})) || {
  echo "::error::no target to run: nothing was tested"
  exit 1
}
failed=""
log="$(mktemp)"
trap 'rm -f "${log}"' EXIT
for target in "${targets[@]}"; do
  if [[ -n "${failed}" ]]; then
    say "- \`${target}\`: not run"
    continue
  fi
  echo "== make ${target}"
  if runs "${target}"; then
    say "- \`${target}\`: passed"
  else
    failed="${target}"
    say "- \`${target}\`: FAILED"
  fi
done
[[ -n "${failed}" ]] || exit 0
if [[ "${REQUIRED:-true}" == false ]]; then
  echo "::warning title=Advisory suite failed::make ${failed} failed; the gate is advisory and does not block."
  say "This gate is advisory: the failure does not block the merge."
fi
exit 1
