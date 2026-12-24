#!/usr/bin/env bash
# retry.sh — run one command with a bounded retry, for the network-bound steps of the workflows.
#
# Each attempt is cut off after TIMEOUT seconds, then killed 10 s later if it ignores the signal (a stalled download then retries instead of using up
# the step's budget); the command runs again after DELAY seconds, up to ATTEMPTS runs in all. Every
# failed attempt prints its number and exit status (the command's name only, never its arguments, which may hold a secret); the last failure's status is the script's.
# Retry only an idempotent command.
# Hazard: a retried command that starts children through sudo can leave them running past the timeout (sudo gives them
# their own session); make such a child wait or bound itself.
#
# Numbers are read as decimal ("08" is 8). TIMEOUT 0 is refused (it would switch the limit off). A command that is not
# found (127) or cannot run (126) is not tried again. TERM or INT to this script is passed on to the running
# command; the script waits until it is gone (a second signal too), runs nothing more and ends with the first
# signal's status, 143 or 130.
# It stays free of scripts/lib/common.sh on purpose: it runs before any tool is installed.
#
# Usage: retry.sh ATTEMPTS DELAY TIMEOUT COMMAND [ARG...]
# standard S03: it runs the command and must reach its own retry and exit-status code after a failure, so it runs without -e
set -uo pipefail

case "${1:-}" in
  -h | --help)
    sed -n '2,/^# Usage:/p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; exit 0
    ;;
esac
(($# >= 4)) || {
  echo "usage: retry.sh ATTEMPTS DELAY TIMEOUT COMMAND [ARG...]" >&2; exit 2
}
attempts="$1" delay="$2" limit="$3"
for v in "${attempts}" "${delay}" "${limit}"; do
  [[ "${v}" =~ ^[0-9]+$ ]] || {
    echo "retry.sh: ATTEMPTS, DELAY and TIMEOUT must be whole numbers, got '${v}'" >&2; exit 2
  }
done
attempts=$((10#${attempts})) delay=$((10#${delay})) limit=$((10#${limit}))
((attempts >= 1)) || {
  echo "retry.sh: ATTEMPTS must be at least 1" >&2; exit 2
}
((limit >= 1)) || {
  echo "retry.sh: TIMEOUT must be at least 1 (0 would switch the limit off)" >&2; exit 2
}
shift 3

# Run a command in the background and wait for it, so a signal to this script is handled at once.
child="" got=0 brc=0
trap '(( got != 0 )) || got=143; [[ -z "${child}" ]] || kill -TERM "${child}" 2>/dev/null' TERM
trap '(( got != 0 )) || got=130; [[ -z "${child}" ]] || kill -TERM "${child}" 2>/dev/null' INT
bg() {
  ((got == 0)) || exit "${got}" # a signal came while no command was running: start nothing
  "$@" <&0 &
  child=$!
  ((got == 0)) || kill -TERM "${child}" 2>/dev/null # it came just before the child was recorded
  wait "${child}"
  brc=$?
  if ((got != 0)); then
    # A second signal interrupts wait: wait again until the command is gone.
    while kill -0 "${child}" 2>/dev/null; do wait "${child}" 2>/dev/null; done
    exit "${got}"
  fi
  child=""
}

for ((n = 1; n <= attempts; n++)); do
  bg timeout -k 10 "${limit}" "$@"
  rc="${brc}"
  ((rc == 0)) && exit 0
  echo "::warning::attempt ${n}/${attempts} of '${1}' failed with status ${rc}" >&2
  if ((rc == 126 || rc == 127)); then
    echo "::error::'${1}' cannot be run (status ${rc}); not tried again" >&2
    exit "${rc}"
  fi
  ((n < attempts)) && bg sleep "${delay}"
done
echo "::error::'${1}' failed after ${attempts} attempts" >&2
exit "${rc}"
