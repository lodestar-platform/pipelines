#!/usr/bin/env bats
# -----------------------------------------------------------------------------
# retry.bats — scripts/ci/retry.sh with a stub timeout (logs its argv, then runs the command) and no real sleep:
# the argument checks, the attempt loop, the delays, the messages and the exit status.
# -----------------------------------------------------------------------------

# shellcheck disable=SC2016 # stub bodies are single-quoted on purpose
bats_require_minimum_version 1.5.0

load lib/stubs

setup() {
  REPO_ROOT="$(cd "${BATS_TEST_DIRNAME}/../.." && pwd)"
  SCRIPT="${REPO_ROOT}/scripts/ci/retry.sh"
  stubs_init
  stub_nosleep
  # timeout -k 10 LIMIT CMD...: logs its argv, then runs CMD (no real wait)
  stub timeout 'shift 3; "$@"'
  COUNT="${BATS_TEST_TMPDIR}/count"
  : >"${COUNT}"
  # flaky N: fails with status 3 for the first N runs, then succeeds
  cat >"${BATS_TEST_TMPDIR}/flaky" <<'FLAKY'
#!/usr/bin/env bash
echo run >> "$COUNT"
(( $(wc -l < "$COUNT") > $1 )) || exit 3
FLAKY
  chmod +x "${BATS_TEST_TMPDIR}/flaky"
  export COUNT
}

@test "fewer than four arguments: the usage text, exit 2, nothing run" {
  run bash "${SCRIPT}" 3 1 60
  [ "${status}" -eq 2 ]
  [[ "${output}" == *"usage: retry.sh ATTEMPTS DELAY TIMEOUT COMMAND [ARG...]"* ]]
  [ ! -s "${STUB_LOG}" ]
}

@test "a non-numeric ATTEMPTS, DELAY or TIMEOUT is refused with exit 2, naming the value" {
  run bash "${SCRIPT}" x 1 60 true
  [ "${status}" -eq 2 ]
  [[ "${output}" == *"must be whole numbers, got 'x'"* ]]
  run bash "${SCRIPT}" 3 -1 60 true
  [ "${status}" -eq 2 ]
  [[ "${output}" == *"got '-1'"* ]]
  run bash "${SCRIPT}" 3 1 1.5 true
  [ "${status}" -eq 2 ]
}

@test "ATTEMPTS 0 is refused with exit 2" {
  run bash "${SCRIPT}" 0 1 60 true
  [ "${status}" -eq 2 ]
  [[ "${output}" == *"ATTEMPTS must be at least 1"* ]]
}

@test "a command that succeeds runs once, under timeout -k 10 LIMIT, with no warning and no sleep" {
  run bash "${SCRIPT}" 3 7 90 bash -c 'echo ok'
  [ "${status}" -eq 0 ]
  [ "${output}" = "ok" ]
  [ "$(grep -c '^timeout ' "${STUB_LOG}")" -eq 1 ]
  stub_called "timeout -k 10 90 bash -c echo ok"
  run ! stub_called "sleep"
}

@test "a command that fails then succeeds: a numbered warning with its status, the delay between, exit 0" {
  run bash "${SCRIPT}" 3 7 60 "${BATS_TEST_TMPDIR}/flaky" 2
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"::warning::attempt 1/3 of '${BATS_TEST_TMPDIR}/flaky' failed with status 3"* ]]
  [[ "${output}" == *"::warning::attempt 2/3 of "* ]]
  [ "$(wc -l <"${COUNT}")" -eq 3 ]
  [ "$(grep -c '^sleep 7$' "${STUB_LOG}")" -eq 2 ]
}

@test "a command that always fails: every attempt, the error line, the last status, no sleep after the last" {
  run bash "${SCRIPT}" 3 7 60 "${BATS_TEST_TMPDIR}/flaky" 99
  [ "${status}" -eq 3 ]
  [[ "${output}" == *"::error::'${BATS_TEST_TMPDIR}/flaky' failed after 3 attempts"* ]]
  [ "$(wc -l <"${COUNT}")" -eq 3 ]
  [ "$(grep -c '^sleep ' "${STUB_LOG}")" -eq 2 ]
}

@test "the status of the last failure is the script's (a timeout's 124 included)" {
  stub timeout 'exit 124'
  run bash "${SCRIPT}" 2 1 5 anything
  [ "${status}" -eq 124 ]
  [[ "${output}" == *"failed with status 124"* ]]
}

@test "ATTEMPTS 1 runs once and does not sleep" {
  run bash "${SCRIPT}" 1 7 60 "${BATS_TEST_TMPDIR}/flaky" 99
  [ "${status}" -eq 3 ]
  [ "$(wc -l <"${COUNT}")" -eq 1 ]
  run ! stub_called "sleep"
}

@test "arguments with spaces reach the command intact" {
  run bash "${SCRIPT}" 1 0 60 bash -c 'echo "$1"' _ "two words"
  [ "${status}" -eq 0 ]
  [ "${output}" = "two words" ]
}

@test "the warning and the error name the command only, never its arguments" {
  run bash "${SCRIPT}" 2 1 60 bash -c 'exit 3' _ SENTINEL-ARG-VALUE
  [ "${status}" -eq 3 ]
  [[ "${output}" == *"::warning::attempt 1/2 of 'bash' failed with status 3"* ]]
  [[ "${output}" == *"::error::'bash' failed after 2 attempts"* ]]
  [[ "${output}" != *SENTINEL-ARG-VALUE* ]]
}

@test "a secret-looking argument that fails once is retried and never printed" {
  run bash "${SCRIPT}" 3 1 60 "${BATS_TEST_TMPDIR}/flaky" 1 "https://user:hunter2@host.example/x"
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"::warning::attempt 1/3 of '${BATS_TEST_TMPDIR}/flaky' failed with status 3"* ]]
  [[ "${output}" != *hunter2* ]]
}

@test "numbers are decimal: 08 is accepted, 010 is ten attempts, a delay of 08 is eight seconds" {
  run bash "${SCRIPT}" 08 0 5 true
  [ "${status}" -eq 0 ]
  run bash "${SCRIPT}" 010 0 5 "${BATS_TEST_TMPDIR}/flaky" 99
  [ "${status}" -eq 3 ]
  [ "$(wc -l <"${COUNT}")" -eq 10 ]
  run bash "${SCRIPT}" 2 08 05 "${BATS_TEST_TMPDIR}/flaky" 99
  [ "${status}" -eq 3 ]
  stub_called "sleep 8"
  stub_called "timeout -k 10 5 "
}

@test "TIMEOUT 0 would switch the limit off: refused with exit 2, nothing run" {
  run bash "${SCRIPT}" 3 1 0 true
  [ "${status}" -eq 2 ]
  [[ "${output}" == *"TIMEOUT must be at least 1"* ]]
  run bash "${SCRIPT}" 3 1 000 true
  [ "${status}" -eq 2 ]
  run ! stub_called "timeout"
}

@test "a command that is not found (127) or cannot run (126) is tried once, with its status" {
  stub timeout 'exit 127'
  run -127 bash "${SCRIPT}" 3 1 5 nosuch-tool
  [ "${status}" -eq 127 ]
  [ "$(grep -c '^timeout ' "${STUB_LOG}")" -eq 1 ]
  [[ "${output}" == *"'nosuch-tool' cannot be run (status 127)"* ]]
  stub timeout 'exit 126'
  run -126 bash "${SCRIPT}" 3 1 5 not-executable
  [ "${status}" -eq 126 ]
  [ "$(grep -c '^timeout ' "${STUB_LOG}")" -eq 2 ]
}

# The real timeout; the launcher gives the script back its default TERM and INT (a background start ignores INT).
hang_start() { # SIGNAL: start retry.sh on a command that waits, send SIGNAL, leave the status in $got
  stub timeout 'exec /usr/bin/timeout "$@"'
  printf '#!/usr/bin/env bash\necho $$ > "%s/pid"\necho run >> "$COUNT"\nexec /usr/bin/sleep 60\n' "${BATS_TEST_TMPDIR}" >"${BATS_TEST_TMPDIR}/hang"
  chmod +x "${BATS_TEST_TMPDIR}/hang"
  python3 -c 'import os, signal, sys
signal.signal(signal.SIGINT, signal.SIG_DFL)
signal.signal(signal.SIGTERM, signal.SIG_DFL)
os.execvp("bash", ["bash"] + sys.argv[1:])' "${SCRIPT}" 3 0 60 "${BATS_TEST_TMPDIR}/hang" &
  launched=$!
  for _ in $(seq 1 100); do
    [ -s "${BATS_TEST_TMPDIR}/pid" ] && break
    /usr/bin/sleep 0.1
  done
  [ -s "${BATS_TEST_TMPDIR}/pid" ]
  kill -"$1" "${launched}"
  got=0
  wait "${launched}" || got=$?
}

hang_clean() { kill "$(cat "${BATS_TEST_TMPDIR}/pid")" 2>/dev/null || true; }

@test "TERM to the script stops the running command, ends with 143 and starts no further attempt" {
  hang_start TERM
  alive=0
  kill -0 "$(cat "${BATS_TEST_TMPDIR}/pid")" 2>/dev/null && alive=1
  hang_clean
  [ "${got}" -eq 143 ]
  [ "${alive}" -eq 0 ]
  [ "$(wc -l <"${COUNT}")" -eq 1 ]
}

@test "INT to the script stops the running command, ends with 130 and starts no further attempt" {
  hang_start INT
  alive=0
  kill -0 "$(cat "${BATS_TEST_TMPDIR}/pid")" 2>/dev/null && alive=1
  hang_clean
  [ "${got}" -eq 130 ]
  [ "${alive}" -eq 0 ]
  [ "$(wc -l <"${COUNT}")" -eq 1 ]
}

# start retry.sh (arguments after the first) with the default TERM and INT, as hang_start does
launch_retry() {
  python3 -c 'import os, signal, sys
signal.signal(signal.SIGINT, signal.SIG_DFL)
signal.signal(signal.SIGTERM, signal.SIG_DFL)
os.execvp("bash", ["bash"] + sys.argv[1:])' "${SCRIPT}" "$@" &
  launched=$!
}

@test "a second signal does not end the script while the command still runs" {
  stub timeout 'exec /usr/bin/timeout "$@"'
  printf '#!/usr/bin/env bash\ntrap "" TERM INT\necho $$ > "%s/pid"\n/usr/bin/sleep 2\n' "${BATS_TEST_TMPDIR}" >"${BATS_TEST_TMPDIR}/stubborn"
  chmod +x "${BATS_TEST_TMPDIR}/stubborn"
  launch_retry 3 0 60 "${BATS_TEST_TMPDIR}/stubborn"
  for _ in $(seq 1 100); do
    [ -s "${BATS_TEST_TMPDIR}/pid" ] && break
    /usr/bin/sleep 0.1
  done
  [ -s "${BATS_TEST_TMPDIR}/pid" ]
  kill -INT "${launched}"
  /usr/bin/sleep 0.3
  kill -TERM "${launched}"
  got=0
  wait "${launched}" || got=$?
  alive=0
  kill -0 "$(cat "${BATS_TEST_TMPDIR}/pid")" 2>/dev/null && alive=1
  hang_clean
  [ "${got}" -eq 130 ]
  [ "${alive}" -eq 0 ]
}

@test "a signal during the delay ends the script at once with no further attempt" {
  stub sleep 'exec /usr/bin/sleep "$@"'
  launch_retry 3 8 60 "${BATS_TEST_TMPDIR}/flaky" 99
  for _ in $(seq 1 100); do
    [ -s "${COUNT}" ] && break
    /usr/bin/sleep 0.1
  done
  /usr/bin/sleep 0.5
  start=${SECONDS}
  kill -TERM "${launched}"
  got=0
  wait "${launched}" || got=$?
  [ "${got}" -eq 143 ]
  [ $((SECONDS - start)) -lt 4 ]
  [ "$(wc -l <"${COUNT}")" -eq 1 ]
}

@test "--help prints the usage on stdout, exits 0 and calls no tool" {
  help_without_tools "${SCRIPT}"
}
