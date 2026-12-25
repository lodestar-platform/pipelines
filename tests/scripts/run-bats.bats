#!/usr/bin/env bats
# run-bats.bats — scripts/ci/run-bats.sh with a stand-in bats. The stand-in logs its call, prints one "ok" line per
# @test line of each file, then runs the file's companion NAME.bats.sh, whose status is its own.
# shellcheck disable=SC2016 # stub bodies and fixtures are single-quoted on purpose

bats_require_minimum_version 1.5.0

setup() {
  REPO_ROOT="$(cd "${BATS_TEST_DIRNAME}/../.." && pwd)"
  SCRIPT="${REPO_ROOT}/scripts/ci/run-bats.sh"
  B="${BATS_TEST_TMPDIR}/bin" D="${BATS_TEST_TMPDIR}/my suites"
  export STUB_LOG="${BATS_TEST_TMPDIR}/calls" STUB_DIR="${BATS_TEST_TMPDIR}/stub" TMPDIR="${BATS_TEST_TMPDIR}/tmp"
  export NO_COLOR=1 LIB_TS=0
  unset GITHUB_ACTIONS GITHUB_STEP_SUMMARY
  mkdir -p "${B}" "${D}" "${STUB_DIR}" "${TMPDIR}"
  : >"${STUB_LOG}"
  printf '%s\n' '#!/usr/bin/env bash' '[ "$1" = --tap ] || exit 9' 'shift' 'echo "$(basename -a "$@" | paste -sd" ")" >> "$STUB_LOG"' \
    'n=0' 'for f; do while read -r _ name _; do n=$((n + 1)); echo "ok $n $name"; done < <(grep "^@test " "$f"); done' \
    'for f; do [ ! -f "$f.sh" ] || bash "$f.sh" || exit; done' >"${B}/bats"
  chmod +x "${B}/bats"
  export PATH="${B}:${PATH}"
}

# suite NAME TESTS [BODY [FIRST_LINE]]: a file with that many tests; BODY is what the stand-in runs for it
suite() {
  {
    printf '%s\n' '#!/usr/bin/env bats' "${4:-# a suite}"
    for ((i = 1; i <= $2; i++)); do echo "@test $1-${i} {"; done
  } >"${D}/$1.bats"
  [ -z "${3:-}" ] || printf '%s\n' "$3" >"${D}/$1.bats.sh"
}

@test "--help prints the usage; a wrong option, a bad -j and no path are misuse" {
  run -0 bash "${SCRIPT}" --help
  [[ "${output}" == *"Usage: scripts/ci/run-bats.sh"* ]]
  run ! grep -q '^set -' <<<"${output}"
  for args in "--all" "-j" "-j 0" "-j x" "-j 100" ""; do
    # shellcheck disable=SC2086 # the words of args are separate arguments
    run -2 bash "${SCRIPT}" ${args}
  done
  [ ! -s "${STUB_LOG}" ]
}

@test "a path without a bats file is exit 2 and names the path; nothing runs" {
  suite a 1
  mkdir "${BATS_TEST_TMPDIR}/empty"
  run -2 bash "${SCRIPT}" "${D}" "${BATS_TEST_TMPDIR}/empty"
  [[ "${output}" == *"no bats file at: ${BATS_TEST_TMPDIR}/empty"* ]]
  [ ! -s "${STUB_LOG}" ]
}

@test "a missing bats is exit 127" {
  suite a 1
  mkdir "${BATS_TEST_TMPDIR}/few"
  ln -s "$(command -v dirname)" "${BATS_TEST_TMPDIR}/few/dirname"
  run -127 env PATH="${BATS_TEST_TMPDIR}/few" "$(command -v bash)" "${SCRIPT}" "${D}"
  [[ "${output}" == *"missing tool(s): bats"* ]]
}

@test "every file runs once in a process of its own, and the last line counts the tests" {
  suite a 2
  suite b 1 'echo "ok 2 b-2 # skip no cluster"'
  suite c 3
  run -0 bash "${SCRIPT}" "${D}"
  [ "$(LC_ALL=C sort "${STUB_LOG}")" = $'a.bats\nb.bats\nc.bats' ]
  [[ "${lines[-1]}" == *"7 tests in 3 files passed, 1 skipped"* ]]
  [ -z "$(ls -A "${TMPDIR}")" ]
}

@test "with -j 2 two files run at the same time" {
  meet='touch "$STUB_DIR/%s"; for _ in $(seq 100); do [ ! -e "$STUB_DIR/%s" ] || exit 0; sleep 0.1; done; echo "not ok 2 alone"; exit 1'
  # shellcheck disable=SC2059 # the format is the line above
  {
    suite a 1 "$(printf "${meet}" a b)"
    suite b 1 "$(printf "${meet}" b a)"
  }
  run -0 bash "${SCRIPT}" -j 2 "${D}"
}

@test "with -j 1 the files run one after the other, the one with the most tests first" {
  alone='[ ! -e "$STUB_DIR/busy" ] || { echo "not ok 9 two at once"; exit 1; }; touch "$STUB_DIR/busy"; sleep 0.1; rm "$STUB_DIR/busy"'
  suite a 1 "${alone}"
  suite b 5 "${alone}"
  suite c 3 "${alone}"
  run -0 bash "${SCRIPT}" -j 1 "${D}"
  [ "$(cat "${STUB_LOG}")" = $'b.bats\nc.bats\na.bats' ]
}

@test "the files of one bats-group run in one process, the others beside it" {
  suite a 1 '' '# bats-group: shared'
  suite b 1
  suite c 1 '' '# bats-group: shared'
  suite d 1 '' '# bats-group: other'
  run -0 bash "${SCRIPT}" "${D}"
  [ "$(LC_ALL=C sort "${STUB_LOG}")" = $'a.bats c.bats\nb.bats\nd.bats' ]
}

@test "the output of two files that run at the same time is not mixed" {
  slow='for i in 1 2 3 4 5; do echo "# %s says $i"; sleep 0.05; done'
  # shellcheck disable=SC2059 # the format is the line above
  {
    suite a 1 "$(printf "${slow}" a)"
    suite b 1 "$(printf "${slow}" b)"
  }
  run -0 bash "${SCRIPT}" -j 2 "${D}"
  [ "$(grep -oE '^# [ab] says' <<<"${output}" | uniq | wc -l)" -eq 2 ]
}

@test "a failed test is exit 1, the other files still run, and the end names file and test" {
  suite a 9 'echo "not ok 10 the broken one"; exit 1'
  suite b 1
  run -1 bash "${SCRIPT}" -j 1 "${D}"
  [ "$(cat "${STUB_LOG}")" = $'a.bats\nb.bats' ]
  end="${output##*ok 1 b-1}"
  [[ "${end}" == *"failed (bats exit 1): ${D}/a.bats"*"  not ok 10 the broken one"*"1 of 2 bats processes failed"* ]]
  [ -z "$(ls -A "${TMPDIR}")" ]
}

@test "a bats process that ends early is a failure, also when all its printed tests passed" {
  suite a 2 'kill -KILL "$PPID"'
  suite b 1
  run -1 bash "${SCRIPT}" -j 1 "${D}"
  [[ "${output}" == *"failed (bats exit 137): ${D}/a.bats"* ]]
}

@test "a worker that dies is a failure, and what its bats process wrote is printed" {
  suite a 1 'echo "# last words"; kill -KILL "$(ps -o ppid= -p "$PPID" | tr -d " ")"'
  run -1 bash "${SCRIPT}" "${D}"
  [[ "${output}" == *"# last words"* ]]
  [[ "${output}" == *"failed (bats exit unknown): ${D}/a.bats"* ]]
}

@test "a file named by itself and by its folder runs once, and a name with = is read as a file" {
  suite a=b 1
  cd "${D}"
  run -0 bash "${SCRIPT}" a=b.bats . "${D}/a=b.bats" </dev/null
  [ "$(cat "${STUB_LOG}")" = "a=b.bats" ]
  [[ "${lines[-1]}" == *"1 tests in 1 files passed"* ]]
}

@test "files without a test are not a pass" {
  suite a 0
  suite b 0
  run -1 bash "${SCRIPT}" "${D}"
  [[ "${output}" == *"no test ran"* ]]
}
