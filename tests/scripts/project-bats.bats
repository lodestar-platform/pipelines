#!/usr/bin/env bats
# shellcheck disable=SC2016 # stub bodies are single-quoted on purpose
# project-bats.sh: the bats files of each listed folder of the project run, with a stand-in run-bats.sh.

setup() {
  REPO_ROOT="$(cd "${BATS_TEST_DIRNAME}/../.." && pwd)"
  mkdir -p "${BATS_TEST_TMPDIR}/own/scripts/ci"
  cp "${REPO_ROOT}/scripts/ci/project-bats.sh" "${BATS_TEST_TMPDIR}/own/scripts/ci/"
  printf '%s\n' '#!/usr/bin/env bash' 'echo "$1 LIB_TS=${LIB_TS:-unset}" >>"${CALLS}"' '[[ "$1" != "${FAIL:-}" ]]' \
    >"${BATS_TEST_TMPDIR}/own/scripts/ci/run-bats.sh"
  SCRIPT="${BATS_TEST_TMPDIR}/own/scripts/ci/project-bats.sh"
  export CALLS="${BATS_TEST_TMPDIR}/calls"
  : >"${CALLS}"
  P="${BATS_TEST_TMPDIR}/p"
  mkdir -p "${P}/infra/security/local/tests" "${P}/tests/scripts"
  : >"${P}/infra/security/local/tests/a.bats"
  : >"${P}/tests/scripts/b.bats"
  export PROJECT_ROOT="${P}"
  unset LIB_TS FAIL
}

@test "each folder runs, the security tests without timestamps" {
  run bash "${SCRIPT}" infra/security/local/tests tests/scripts
  [ "${status}" -eq 0 ]
  [ "$(cat "${CALLS}")" = $'infra/security/local/tests LIB_TS=0\ntests/scripts LIB_TS=unset' ]
}

@test "a failing folder fails the run" {
  FAIL=infra/security/local/tests run bash "${SCRIPT}" infra/security/local/tests tests/scripts
  [ "${status}" -ne 0 ]
}

@test "a folder without a bats file is said, and the others run" {
  run bash "${SCRIPT}" none tests/scripts
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"no bats file in none"* ]]
  [ "$(cat "${CALLS}")" = "tests/scripts LIB_TS=unset" ]
}

@test "no bats file anywhere is said, not silent" {
  run bash "${SCRIPT}" none
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"::warning::"*"no bats test ran"* ]]
}

@test "no folder argument or no project folder is exit 2" {
  run bash "${SCRIPT}"
  [ "${status}" -eq 2 ]
  PROJECT_ROOT="${P}/none" run bash "${SCRIPT}" tests
  [ "${status}" -eq 2 ]
}
