#!/usr/bin/env bats
# -----------------------------------------------------------------------------
# check-ci-hardening-exit.bats -- characterization tests (T1c, "tests" tag) for the
# wrapper infra/security/check-ci-hardening.sh: the exit code is the RED/GREEN
# verdict ci.yml's blocking `workflows` job acts on, and report.json is written even
# when RED. The linter itself (ci_hardening_lint.py) has its own pytest suite; here a
# stub python3 stands in for it, so only the wrapper's paths are pinned.
# Bugs are tagged "# bug: fixed in T2x".
# -----------------------------------------------------------------------------

# shellcheck disable=SC2016 # stub bodies and fixtures are single-quoted on purpose
bats_require_minimum_version 1.5.0

load lib/stubs

setup() {
  SCRIPT="$(cd "${BATS_TEST_DIRNAME}/../../infra/security" && pwd)/check-ci-hardening.sh"
  stubs_init
  export LIB_TS=0 NO_COLOR=1
  cd "${BATS_TEST_TMPDIR}" || return 1
  OUT="${BATS_TEST_TMPDIR}/out"
  ROOT="${BATS_TEST_TMPDIR}/repo"
  mkdir -p "${ROOT}"
  unset SEC_OUTPUT_DIR
  # The linter (one run): `--json-file OUT ROOT` writes $LINT_JSON to OUT, prints a line, exits $LINT_RC.
  stub python3 '
if [[ -v LINT_JSON ]]; then printf "%s" "$LINT_JSON" > "$3"; else printf "{\"verdict\":\"ok\"}" > "$3"; fi
echo "lint: checked $4"
exit "${LINT_RC:-0}"'
}

@test "-h prints the usage on stdout and exits 0, before anything runs" {
  run bash "${SCRIPT}" --help
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"Usage: check-ci-hardening.sh [REPO_ROOT] [SEC_OUTPUT_DIR]"* ]]
  [ ! -s "${STUB_LOG}" ]
}

@test "GREEN: exit 0, the linter is given the repo root, and report.json is written" {
  run bash "${SCRIPT}" "${ROOT}" "${OUT}"
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"Linting committed workflows in: ${ROOT}"* ]]
  [[ "${output}" == *"ci-hardening report written: ${OUT}/ci-hardening/report.json"* ]]
  [ "$(cat "${OUT}/ci-hardening/report.json")" = '{"verdict":"ok"}' ]
}

@test "RED: exit 1 with the gate message, and the report is still written" {
  LINT_RC=1 run bash "${SCRIPT}" "${ROOT}" "${OUT}"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"CI hardening gate RED"* ]]
  [ -s "${OUT}/ci-hardening/report.json" ]
}

@test "SEC_OUTPUT_DIR from the environment is the default output dir" {
  SEC_OUTPUT_DIR="${OUT}" run bash "${SCRIPT}" "${ROOT}"
  [ "${status}" -eq 0 ]
  [ -s "${OUT}/ci-hardening/report.json" ]
}

@test "a linter that fails (exit 2) is fatal: exit 2" {
  LINT_RC=2 run bash "${SCRIPT}" "${ROOT}" "${OUT}"
  [ "${status}" -eq 2 ]
  [[ "${output}" == *"failed to write report: ${OUT}/ci-hardening/report.json (linter exit 2)"* ]]
}

@test "an empty JSON report is fatal: exit 2" {
  LINT_JSON="" run bash "${SCRIPT}" "${ROOT}" "${OUT}"
  [ "${status}" -eq 2 ]
  [[ "${output}" == *"failed to write report"* ]]
}

@test "a missing python3 exits 2 and names it" {
  rm "${STUB_BIN}/python3"
  stubs_path_without python3
  run bash "${SCRIPT}" "${ROOT}" "${OUT}"
  [ "${status}" -eq 2 ]
  [[ "${output}" == *"missing required command(s):"*"python3"* ]]
}

@test "the linter runs once: the printed result and report.json come from the same run" { # fixed in T2i (infra B13)
  LINT_RC=1 LINT_JSON='{"verdict":"red"}' run bash "${SCRIPT}" "${ROOT}" "${OUT}"
  [ "${status}" -eq 1 ]
  [ "$(grep -c '^python3 ' "${STUB_LOG}")" -eq 1 ]
  grep -q "^python3 .*ci_hardening_lint.py --json-file ${OUT}/ci-hardening/report.json ${ROOT}\$" "${STUB_LOG}"
  [ "$(cat "${OUT}/ci-hardening/report.json")" = '{"verdict":"red"}' ]
}

@test "an unknown option exits 2, names it, and runs nothing" { # fixed in T2i
  run bash "${SCRIPT}" -x "${OUT}"
  [ "${status}" -eq 2 ]
  [[ "${output}" == *"unknown option: -x"* ]]
  [ ! -s "${STUB_LOG}" ]
  [ ! -e "${OUT}" ]
}

@test "more than two positional words exit 2" {
  run bash "${SCRIPT}" "${ROOT}" "${OUT}" extra
  [ "${status}" -eq 2 ]
  [[ "${output}" == *"too many arguments"* ]]
}

@test "a REPO_ROOT that is not a directory exits 2" {
  run bash "${SCRIPT}" "${BATS_TEST_TMPDIR}/nope" "${OUT}"
  [ "${status}" -eq 2 ]
  [[ "${output}" == *"REPO_ROOT is not a directory"* ]]
}

@test "-h or --help anywhere prints the usage and exits 0" { # fixed in T2i (S10)
  run bash "${SCRIPT}" "${ROOT}" -h
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"Usage: check-ci-hardening.sh"* ]]
  [ ! -s "${STUB_LOG}" ]
}

@test "a stale report.json is never reused: a linter that exits 1 without writing one is fatal: exit 2" { # fixed in T2i
  mkdir -p "${OUT}/ci-hardening"
  printf '{"status":"green"}' >"${OUT}/ci-hardening/report.json"
  stub python3 'exit 1'
  run bash "${SCRIPT}" "${ROOT}" "${OUT}"
  [ "${status}" -eq 2 ]
  [[ "${output}" == *"failed to write report"* ]]
  [ ! -e "${OUT}/ci-hardening/report.json" ]
}
