#!/usr/bin/env bats
# -----------------------------------------------------------------------------
# scan-licenses-exit.bats -- characterization tests (T1c, "tests" tag) for the exit
# and verdict paths of infra/security/scan-licenses.sh (release.yml reads its exit
# code and the presence of grant/summary.json). A stub grant stands in for Anchore
# Grant; jq is real. No network. Bugs are tagged "# bug: fixed in T2x".
# -----------------------------------------------------------------------------

# shellcheck disable=SC2016 # stub bodies and fixtures are single-quoted on purpose
bats_require_minimum_version 1.5.0

load lib/stubs

setup() {
  SCRIPT="$(cd "${BATS_TEST_DIRNAME}/../../infra/security" && pwd)/scan-licenses.sh"
  stubs_init
  export LIB_TS=0 NO_COLOR=1
  # Run from an empty directory: the script falls back to ./infra/security/grant.yaml.
  cd "${BATS_TEST_TMPDIR}" || return 1
  OUT="${BATS_TEST_TMPDIR}/out"
  SBOMS="${OUT}/sbom"
  mkdir -p "${SBOMS}"
  export SEC_OUTPUT_DIR="${OUT}"
  export CONFIG_FILE="${BATS_TEST_TMPDIR}/config.yaml"
  printf 'license:\n  policy_file: ""\n' >"${CONFIG_FILE}"
  printf 'policy: x\n' >"${BATS_TEST_TMPDIR}/grant.yaml"
  printf '{}\n' >"${SBOMS}/demo.image.sbom.cdx.json"
  # grant list writes a report to the -f path (unless GRANT_LIST_RC is set); grant check exits $GRANT_CHECK_RC.
  stub grant '
if [[ "$1" == list ]]; then
  [[ "${GRANT_LIST_RC:-0}" -eq 0 ]] || exit "$GRANT_LIST_RC"
  while [[ $# -gt 0 ]]; do [[ "$1" == -f ]] && printf "{\"riskSummary\":{\"low\":1}}\n" > "$2"; shift; done
  exit 0
fi
exit "${GRANT_CHECK_RC:-0}"'
}

@test "-h prints the usage on stdout and exits 0" {
  run bash "${SCRIPT}" -h
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"Usage:"*"scan-licenses.sh"* ]]
}

@test "without a policy it lists licenses, exits 0 and records mode list" {
  run bash "${SCRIPT}" -q -s "${SBOMS}" -O "${OUT}"
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"License scan complete. Mode=list Violations=0"* ]]
  [ -f "${OUT}/grant/demo.image.license.grant.json" ]
  run jq -r '.mode, .policy, .components[0].status' "${OUT}/grant/summary.json"
  [ "${output}" = $'list\nnull\nPASS' ]
  run ! stub_called "grant check"
}

@test "with a policy and a clean check it exits 0 in mode check" {
  run bash "${SCRIPT}" -q -s "${SBOMS}" -O "${OUT}" -c "${BATS_TEST_TMPDIR}/grant.yaml"
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"Mode=check Violations=0"* ]]
  stub_called "grant check ${SBOMS}/demo.image.sbom.cdx.json -c ${BATS_TEST_TMPDIR}/grant.yaml"
}

@test "a policy violation exits 1, and the report is still written (release.yml reads both)" {
  GRANT_CHECK_RC=1 run bash "${SCRIPT}" -q -s "${SBOMS}" -O "${OUT}" -c "${BATS_TEST_TMPDIR}/grant.yaml"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"License policy violations detected."* ]]
  [ -f "${OUT}/grant/summary.json" ]
  grep -q '^Policy violations: 1$' "${OUT}/grant/summary.txt"
  run jq -r '.mode, .components[0].status' "${OUT}/grant/summary.json"
  [ "${output}" = $'check\nFAIL' ]
}

@test "-L forces list mode even with a policy, so a violation cannot fail the run" {
  GRANT_CHECK_RC=1 run bash "${SCRIPT}" -q -L -s "${SBOMS}" -O "${OUT}" -c "${BATS_TEST_TMPDIR}/grant.yaml"
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"Mode=list"* ]]
}

@test "a failing grant list leaves no report: exit 2 from the output validation" {
  GRANT_LIST_RC=3 run bash "${SCRIPT}" -q -s "${SBOMS}" -O "${OUT}"
  [ "${status}" -eq 2 ]
  [[ "${output}" == *"Missing Grant outputs:"* ]]
  [[ "${output}" == *"Grant output validation failed"* ]]
}

@test "a policy file in ./infra/security/grant.yaml switches on check mode by itself" {
  mkdir -p infra/security
  printf 'policy: x\n' >infra/security/grant.yaml
  run bash "${SCRIPT}" -q -s "${SBOMS}" -O "${OUT}"
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"Mode=check"* ]]
}

@test "a config without license.policy_file lists, says so on stderr and never passes a policy named null" {
  printf 'output:\n  base: out\n' >"${CONFIG_FILE}"
  run --separate-stderr bash "${SCRIPT}" -q -s "${SBOMS}" -O "${OUT}"
  [ "${status}" -eq 0 ]
  [[ "${stderr}" == *"No license policy (license.policy_file unset"* ]]
  [[ "${output}" == *"Mode=list"* ]]
  run ! stub_called "grant check"
  run ! stub_called "null"
}

@test "an empty license.policy_file also warns, and -L stays silent about it" {
  run bash "${SCRIPT}" -q -s "${SBOMS}" -O "${OUT}"
  [[ "${output}" == *"No license policy"* ]]
  run bash "${SCRIPT}" -q -L -s "${SBOMS}" -O "${OUT}"
  [ "${status}" -eq 0 ]
  [[ "${output}" != *"No license policy"* ]]
}

@test "a missing SBOM directory exits 2" {
  run bash "${SCRIPT}" -q -s "${BATS_TEST_TMPDIR}/none" -O "${OUT}"
  [ "${status}" -eq 2 ]
  [[ "${output}" == *"SBOM directory not found"* ]]
}

@test "an SBOM directory with no SBOM exits 2" {
  rm "${SBOMS}/demo.image.sbom.cdx.json"
  run bash "${SCRIPT}" -q -s "${SBOMS}" -O "${OUT}"
  [ "${status}" -eq 2 ]
  [[ "${output}" == *"No SBOM files found"* ]]
}

@test "a missing grant exits 2 and names it" {
  rm "${STUB_BIN}/grant"
  stubs_path_without grant
  run bash "${SCRIPT}" -q -s "${SBOMS}" -O "${OUT}"
  [ "${status}" -eq 2 ]
  [[ "${output}" == *"missing required command(s):"*"grant"* ]]
}

@test "an unknown option exits 2" {
  run bash "${SCRIPT}" -q -x -s "${SBOMS}" -O "${OUT}"
  [ "${status}" -eq 2 ]
  [[ "${output}" == *"Invalid option -x"* ]]
}

@test "an option with no value exits 2 with the same message (one arm covers both)" {
  run bash "${SCRIPT}" -q -s
  [ "${status}" -eq 2 ]
  [[ "${output}" == *"Invalid option -s"* ]]
}

@test "a positional word exits 2 and names it" {
  run bash "${SCRIPT}" -q -s "${SBOMS}" -O "${OUT}" stray
  [ "${status}" -eq 2 ]
  [[ "${output}" == *"Unexpected argument: stray"* ]]
  [ ! -e "${OUT}/grant/summary.json" ]
}

@test "a config without a license key and a ./infra/security/grant.yaml checks against that file" {
  printf 'output:\n  base: out\n' >"${CONFIG_FILE}"
  mkdir -p infra/security
  printf 'policy: x\n' >infra/security/grant.yaml
  run --separate-stderr bash "${SCRIPT}" -q -s "${SBOMS}" -O "${OUT}"
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"Mode=check"* ]]
  [[ "${stderr}" != *"No license policy"* ]]
  stub_called "-c infra/security/grant.yaml"
}

@test "a -c file that does not exist exits 2 and names it" {
  run bash "${SCRIPT}" -q -s "${SBOMS}" -O "${OUT}" -c "${BATS_TEST_TMPDIR}/grnt.yaml"
  [ "${status}" -eq 2 ]
  [[ "${output}" == *"License policy not found: ${BATS_TEST_TMPDIR}/grnt.yaml"* ]]
  run ! stub_called "grant check"
}

@test "a license.policy_file that does not exist exits 2 and names it" {
  printf 'license:\n  policy_file: missing.yaml\n' >"${CONFIG_FILE}"
  run bash "${SCRIPT}" -q -s "${SBOMS}" -O "${OUT}"
  [ "${status}" -eq 2 ]
  [[ "${output}" == *"License policy not found: missing.yaml"* ]]
}

@test "an empty -c exits 2" {
  run bash "${SCRIPT}" -q -s "${SBOMS}" -O "${OUT}" -c ""
  [ "${status}" -eq 2 ]
  [[ "${output}" == *"-c needs a policy file"* ]]
}

@test "-v logs each grant command on stderr, quoted, with no xtrace and no environment value; the reports equal a run without -v" {
  export SCAN_TOKEN=env-secret-value-1234
  run --separate-stderr bash "${SCRIPT}" -q -s "${SBOMS}" -O "${OUT}" -c "${BATS_TEST_TMPDIR}/grant.yaml"
  [ "${status}" -eq 0 ]
  plain="${output}"
  cp "${OUT}/grant/demo.image.license.grant.json" "${BATS_TEST_TMPDIR}/plain.json"
  run --separate-stderr bash "${SCRIPT}" -q -v -s "${SBOMS}" -O "${OUT}" -c "${BATS_TEST_TMPDIR}/grant.yaml"
  [ "${status}" -eq 0 ]
  [ "${output}" = "${plain}" ]
  cmp "${OUT}/grant/demo.image.license.grant.json" "${BATS_TEST_TMPDIR}/plain.json"
  [[ "${stderr}" == *"cmd: grant list ${SBOMS}/demo.image.sbom.cdx.json -o json -f ${OUT}/grant/demo.image.license.grant.json"* ]]
  [[ "${stderr}" == *"cmd: grant check ${SBOMS}/demo.image.sbom.cdx.json -c ${BATS_TEST_TMPDIR}/grant.yaml"* ]]
  [[ "${stderr}" != *env-secret-value* ]]
  run grep -c '^+' <<<"${stderr}"
  [ "${output}" = 0 ]
}
