#!/usr/bin/env bats
# -----------------------------------------------------------------------------
# scan-vulnerabilities-exit.bats -- characterization tests (T1c, "tests" tag) for
# the exit and verdict paths of infra/security/scan-vulnerabilities.sh, the
# blocking release gate (reusable-build.yml: the exit code IS the verdict).
# A stub grype stands in for the scanner; yq and jq are the real readers. The
# cases pin the behaviour of the exit and verdict paths, so a change shows as a red test.
# No grype, no network, no real sleep.
# -----------------------------------------------------------------------------

# shellcheck disable=SC2016 # stub bodies and fixtures are single-quoted on purpose
bats_require_minimum_version 1.5.0

load lib/stubs

setup() {
  SCRIPT="$(cd "${BATS_TEST_DIRNAME}/../../infra/security" && pwd)/scan-vulnerabilities.sh"
  stubs_init
  export LIB_TS=0 NO_COLOR=1
  OUT="${BATS_TEST_TMPDIR}/out"
  SBOMS="${OUT}/sbom"
  mkdir -p "${SBOMS}"
  export SEC_OUTPUT_DIR="${OUT}"
  export GRYPE_DB_CACHE_DIR="${BATS_TEST_TMPDIR}/cache"
  # A fixture config: the real one's policy (only_fixed) would change the stub's argv.
  export CONFIG_FILE="${BATS_TEST_TMPDIR}/config.yaml"
  cat >"${CONFIG_FILE}" <<'YAML'
policy:
  fail_level: high
  only_fixed: false
grouping:
  rules:
    - match: ".image.sbom."
      group: "CONTAINER IMAGE"
YAML
  # grype stub: the --fail-on run exits $GRYPE_FAIL_RC; the json run exits $GRYPE_JSON_RC.
  stub grype '
case " $* " in
  *" --fail-on "*) exit "${GRYPE_FAIL_RC:-0}" ;;
  *" -o json "*) [[ "${GRYPE_JSON_RC:-0}" -eq 0 ]] || exit "$GRYPE_JSON_RC"; echo "{\"matches\":[{\"vulnerability\":{\"severity\":\"High\"}}]}" ;;
  *" -o sarif "*) [[ "${GRYPE_SARIF_RC:-0}" -eq 0 ]] || exit "$GRYPE_SARIF_RC"; echo "{\"runs\":[]}" ;;
esac'
  printf '{}\n' >"${SBOMS}/demo.image.sbom.cdx.json"
}

@test "-h prints the usage on stdout and exits 0" {
  run bash "${SCRIPT}" -h
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"Usage: scan-vulnerabilities.sh"* ]]
  [[ "${output}" == *"Fail level threshold"* ]]
}

@test "a clean scan exits 0, says so, and writes the report set" {
  run bash "${SCRIPT}" -q -s "${SBOMS}" -O "${OUT}"
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"No vulnerabilities found >= high."* ]]
  for f in demo.image.vuln.grype.json demo.image.vuln.sarif.json summary.txt summary.json \
    vuln-by-package.txt vuln-by-component.txt vuln-findings-raw.txt; do
    [ -f "${OUT}/grype/${f}" ]
  done
  run jq -r '.failOn, .components[0].component, .components[0].group' "${OUT}/grype/summary.json"
  [ "${output}" = $'high\ndemo.image\nCONTAINER IMAGE' ]
  grep -q '^Status: PASS$' "${OUT}/grype/summary.txt"
  grep -q '^Failures >= threshold: 0$' "${OUT}/grype/summary.txt"
}

@test "findings at or above the level exit 1 (the release gate), with the verdict in the report" {
  GRYPE_FAIL_RC=1 run bash "${SCRIPT}" -q -s "${SBOMS}" -O "${OUT}"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"Vulnerabilities detected >= high."* ]]
  grep -q '^Status: FAIL$' "${OUT}/grype/summary.txt"
  grep -q '^Failures >= threshold: 1$' "${OUT}/grype/summary.txt"
}

@test "the verdict run reads any non-zero grype exit as findings (a crash is exit 1, not a tool error)" {
  GRYPE_FAIL_RC=2 run bash "${SCRIPT}" -q -s "${SBOMS}" -O "${OUT}"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"Vulnerabilities detected >= high."* ]]
}

@test "a failed JSON report write is a tool error naming grype and its exit code, and leaves no report" {
  GRYPE_JSON_RC=5 run bash "${SCRIPT}" -q -s "${SBOMS}" -O "${OUT}"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"grype failed (exit 5)"* ]]
  [[ "${output}" != *"No vulnerabilities found"* ]]
  [ ! -e "${OUT}/grype/demo.image.vuln.grype.json" ]
}

@test "a failed SARIF report write is a tool error naming grype and its exit code, and leaves no report" {
  GRYPE_SARIF_RC=7 run bash "${SCRIPT}" -q -s "${SBOMS}" -O "${OUT}"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"grype failed (exit 7)"* ]]
  [[ "${output}" != *"No vulnerabilities found"* ]]
  [ ! -e "${OUT}/grype/demo.image.vuln.sarif.json" ]
  [ ! -e "${OUT}/grype/demo.image.vuln.grype.json" ]
}

@test "a failed report write in verbose (non-quiet) mode is a tool error too" {
  GRYPE_JSON_RC=5 run bash "${SCRIPT}" -s "${SBOMS}" -O "${OUT}"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"grype failed (exit 5)"* ]]
  [[ "${output}" != *"No vulnerabilities found"* ]]
  [ ! -e "${OUT}/grype/demo.image.vuln.grype.json" ]
}

@test "an image SBOM is scanned strict; any other SBOM also gets --add-cpes-if-none" {
  printf '{}\n' >"${SBOMS}/web.project.sbom.cdx.json"
  run bash "${SCRIPT}" -q -s "${SBOMS}" -O "${OUT}"
  [ "${status}" -eq 0 ]
  run grep -F "demo.image.sbom.cdx.json -o json" "${STUB_LOG}"
  [[ "${output}" != *"--add-cpes-if-none"* ]]
  run grep -F "web.project.sbom.cdx.json -o json" "${STUB_LOG}"
  [[ "${output}" == *"--add-cpes-if-none"* ]]
}

@test "index.json is not scanned as an SBOM" {
  printf '{}\n' >"${SBOMS}/index.json"
  run bash "${SCRIPT}" -q -s "${SBOMS}" -O "${OUT}"
  [ "${status}" -eq 0 ]
  run ! stub_called "index.json"
}

@test "-l, -F and -c reach grype's verdict run" {
  printf 'x: 1\n' >"${BATS_TEST_TMPDIR}/grype.yaml"
  run bash "${SCRIPT}" -q -l critical -F -c "${BATS_TEST_TMPDIR}/grype.yaml" -s "${SBOMS}" -O "${OUT}"
  [ "${status}" -eq 0 ]
  stub_called "--fail-on critical -o table --only-fixed --config ${BATS_TEST_TMPDIR}/grype.yaml"
  [[ "${output}" == *"No vulnerabilities found >= critical."* ]]
}

@test "FAIL_LEVEL comes from the config when -l is not given" {
  sed -i 's/fail_level: high/fail_level: low/' "${CONFIG_FILE}"
  run bash "${SCRIPT}" -q -s "${SBOMS}" -O "${OUT}"
  [ "${status}" -eq 0 ]
  stub_called "--fail-on low "
}

@test "an unknown level exits 2" {
  run bash "${SCRIPT}" -q -l bogus -s "${SBOMS}" -O "${OUT}"
  [ "${status}" -eq 2 ]
  [[ "${output}" == *"Invalid -l bogus"* ]]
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

@test "a missing grype exits 2 and names it" {
  rm "${STUB_BIN}/grype"
  stubs_path_without grype
  run bash "${SCRIPT}" -q -s "${SBOMS}" -O "${OUT}"
  [ "${status}" -eq 2 ]
  [[ "${output}" == *"missing required command(s):"*"grype"* ]]
}

# --- option errors stop the gate (exit 2) ---

@test "an unknown option exits 2 and the scan does not run" {
  run bash "${SCRIPT}" -q -x -s "${SBOMS}" -O "${OUT}"
  [ "${status}" -eq 2 ]
  [[ "${output}" == *"Invalid option -x"* ]]
  [[ "${output}" != *"No vulnerabilities found"* ]]
  run ! stub_called "demo.image.sbom.cdx.json"
}

@test "-l with no value exits 2 and the scan does not run" {
  run bash "${SCRIPT}" -q -s "${SBOMS}" -O "${OUT}" -l
  [ "${status}" -eq 2 ]
  [[ "${output}" == *"Invalid option -l"* ]]
  run ! stub_called "--fail-on"
}

@test "positional words exit 2 and the scan does not run" {
  run bash "${SCRIPT}" -q -s "${SBOMS}" -O "${OUT}" stray words
  [ "${status}" -eq 2 ]
  [[ "${output}" == *"Unexpected argument: stray"* ]]
  [[ "${output}" != *"No vulnerabilities found"* ]]
  run ! stub_called "--fail-on"
}

@test "-v logs each grype command on stderr, quoted, with no xtrace and no environment value; the reports equal a run without -v" {
  export SCAN_TOKEN=env-secret-value-1234
  run --separate-stderr bash "${SCRIPT}" -q -s "${SBOMS}" -O "${OUT}"
  [ "${status}" -eq 0 ]
  plain="${output}"
  cp "${OUT}/grype/demo.image.vuln.grype.json" "${BATS_TEST_TMPDIR}/plain.json"
  run --separate-stderr bash "${SCRIPT}" -q -v -s "${SBOMS}" -O "${OUT}"
  [ "${status}" -eq 0 ]
  [ "${output}" = "${plain}" ]
  cmp "${OUT}/grype/demo.image.vuln.grype.json" "${BATS_TEST_TMPDIR}/plain.json"
  [[ "${stderr}" == *"cmd: grype sbom:${SBOMS}/demo.image.sbom.cdx.json -o json"* ]]
  [[ "${stderr}" == *"cmd: grype sbom:${SBOMS}/demo.image.sbom.cdx.json -o sarif"* ]]
  [[ "${stderr}" == *"cmd: grype sbom:${SBOMS}/demo.image.sbom.cdx.json --fail-on high -o table"* ]]
  [[ "${stderr}" != *env-secret-value* ]]
  run grep -c '^+' <<<"${stderr}"
  [ "${output}" = 0 ]
}
