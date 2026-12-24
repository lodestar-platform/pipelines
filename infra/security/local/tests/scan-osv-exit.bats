#!/usr/bin/env bats
# -----------------------------------------------------------------------------
# scan-osv-exit.bats -- characterization tests (T1c, "tests" tag) for the verdict path
# of infra/security/local/scan-osv.sh when osv-scanner exits with something other
# than 0 (findings are 1; scan-osv.bats pins 0, 1 and the SKIPPED path). Here the
# scanner crashes or is misused: any exit outside {0, 1} is a tool error, exit 1. A stub osv-scanner writes the reports and exits as told.
# -----------------------------------------------------------------------------

# shellcheck disable=SC2016 # stub bodies and fixtures are single-quoted on purpose
bats_require_minimum_version 1.5.0

load ../../../../tests/scripts/lib/stubs

setup() {
  export SCAN_ADVISORY=1 # findings exit 0; without it they exit 1, see the end of this file
  SCRIPT="$(cd "${BATS_TEST_DIRNAME}/.." && pwd)/scan-osv.sh"
  stubs_init
  export LIB_TS=0 NO_COLOR=1
  OUT="${BATS_TEST_TMPDIR}/out"
  REPO_ROOT="${BATS_TEST_TMPDIR}/repo"
  mkdir -p "${REPO_ROOT}"
  # The sarif pass exits $OSV_SARIF_RC, the json pass $OSV_JSON_RC; each writes its report first
  # unless OSV_NO_REPORT is set.
  stub osv-scanner '
fmt=""; out=""
while [[ $# -gt 0 ]]; do
  case "$1" in -f) fmt="$2" ;; --output-file) out="$2" ;; --help) exit 0 ;; esac
  shift
done
case "$fmt" in
  sarif) [[ -n "${OSV_NO_REPORT:-}" ]] || printf "%s" "{\"version\":\"2.1.0\",\"runs\":[{\"results\":[]}]}" > "$out"; exit "${OSV_SARIF_RC:-0}" ;;
  json)  [[ -n "${OSV_NO_REPORT:-}" ]] || printf "%s" "{\"results\":[]}" > "$out"; exit "${OSV_JSON_RC:-0}" ;;
esac'
}

@test "exit 1 from the scanner is a finding: exit 1, and 0 for an advisory caller" {
  export OSV_SARIF_RC=1 OSV_JSON_RC=1
  PROJECT_ROOT="${REPO_ROOT}" run bash "${SCRIPT}" "${OUT}"
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"osv-scan reported findings"* ]]
  [ "$(jq -r .status "${OUT}/osv/report.json")" = RED ]
  SCAN_ADVISORY="" PROJECT_ROOT="${REPO_ROOT}" run bash "${SCRIPT}" "${OUT}"
  [ "${status}" -eq 1 ]
}

@test "exit 127 (a crash or a bad flag) is a tool error naming osv-scanner, exit 1" {
  OSV_SARIF_RC=127 PROJECT_ROOT="${REPO_ROOT}" run bash "${SCRIPT}" "${OUT}"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"osv-scanner failed with a tool error (exit 127 and 0)"* ]]
}

@test "exit 128 in both passes is no lockfile: SKIPPED, exit 3; in one it is a tool error" {
  OSV_SARIF_RC=128 OSV_JSON_RC=128 OSV_NO_REPORT=1 PROJECT_ROOT="${REPO_ROOT}" run bash "${SCRIPT}" "${OUT}"
  [ "${status}" -eq 3 ]
  [ "$(jq -r .status "${OUT}/osv/report.json")" = SKIPPED ]
  [ "$(jq -r '.runs | length' "${OUT}/osv/osv.sarif")" -eq 0 ]
  OSV_SARIF_RC=128 PROJECT_ROOT="${REPO_ROOT}" run bash "${SCRIPT}" "${OUT}"
  [ "${status}" -eq 1 ]
}

@test "a scanner that crashes before writing anything exits 1, with an ERROR report" {
  OSV_SARIF_RC=127 OSV_JSON_RC=127 OSV_NO_REPORT=1 PROJECT_ROOT="${REPO_ROOT}" run bash "${SCRIPT}" "${OUT}"
  [ "${status}" -eq 1 ]
  [ "$(jq -r .status "${OUT}/osv/report.json")" = ERROR ]
  # the empty merged SARIF is still there, so the upload step has a file
  [ "$(jq -r '.runs | length' "${OUT}/osv/osv.sarif")" -eq 0 ]
}

@test "a crash in the json pass is a tool error, not clean: exit 1" {
  OSV_JSON_RC=127 PROJECT_ROOT="${REPO_ROOT}" run bash "${SCRIPT}" "${OUT}"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"osv-scanner failed with a tool error (exit 0 and 127)"* ]]
  [[ "${output}" != *"osv-scan clean"* ]]
}

@test "a finding in one pass only is a tool error: the two do not belong together" {
  OSV_JSON_RC=1 PROJECT_ROOT="${REPO_ROOT}" run bash "${SCRIPT}" "${OUT}"
  [ "${status}" -eq 1 ]
  [ "$(jq -r .status "${OUT}/osv/report.json")" = ERROR ]
}

@test "a report that is not valid is ERROR, also after exit 0, whichever of the two it is" {
  stub osv-scanner '
while [[ $# -gt 0 ]]; do case "$1" in -f) fmt="$2" ;; --output-file) out="$2" ;; esac; shift; done
good="{\"results\":[],\"runs\":[{\"results\":[]}]}"
[[ "$fmt" != "$BROKEN" ]] || good="{"
echo "$good" >"$out"'
  for broken in sarif json; do
    BROKEN="${broken}" PROJECT_ROOT="${REPO_ROOT}" run bash "${SCRIPT}" "${OUT}"
    [ "${status}" -eq 1 ]
    [ "$(jq -r .status "${OUT}/osv/report.json")" = ERROR ]
  done
  BROKEN="" PROJECT_ROOT="${REPO_ROOT}" run bash "${SCRIPT}" "${OUT}"
  [ "${status}" -eq 0 ]
}

@test "a lockfile that cannot be read is INCOMPLETE, exit 3, and its name cannot inject a command into the log" {
  stub osv-scanner '
while [[ $# -gt 0 ]]; do
  case "$1" in -f) fmt="$2" ;; --output-file) out="$2" ;; esac
  shift
done
[[ "$fmt" == json ]] && echo "{\"results\":[]}" >"$out" || echo "{\"runs\":[{\"results\":[]}]}" >"$out"
printf "Error during extraction: (extracting as python/uvlock) x/\r::error::a##[b/uv.lock: bad\n"'
  PROJECT_ROOT="${REPO_ROOT}" run bash "${SCRIPT}" "${OUT}"
  [ "${status}" -eq 3 ]
  [ "$(jq -r .status "${OUT}/osv/report.json")" = INCOMPLETE ]
  [ "$(jq '.unscanned | length' "${OUT}/osv/report.json")" -eq 1 ]
  [ "$(jq '.runs | length' "${OUT}/osv/osv.sarif")" -eq 0 ]
  [[ "${output}" != *"::error::a"* && "${output}" != *$'\r'* && "${output}" != *"##["* ]]
}

@test "an osv-scanner.toml anywhere in the project stops the scan, exit 2" {
  mkdir -p "${REPO_ROOT}/a/b"
  : >"${REPO_ROOT}/a/b/osv-scanner.toml"
  PROJECT_ROOT="${REPO_ROOT}" run bash "${SCRIPT}" "${OUT}"
  [ "${status}" -eq 2 ]
  [[ "${output}" == *"exceptions.osv"* ]]
  run ! stub_called osv-scanner
}

@test "the scan always gets a configuration of its own, with the ids of exceptions.osv" {
  cat >"${BATS_TEST_TMPDIR}/c.yaml" <<'EOF'
exceptions: {osv: [{id: GHSA-a-1, reason: 'a "quoted" reason'}, {id: CVE-2, reason: b}]}
EOF
  stub osv-scanner 'while [[ $# -gt 0 ]]; do [[ "$1" != --config ]] || cat "$2" >"$BATS_TEST_TMPDIR/toml"; shift; done'
  CONFIG_FILE="${BATS_TEST_TMPDIR}/c.yaml" PROJECT_ROOT="${REPO_ROOT}" run bash "${SCRIPT}" "${OUT}"
  python3 -I -c 'import sys, tomllib
d = tomllib.load(open(sys.argv[1], "rb"))
assert [(e["id"], e["reason"]) for e in d["IgnoredVulns"]] == [("GHSA-a-1", "a \"quoted\" reason"), ("CVE-2", "b")]' "${BATS_TEST_TMPDIR}/toml"
  PROJECT_ROOT="${REPO_ROOT}" run bash "${SCRIPT}" "${OUT}"
  [ -e "${BATS_TEST_TMPDIR}/toml" ]
  [ ! -s "${BATS_TEST_TMPDIR}/toml" ]
}

@test "no osv-scanner: exit 127" {
  jq="$(command -v jq)"
  stubs_path_without osv-scanner
  /usr/bin/ln -s "${jq}" "${PATH}/jq"
  PROJECT_ROOT="${REPO_ROOT}" run -127 bash "${SCRIPT}" "${OUT}"
  [[ "${output}" == *"osv-scanner is not installed"* ]]
}
