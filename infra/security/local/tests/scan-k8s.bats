#!/usr/bin/env bats
# -----------------------------------------------------------------------------
# scan-k8s.bats: unit tests of ../scan-k8s.sh. A stub kubescape on PATH records its arguments, writes the SARIF and JSON
# records to `<--output base>.sarif` / `.json`, and exits ${KUBESCAPE_EXIT:-0}. Like the real one (measured), a finding is
# exit 0 with results, and an error is exit 1 with 0-byte report files.
# -----------------------------------------------------------------------------
# shellcheck disable=SC2016,SC2030,SC2031  # a stub's line is single-quoted on purpose; each test is its own subshell; the helpers read what `run` set

bats_require_minimum_version 1.5.0

setup() {
  export SCAN_ADVISORY=1 # findings exit 0; without it they exit 1, see the end of this file
  SCRIPT="$(dirname "${BATS_TEST_DIRNAME}")/scan-k8s.sh"
  # Preserve the real PATH (it carries yq, which the script's cfg() reads the pin
  # from) and just prepend the stub dir, so the stubs resolve first but yq/jq
  # are still found.
  BASE_PATH="${PATH}"
  # stand-ins of the pinned framework files
  export TOOLS_DIR="${BATS_TEST_TMPDIR}/tools" PINS="${BATS_TEST_TMPDIR}/pins.tsv"
  for name in nsa mitre inputs; do
    mkdir -p "${TOOLS_DIR}/opt/kubescape-${name}-v1"
    printf '{"name":"%s","settings":{"postureControlInputs":{"a":["b"]}}}' "${name}" >"${TOOLS_DIR}/opt/kubescape-${name}-v1/kubescape-${name}"
    printf 'kubescape-%s\tv1\tany\thttps://h.example/x\t%s\n' "${name}" \
      "$(sha256sum "${TOOLS_DIR}/opt/kubescape-${name}-v1/kubescape-${name}" | cut -d' ' -f1)" >>"${PINS}"
  done
}

# _stub_kubescape EXIT — a stub kubescape: append its argv to $KUBESCAPE_ARGV,
# write a minimal SARIF/JSON to "<--output base>.sarif"/".json", and exit $1.
# Exit 0 is a scan that ran (a finding is results in the SARIF, see KUBESCAPE_SARIF_FIXTURE); an exit
# other than 0 is an error: 0-byte files, as the real tool leaves them. KUBESCAPE_BREAK=<sarif|json>-<missing|empty|invalid>
# damages one report after an exit 0. KUBESCAPE_JSON_FIXTURE replaces the JSON report; KUBESCAPE_COVERAGE (JSON)
# is its scanCoverage.
_stub_kubescape() {
  local bindir="${BATS_TEST_TMPDIR}/bin"
  mkdir -p "${bindir}"
  cat >"${bindir}/kubescape" <<'EOF'
#!/usr/bin/env bash
printf '%s\n' "$*" >> "$KUBESCAPE_ARGV"
base=""; prev=""
for a in "$@"; do
  if [ "$prev" = "--output" ]; then base="$a"; fi
  prev="$a"
done
if [ "${KUBESCAPE_EXIT:-0}" != "0" ]; then
  [ -n "$base" ] && : > "${base}.sarif" && : > "${base}.json"
  echo "stub kubescape: error" >&2
elif [ -n "$base" ]; then
  if [ -n "${KUBESCAPE_SARIF_FIXTURE:-}" ]; then cp "$KUBESCAPE_SARIF_FIXTURE" "${base}.sarif"
  else printf '%s' '{"version":"2.1.0","runs":[{"results":[]}]}' > "${base}.sarif"; fi
  if [ -n "${KUBESCAPE_JSON_FIXTURE:-}" ]; then cp "$KUBESCAPE_JSON_FIXTURE" "${base}.json"
  else
    # The JSON report carries the same findings as the SARIF, in Kubescape's shape: a failed control
    # per result, and an accepted suppression is a control that passed with exceptions.
    jq '{results: [.runs[].results[]? | {resourceID: "r", controls: [{controlID: .ruleId, status:
      (if any(.suppressions[]?; .status == "accepted") then {status: "passed", subStatus: "w/exceptions"} else {status: "failed"} end)}]}] + [{resourceID: "clean", controls: []}]}' \
      "${base}.sarif" > "${base}.json"
  fi
  if [ -n "${KUBESCAPE_COVERAGE:-}" ]; then
    jq --argjson c "$KUBESCAPE_COVERAGE" '.scanCoverage = $c' "${base}.json" > "${base}.json.tmp" && mv "${base}.json.tmp" "${base}.json"
  fi
  case "${KUBESCAPE_BREAK:-}" in
    sarif-missing) rm -f "${base}.sarif" ;;
    sarif-empty) : > "${base}.sarif" ;;
    sarif-invalid) printf '%s' '{not json' > "${base}.sarif" ;;
    json-missing) rm -f "${base}.json" ;;
    json-empty) : > "${base}.json" ;;
    json-invalid) printf '%s' '{not json' > "${base}.json" ;;
  esac
fi
exit "${KUBESCAPE_EXIT:-0}"
EOF
  chmod +x "${bindir}/kubescape"
  export KUBESCAPE_EXIT="${1:-0}" # the error path: _stub_kubescape 1 makes the scan exit 1, with empty reports
  export KUBESCAPE_ARGV="${BATS_TEST_TMPDIR}/kubescape.argv"
  : >"${KUBESCAPE_ARGV}"
  export PATH="${bindir}:${BASE_PATH}"
}

# _repo — a fixture repo root with a K8s/Helm surface (a Chart.yaml) so the
# "has K8s" detection passes and the offline workload scan actually runs.
_repo() {
  local root="${BATS_TEST_TMPDIR}/repo"
  mkdir -p "${root}" "${BATS_TEST_TMPDIR}/out"
  printf '%s\n' "apiVersion: v2" >"${root}/Chart.yaml"
  printf '%s\n' "name: myservice" >>"${root}/Chart.yaml"
  printf '%s' "${root}"
}

@test "k8s scans the repo workload offline (NSA + MITRE), writes a merged SARIF + JSON, exits 0" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  _stub_kubescape 0
  root="$(_repo)"
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "${status}" -eq 0 ]
  # offline workload scan over the repo root, NSA-CISA + MITRE frameworks.
  grep -qF 'scan framework' "${KUBESCAPE_ARGV}"
  grep -qF 'nsa,mitre' "${KUBESCAPE_ARGV}"
  # both records written; the merged SARIF is a 2.1.0 SARIF doc.
  [ -s "${SEC_OUTPUT_DIR}/k8s/report.json" ]
  [ "$(yq -r '.version' "${SEC_OUTPUT_DIR}/k8s/k8s.sarif")" = "2.1.0" ]
  [ "$(yq -r '.status' "${SEC_OUTPUT_DIR}/k8s/report.json")" = "GREEN" ]
  [[ "${output}" == *"k8s-scan clean"* ]]
}

@test "a finding (kubescape exits 0 with results in the SARIF) is RED, counted in the report, and exits 0 with a warning" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  _stub_kubescape 0
  root="$(_repo)"
  _two_results
  KUBESCAPE_SARIF_FIXTURE="${BATS_TEST_TMPDIR}/two.sarif" PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "${status}" -eq 0 ] 
  [ "$(yq -r '.status' "${SEC_OUTPUT_DIR}/k8s/report.json")" = "RED" ]
  [ "$(jq -r '.results' "${SEC_OUTPUT_DIR}/k8s/report.json")" = "2" ]
  [ "$(jq -r '.exit_code' "${SEC_OUTPUT_DIR}/k8s/report.json")" = "0" ]
  [ "$(jq '[.runs[].results[]] | length' "${SEC_OUTPUT_DIR}/k8s/k8s.sarif")" -eq 2 ]
  [[ "${output}" == *"2 result(s)"* ]]
  [[ "${output}" != *"k8s-scan clean"* ]]
}

# _two_results — a SARIF fixture with two plain results.
_two_results() {
  cat >"${BATS_TEST_TMPDIR}/two.sarif" <<'EOF'
{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"kubescape"}},
 "results":[{"ruleId":"C-0271","message":{"text":"a"}},{"ruleId":"C-0271","message":{"text":"b"}}]}]}
EOF
}

# _assert_error — the ERROR contract: exit 1, status ERROR in the report, an empty merged SARIF, a line with the cross.
_assert_error() {
  [ "${status}" -eq 1 ]
  [ "$(jq -r '.status' "${SEC_OUTPUT_DIR}/k8s/report.json")" = "ERROR" ]
  jq -e '.version == "2.1.0" and .runs == []' "${SEC_OUTPUT_DIR}/k8s/k8s.sarif"
  [[ "${output}" == *"❌"* ]]
  [[ "${output}" != *"k8s-scan clean"* ]]
}

@test "a Kubescape exit other than 0 is ERROR (exit 1): empty SARIF, the exit code in the report, a hint for .kubescapeignore" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  _stub_kubescape 1
  root="$(_repo)"
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  _assert_error
  [ "$(jq -r '.exit_code' "${SEC_OUTPUT_DIR}/k8s/report.json")" = "1" ]
  [[ "${output}" == *".kubescapeignore"* ]]
  [[ "${output}" == *"above"* ]]
}

@test "exit 0 but a report that is missing, empty or not valid is ERROR (exit 1)" {
  root="$(_repo)"
  for broken in sarif-missing sarif-empty sarif-invalid json-missing json-empty json-invalid; do
    SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out-${broken}"
    _stub_kubescape 0
    KUBESCAPE_BREAK="${broken}" PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
    echo "case ${broken}: status ${status}" >&2
    _assert_error
  done
}

@test "exit 0, clean reports and no result is GREEN with results 0" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  _stub_kubescape 0
  root="$(_repo)"
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "${status}" -eq 0 ]
  [ "$(jq -r '.status' "${SEC_OUTPUT_DIR}/k8s/report.json")" = "GREEN" ]
  [ "$(jq -r '.results' "${SEC_OUTPUT_DIR}/k8s/report.json")" = "0" ]
}

@test "a result that is only an accepted exception is GREEN" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  _stub_kubescape 0
  root="$(_repo)"
  cat >"${BATS_TEST_TMPDIR}/only.sarif" <<'EOF'
{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"kubescape"}},
 "results":[{"ruleId":"C-0270","message":{"text":"excepted"},"suppressions":[{"kind":"external","status":"accepted"}]}]}]}
EOF
  KUBESCAPE_SARIF_FIXTURE="${BATS_TEST_TMPDIR}/only.sarif" PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "${status}" -eq 0 ]
  [ "$(jq -r '.status' "${SEC_OUTPUT_DIR}/k8s/report.json")" = "GREEN" ]
  [ "$(jq -r '.results' "${SEC_OUTPUT_DIR}/k8s/report.json")" = "0" ]
  [ "$(jq -r '.excepted_results' "${SEC_OUTPUT_DIR}/k8s/report.json")" = "1" ]
  [[ "${output}" == *"k8s-scan clean"* ]]
}

@test "an earlier GREEN report is overwritten by an ERROR run" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  root="$(_repo)"
  _stub_kubescape 0
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "$(jq -r '.status' "${SEC_OUTPUT_DIR}/k8s/report.json")" = "GREEN" ]
  _stub_kubescape 1
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  _assert_error
}

@test "an earlier scan's reports are not taken for this run's: a stub that writes nothing is ERROR" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  root="$(_repo)"
  _stub_kubescape 0
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "${status}" -eq 0 ]
  printf '#!/usr/bin/env bash\nexit 0\n' >"${BATS_TEST_TMPDIR}/bin/kubescape"
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  _assert_error
}

@test "DRY_RUN scans nothing, writes and deletes nothing, exits 0 and says so" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  root="$(_repo)"
  _stub_kubescape 0
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "${status}" -eq 0 ]
  before="$(cat "${SEC_OUTPUT_DIR}/k8s/report.json")"
  _stub_kubescape 1
  DRY_RUN=true PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "${status}" -eq 0 ]
  [ ! -s "${KUBESCAPE_ARGV}" ]
  [[ "${output}" == *"dry run: nothing scanned"* ]]
  [[ "${output}" == *"scan framework nsa,mitre"* ]]
  [ "$(cat "${SEC_OUTPUT_DIR}/k8s/report.json")" = "${before}" ]
  [ -s "${SEC_OUTPUT_DIR}/k8s/kubescape.sarif" ]
  rm -rf "${BATS_TEST_TMPDIR}/fresh"
  DRY_RUN=true PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${BATS_TEST_TMPDIR}/fresh"
  [ "${status}" -eq 0 ]
  [ ! -e "${BATS_TEST_TMPDIR}/fresh/k8s/report.json" ]
  [ ! -e "${BATS_TEST_TMPDIR}/fresh/k8s/k8s.sarif" ]
}

@test "KUBESCAPE_VERBOSE=1 appends -v (per-resource control failures) to the invocation" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  _stub_kubescape 0
  root="$(_repo)"
  KUBESCAPE_VERBOSE=1 PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "${status}" -eq 0 ]
  # verbose is opt-in: with the flag set, Kubescape's -v lands on the argv (a token
  # match, so a "-v" inside a temp path can't false-positive).
  grep -qE '(^| )-v( |$)' "${KUBESCAPE_ARGV}"
}

@test "verbose is off by default: no -v on the invocation unless KUBESCAPE_VERBOSE=1" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  _stub_kubescape 0
  root="$(_repo)"
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "${status}" -eq 0 ]
  # opt-in only: a plain run must not carry -v. Plain `grep` + `return 1` (not a bare
  # `!`, SC2314) so the negative guard can't be masked by a later passing assertion.
  if grep -qE '(^| )-v( |$)' "${KUBESCAPE_ARGV}"; then
    echo "-v present with KUBESCAPE_VERBOSE unset: verbose must be opt-in" >&2
    return 1
  fi
}

# ---- exceptions ------------------------------------------------------------

@test "no manifests is SKIPPED (exit 3), not ERROR" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  _stub_kubescape 0
  mkdir -p "${BATS_TEST_TMPDIR}/empty-repo"
  PROJECT_ROOT="${BATS_TEST_TMPDIR}/empty-repo" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "${status}" -eq 3 ]
  [ "$(jq -r '.status' "${SEC_OUTPUT_DIR}/k8s/report.json")" = "SKIPPED" ]
}

@test "results kubescape excepted (accepted suppression) are dropped from the SARIF, counted, and kept in the scan's own report" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  _stub_kubescape 0
  root="$(_repo)"
  cat >"${BATS_TEST_TMPDIR}/fixture.sarif" <<'EOF'
{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"kubescape","rules":[{"id":"C-0270"},{"id":"C-0271"}]}},
 "results":[
  {"ruleId":"C-0270","message":{"text":"excepted"},"suppressions":[{"kind":"external","status":"accepted"}]},
  {"ruleId":"C-0271","message":{"text":"plain"}},
  {"ruleId":"C-0271","message":{"text":"under review"},"suppressions":[{"kind":"external","status":"underReview"}]}]}]}
EOF
  KUBESCAPE_SARIF_FIXTURE="${BATS_TEST_TMPDIR}/fixture.sarif" PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "${status}" -eq 0 ]
  merged="${SEC_OUTPUT_DIR}/k8s/k8s.sarif"
  jq -e '.version == "2.1.0" and (.runs | length) == 1' "${merged}"
  jq -e '[.runs[].results[].message.text] == ["plain", "under review"]' "${merged}"
  jq -e '.runs[0].tool.driver.rules | length == 2' "${merged}" # the rest of the run is intact
  [[ "${output}" == *"1 result(s) excepted by exceptions.kubescape"* ]]
  [ "$(jq -r '.excepted_results' "${SEC_OUTPUT_DIR}/k8s/report.json")" = "1" ]
  # the scan's own SARIF, beside the merged one, is left as kubescape wrote it
  [ "$(jq '.runs[0].results | length' "${SEC_OUTPUT_DIR}/k8s/kubescape.sarif")" -eq 3 ]
}

@test "with no excepted result the SARIF is merged as before and nothing is logged or added to the report" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  _stub_kubescape 0
  root="$(_repo)"
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "${status}" -eq 0 ]
  [[ "${output}" != *"excepted by"* ]]
  jq -e 'has("excepted_results") | not' "${SEC_OUTPUT_DIR}/k8s/report.json"
}

# ---- what the scan left out, and what the JSON report knows --------------------

# _cov JSON — run the scan with the stand-in's scanCoverage set; RED/INCOMPLETE tests share it.
_cov() {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  _stub_kubescape 0
  root="$(_repo)"
  KUBESCAPE_COVERAGE="$1" PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}" "${@:2}"
}

_skipped_cov() {
  printf '%s' '{"skippedManifests":[{"path":"'"${BATS_TEST_TMPDIR}"'/repo/k8s/pod.yaml","reason":"parse error: document 1: yaml: line 3: bad"}],"coverageScore":95,"evaluatedControls":30,"totalControls":30,"degraded":true}'
}

@test "a skipped manifest without a finding is INCOMPLETE, exit 3, an empty SARIF, the file named in a warning" {
  _cov "$(_skipped_cov)"
  [ "${status}" -eq 3 ]
  [ "$(jq -r '.status' "${SEC_OUTPUT_DIR}/k8s/report.json")" = "INCOMPLETE" ]
  [ "$(jq -r '.unscanned_count' "${SEC_OUTPUT_DIR}/k8s/report.json")" = "1" ]
  [ "$(jq -r '.unscanned[0].path' "${SEC_OUTPUT_DIR}/k8s/report.json")" = "k8s/pod.yaml" ]
  jq -e '.unscanned[0].reason | startswith("parse error")' "${SEC_OUTPUT_DIR}/k8s/report.json"
  jq -e '.runs == []' "${SEC_OUTPUT_DIR}/k8s/k8s.sarif"
  [[ "${output}" == *"k8s/pod.yaml"* ]]
  [[ "${output}" == *".kubescapeignore"* ]]
  [[ "${output}" != *"k8s-scan clean"* ]]
}

@test "a skipped manifest with a finding is RED with the same warning, exit 3 also for an advisory caller" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  _stub_kubescape 0
  root="$(_repo)"
  _two_results
  KUBESCAPE_SARIF_FIXTURE="${BATS_TEST_TMPDIR}/two.sarif" KUBESCAPE_COVERAGE="$(_skipped_cov)" PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "${status}" -eq 3 ]
  [ "$(jq -r '.status' "${SEC_OUTPUT_DIR}/k8s/report.json")" = "RED" ]
  [ "$(jq -r '.unscanned_count' "${SEC_OUTPUT_DIR}/k8s/report.json")" = "1" ]
  [[ "${output}" == *"k8s/pod.yaml"* ]]
}

@test "fewer controls evaluated than exist, or degraded true, is INCOMPLETE" {
  _cov '{"skippedManifests":[],"evaluatedControls":20,"totalControls":30}'
  [ "$(jq -r '.status' "${SEC_OUTPUT_DIR}/k8s/report.json")" = "INCOMPLETE" ]
  _cov '{"skippedManifests":[],"evaluatedControls":30,"totalControls":30,"degraded":true}'
  [ "$(jq -r '.status' "${SEC_OUTPUT_DIR}/k8s/report.json")" = "INCOMPLETE" ]
  _cov '{"skippedManifests":[],"evaluatedControls":30,"totalControls":30,"degraded":false}'
  [ "$(jq -r '.status' "${SEC_OUTPUT_DIR}/k8s/report.json")" = "GREEN" ]
}

@test "policyDegradations (the exceptions did not load) is ERROR" {
  _cov '{"skippedManifests":[],"policyDegradations":[{"component":"exceptions","reason":"[]armotypes.PostureExceptionPolicy: bad"}],"degraded":true,"coverageScore":95,"evaluatedControls":30,"totalControls":30}'
  _assert_error
  [[ "${output}" == *"exceptions"* ]]
}

@test "a policyDegradation of controlInputs is INCOMPLETE when nothing was found, and the warning names the component" {
  _cov '{"skippedManifests":[],"policyDegradations":[{"component":"controlInputs","reason":"error opening none.json file"}],"degraded":true,"coverageScore":95,"evaluatedControls":30,"totalControls":30}'
  [ "${status}" -eq 3 ]
  r="${SEC_OUTPUT_DIR}/k8s/report.json"
  [ "$(jq -r '.status' "${r}")" = "INCOMPLETE" ]
  [ "$(jq -r '.degradations[0].component' "${r}")" = "controlInputs" ]
  jq -e '.runs == []' "${SEC_OUTPUT_DIR}/k8s/k8s.sarif"
  [[ "${output}" == *"controlInputs"* ]]
  [[ "${output}" != *"exceptions file"* ]]
  _cov '{"skippedManifests":[],"policyDegradations":[{"component":"somethingElse","reason":"x"}],"degraded":true,"evaluatedControls":30,"totalControls":30}'
  [ "$(jq -r '.status' "${SEC_OUTPUT_DIR}/k8s/report.json")" = "INCOMPLETE" ]
  [[ "${output}" == *"somethingElse"* ]]
}

@test "a policyDegradation entry of an unknown shape is ERROR" {
  _cov '{"skippedManifests":[],"policyDegradations":["a plain string"],"degraded":true,"evaluatedControls":30,"totalControls":30}'
  _assert_error
  _cov '{"skippedManifests":[],"policyDegradations":[{"reason":"no component"}],"degraded":true,"evaluatedControls":30,"totalControls":30}'
  _assert_error
  _cov '{"skippedManifests":[],"policyDegradations":[7],"degraded":true,"evaluatedControls":30,"totalControls":30}'
  _assert_error
}

@test "a scanCoverage that is not an object is ERROR" {
  _cov '"yes"'
  _assert_error
}

@test "the findings are counted in the JSON; the ones the SARIF lacks are named" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  _stub_kubescape 0
  root="$(_repo)"
  _two_results
  cat >"${BATS_TEST_TMPDIR}/three.json" <<'EOF'
{"results":[{"resourceID":"a","controls":[{"controlID":"C-0271","status":{"status":"failed"}},{"controlID":"C-0271","status":{"status":"failed"}}]},
 {"resourceID":"b","controls":[{"controlID":"C-0035","status":{"status":"failed"}},{"controlID":"C-0270","status":{"status":"passed","subStatus":"w/exceptions"}}]}]}
EOF
  KUBESCAPE_SARIF_FIXTURE="${BATS_TEST_TMPDIR}/two.sarif" KUBESCAPE_JSON_FIXTURE="${BATS_TEST_TMPDIR}/three.json" PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "${status}" -eq 0 ]
  r="${SEC_OUTPUT_DIR}/k8s/report.json"
  [ "$(jq -r '.status' "${r}")" = "RED" ]
  [ "$(jq -r '.results' "${r}")" = "3" ]
  [ "$(jq -r '.excepted_results' "${r}")" = "1" ]
  [ "$(jq -r '.not_in_sarif' "${r}")" = "1" ]
  [ "$(jq -c '.not_in_sarif_controls' "${r}")" = '["C-0035"]' ]
  [[ "${output}" == *"C-0035"* ]]
}

@test "findings in the JSON with an empty SARIF are RED" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  _stub_kubescape 0
  root="$(_repo)"
  printf '%s' '{"results":[{"resourceID":"a","controls":[{"controlID":"C-0035","status":{"status":"failed"}}]}]}' >"${BATS_TEST_TMPDIR}/one.json"
  KUBESCAPE_JSON_FIXTURE="${BATS_TEST_TMPDIR}/one.json" PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "${status}" -eq 0 ]
  [ "$(jq -r '.status' "${SEC_OUTPUT_DIR}/k8s/report.json")" = "RED" ]
  [ "$(jq -r '.results' "${SEC_OUTPUT_DIR}/k8s/report.json")" = "1" ]
}

@test "a SARIF with more results than the JSON has findings is ERROR: the reports do not belong together" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  _stub_kubescape 0
  root="$(_repo)"
  _two_results
  printf '%s' '{"results":[]}' >"${BATS_TEST_TMPDIR}/none.json"
  KUBESCAPE_SARIF_FIXTURE="${BATS_TEST_TMPDIR}/two.sarif" KUBESCAPE_JSON_FIXTURE="${BATS_TEST_TMPDIR}/none.json" PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  _assert_error
}

@test "a SARIF without a run, a run without a results list, or a JSON without a results list is ERROR" {
  root="$(_repo)"
  printf '%s' '{"version":"2.1.0","runs":[]}' >"${BATS_TEST_TMPDIR}/norun.sarif"
  printf '%s' '{"version":"2.1.0","runs":[{"tool":{}}]}' >"${BATS_TEST_TMPDIR}/noresults.sarif"
  printf '%s' '{"version":"2.1.0","runs":"x"}' >"${BATS_TEST_TMPDIR}/strings.sarif"
  for f in norun noresults strings; do
    SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out-${f}"
    _stub_kubescape 0
    KUBESCAPE_SARIF_FIXTURE="${BATS_TEST_TMPDIR}/${f}.sarif" PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
    echo "case ${f}: status ${status}" >&2
    _assert_error
  done
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out-json"
  _stub_kubescape 0
  printf '%s' '{"risk_score":0}' >"${BATS_TEST_TMPDIR}/nolist.json"
  KUBESCAPE_JSON_FIXTURE="${BATS_TEST_TMPDIR}/nolist.json" PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  _assert_error
}

@test "a run that stops early leaves no earlier result: the report says ERROR, the raw reports are gone" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  _stub_kubescape 0
  root="$(_repo)"
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "$(jq -r '.status' "${SEC_OUTPUT_DIR}/k8s/report.json")" = "GREEN" ]
  [ -s "${SEC_OUTPUT_DIR}/k8s/kubescape.sarif" ]
  : >"${root}/.kubescapeignore.real"
  ln -s .kubescapeignore.real "${root}/.kubescapeignore"
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "${status}" -ne 0 ]
  [ "$(jq -r '.status' "${SEC_OUTPUT_DIR}/k8s/report.json")" = "ERROR" ]
  [ "$(jq -r '.reason' "${SEC_OUTPUT_DIR}/k8s/report.json")" = "the run did not finish" ]
  [ ! -e "${SEC_OUTPUT_DIR}/k8s/kubescape.sarif" ]
  [ ! -e "${SEC_OUTPUT_DIR}/k8s/kubescape.json" ]
  jq -e '.runs == []' "${SEC_OUTPUT_DIR}/k8s/k8s.sarif"
}

@test "a .kubescapeignore at the scanned root is logged with its pattern count and put in the report" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  _stub_kubescape 0
  root="$(_repo)"
  printf '# why\ncharts/\n\n# another\nfoo.yaml\n' >"${root}/.kubescapeignore"
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "${status}" -eq 0 ]
  [ "$(jq -r '.ignore_patterns' "${SEC_OUTPUT_DIR}/k8s/report.json")" = "2" ]
  [[ "${output}" == *"2 pattern(s)"* ]]
  rm -f "${root}/.kubescapeignore"
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  jq -e 'has("ignore_patterns") | not' "${SEC_OUTPUT_DIR}/k8s/report.json"
}

@test "paths and reasons from scanned files lose control characters, :: and ##[ before the log and the report" {
  esc="$(printf '\033')"
  # the JSON carries the escape character as \u001b, as Kubescape would write it
  _cov '{"skippedManifests":[{"path":"'"${BATS_TEST_TMPDIR}"'/repo/::error::x\u001b[31m.yaml","reason":"##[error]bad\u001b[0m::warning::y"}],"evaluatedControls":30,"totalControls":30}'
  [ "${status}" -eq 3 ]
  [ "$(jq -r '.unscanned_count' "${SEC_OUTPUT_DIR}/k8s/report.json")" = "1" ]
  [[ "${output}" == *"error x"*"error]bad"*"warning y"* ]]
  for text in "${output}" "$(cat "${SEC_OUTPUT_DIR}/k8s/report.json")" "$(jq -r '.unscanned[0].reason' "${SEC_OUTPUT_DIR}/k8s/report.json")"; do
    [[ "${text}" != *"::"* ]]
    [[ "${text}" != *"##["* ]]
    [[ "${text}" != *"${esc}"* ]]
  done
}

@test "RED with something not scanned writes the SARIF without runs, with a SARIF result too" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  _stub_kubescape 0
  root="$(_repo)"
  printf '%s' '{"results":[{"resourceID":"a","controls":[{"controlID":"C-0035","status":{"status":"failed"}}]}]}' >"${BATS_TEST_TMPDIR}/one.json"
  KUBESCAPE_COVERAGE="$(_skipped_cov)" KUBESCAPE_JSON_FIXTURE="${BATS_TEST_TMPDIR}/one.json" PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "${status}" -eq 3 ]
  [ "$(jq -r '.status' "${SEC_OUTPUT_DIR}/k8s/report.json")" = "RED" ]
  jq -e '.runs == []' "${SEC_OUTPUT_DIR}/k8s/k8s.sarif"
  _two_results
  KUBESCAPE_COVERAGE="$(_skipped_cov)" KUBESCAPE_SARIF_FIXTURE="${BATS_TEST_TMPDIR}/two.sarif" PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "$(jq -r '.status' "${SEC_OUTPUT_DIR}/k8s/report.json")" = "RED" ]
  jq -e '.runs == []' "${SEC_OUTPUT_DIR}/k8s/k8s.sarif"
  # nothing left out: the empty run stays, as before
  KUBESCAPE_JSON_FIXTURE="${BATS_TEST_TMPDIR}/one.json" PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  jq -e '.runs | length == 1' "${SEC_OUTPUT_DIR}/k8s/k8s.sarif"
}

@test "without jq the run stops with the normal message and report.json is valid JSON with ERROR" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  root="$(_repo)"
  farm="${BATS_TEST_TMPDIR}/farm"
  mkdir -p "${farm}"
  for f in /usr/bin/*; do [ "${f##*/}" = jq ] || ln -sf "${f}" "${farm}/${f##*/}"; done
  ln -sf "$(command -v yq)" "${farm}/yq"
  PATH="${farm}" run -127 /usr/bin/env PROJECT_ROOT="${root}" /usr/bin/bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "${status}" -ne 0 ]
  [[ "${output}" == *"jq is not installed"* ]]
  # parsed with the real jq, from outside the farm
  [ "$(jq -r '.status' "${SEC_OUTPUT_DIR}/k8s/report.json")" = "ERROR" ]
}

@test "the merged SARIF is put in place last: a run that stops while the report is written leaves the empty one" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  _stub_kubescape 0
  root="$(_repo)"
  real="$(command -v jq)"
  cat >"${BATS_TEST_TMPDIR}/bin/jq" <<EOF
#!/usr/bin/env bash
case "\$*" in *"--argjson unscanned_count"*) exit 1 ;; esac
exec "${real}" "\$@"
EOF
  chmod +x "${BATS_TEST_TMPDIR}/bin/jq"
  _two_results
  KUBESCAPE_SARIF_FIXTURE="${BATS_TEST_TMPDIR}/two.sarif" PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "${status}" -ne 0 ]
  jq -e '.runs == []' "${SEC_OUTPUT_DIR}/k8s/k8s.sarif"
  [ "$(jq -r '.status' "${SEC_OUTPUT_DIR}/k8s/report.json")" = "ERROR" ]
  [ "$(jq -r '.reason' "${SEC_OUTPUT_DIR}/k8s/report.json")" = "the run did not finish" ]
}

@test "removing a command sequence cannot build a new one" {
  _cov '{"skippedManifests":[{"path":"'"${BATS_TEST_TMPDIR}"'/repo/####[[add-mask]x","reason":":##[:error"}],"evaluatedControls":30,"totalControls":30}'
  [ "${status}" -eq 3 ]
  for text in "${output}" "$(cat "${SEC_OUTPUT_DIR}/k8s/report.json")"; do
    [[ "${text}" != *"::"* ]]
    [[ "${text}" != *"##["* ]]
  done
  [[ "${output}" == *"add-mask"* ]]
}

@test "a control ID from the SARIF is cleaned too" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  _stub_kubescape 0
  root="$(_repo)"
  printf '%s' '{"version":"2.1.0","runs":[{"results":[]}]}' >"${BATS_TEST_TMPDIR}/e.sarif"
  printf '%s' '{"results":[{"resourceID":"a","controls":[{"controlID":"::error::x","status":{"status":"failed"}}]}]}' >"${BATS_TEST_TMPDIR}/j.json"
  KUBESCAPE_SARIF_FIXTURE="${BATS_TEST_TMPDIR}/e.sarif" KUBESCAPE_JSON_FIXTURE="${BATS_TEST_TMPDIR}/j.json" PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "${status}" -eq 0 ]
  [[ "${output}" != *"::"* ]]
  [[ "$(cat "${SEC_OUTPUT_DIR}/k8s/report.json")" != *"::"* ]]
}

@test "the .kubescapeignore pattern count is logged before the scan, so an error run shows it too" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  _stub_kubescape 1
  root="$(_repo)"
  printf '*\n' >"${root}/.kubescapeignore"
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"1 pattern(s)"* ]]
}

@test "INCOMPLETE for fewer controls evaluated says how many, and the report has both numbers" {
  _cov '{"skippedManifests":[],"evaluatedControls":20,"totalControls":30}'
  [ "${status}" -eq 3 ]
  r="${SEC_OUTPUT_DIR}/k8s/report.json"
  [ "$(jq -r '.status' "${r}")" = "INCOMPLETE" ]
  [ "$(jq -r '.evaluated_controls' "${r}")" = "20" ]
  [ "$(jq -r '.total_controls' "${r}")" = "30" ]
  [[ "${output}" == *"20 of 30 controls evaluated"* ]]
}

@test "the controlInputs advice offers a new run" {
  _cov '{"skippedManifests":[],"policyDegradations":[{"component":"controlInputs","reason":"x"}],"degraded":true,"evaluatedControls":30,"totalControls":30}'
  [[ "${output}" == *"run it again if the download failed"* ]]
}

@test "no .tmp file stays in the output folder after an ERROR or a stop" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  _stub_kubescape 0
  root="$(_repo)"
  # a stop while the report is written leaves temporary files; the next run removes them
  real="$(command -v jq)"
  cat >"${BATS_TEST_TMPDIR}/bin/jq" <<EOF
#!/usr/bin/env bash
case "\$*" in *"--argjson unscanned_count"*) exit 1 ;; esac
exec "${real}" "\$@"
EOF
  chmod +x "${BATS_TEST_TMPDIR}/bin/jq"
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "${status}" -ne 0 ]
  rm -f "${BATS_TEST_TMPDIR}/bin/jq"
  _stub_kubescape 1
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "${status}" -eq 1 ]
  [ -z "$(find "${SEC_OUTPUT_DIR}" -name '*.tmp' -o -name 'jq.err')" ]
  # the ERROR after the merge (the SARIF has more results than the JSON)
  _stub_kubescape 0
  _two_results
  printf '%s' '{"results":[]}' >"${BATS_TEST_TMPDIR}/none.json"
  KUBESCAPE_SARIF_FIXTURE="${BATS_TEST_TMPDIR}/two.sarif" KUBESCAPE_JSON_FIXTURE="${BATS_TEST_TMPDIR}/none.json" PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "${status}" -eq 1 ]
  [ -z "$(find "${SEC_OUTPUT_DIR}" -name '*.tmp' -o -name 'jq.err')" ]
}

# ---- what a file of the project may do, and the exit codes -------------------

@test "without SCAN_ADVISORY a finding exits 1; another value than a yes or no exits 2" {
  _stub_kubescape 0
  root="$(_repo)"
  _two_results
  export KUBESCAPE_SARIF_FIXTURE="${BATS_TEST_TMPDIR}/two.sarif"
  SCAN_ADVISORY="" PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${BATS_TEST_TMPDIR}/out"
  [ "${status}" -eq 1 ]
  SCAN_ADVISORY=maybe PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${BATS_TEST_TMPDIR}/out"
  [ "${status}" -eq 2 ]
}

@test "the exceptions come from exceptions.kubescape, and a list is always passed; skip annotations are off" {
  _stub_kubescape 0
  root="$(_repo)"
  # shellcheck disable=SC2016 # the stub expands it
  sed -i '2i prev=""; for a in "$@"; do [ "$prev" != --exceptions ] || cp "$a" "$BATS_TEST_TMPDIR/exceptions"; prev="$a"; done' "${BATS_TEST_TMPDIR}/bin/kubescape"
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${BATS_TEST_TMPDIR}/out"
  [ "${status}" -eq 0 ]
  grep -qF -- '--honor-inline-exceptions=false' "${KUBESCAPE_ARGV}"
  [ "$(cat "${BATS_TEST_TMPDIR}/exceptions")" = "[]" ]
  echo 'exceptions: {kubescape: [{id: C-0270, reason: r}, {id: C-0004, reason: r}]}' >"${BATS_TEST_TMPDIR}/c.yaml"
  CONFIG_FILE="${BATS_TEST_TMPDIR}/c.yaml" PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${BATS_TEST_TMPDIR}/out"
  [ "$(jq -c '[.[].posturePolicies[].controlID]' "${BATS_TEST_TMPDIR}/exceptions")" = '["C-0270","C-0004"]' ]
  jq -e 'all(.[]; .actions == ["disable"])' "${BATS_TEST_TMPDIR}/exceptions"
}

@test "an exception with resources names each one exactly: anchored, escaped, one policy for each" {
  _stub_kubescape 0
  root="$(_repo)"
  # shellcheck disable=SC2016 # the stub expands it
  sed -i '2i prev=""; for a in "$@"; do [ "$prev" != --exceptions ] || cp "$a" "$BATS_TEST_TMPDIR/exceptions"; prev="$a"; done' "${BATS_TEST_TMPDIR}/bin/kubescape"
  cat >"${BATS_TEST_TMPDIR}/c.yaml" <<'YAML'
exceptions:
  kubescape:
    - {id: C-0015, reason: r, resources: [{kind: Role, name: a.b-c, namespace: ns}, {kind: Role, name: "system:x"}, {kind: ClusterRole, name: "a*+?()|[]{}^$\\b"}]}
    - {id: C-0270, reason: r}
YAML
  CONFIG_FILE="${BATS_TEST_TMPDIR}/c.yaml" PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${BATS_TEST_TMPDIR}/out"
  [ "${status}" -eq 0 ]
  [ "$(jq -c '[.[] | [.posturePolicies[].controlID, .resources[].attributes]]' "${BATS_TEST_TMPDIR}/exceptions")" = \
    '[["C-0015",{"kind":"^Role$","name":"^a\\.b-c$","namespace":"^ns$"}],["C-0015",{"kind":"^Role$","name":"^system:x$"}],["C-0015",{"kind":"^ClusterRole$","name":"^a\\*\\+\\?\\(\\)\\|\\[\\]\\{\\}\\^\\$\\\\b$"}],["C-0270",{"kind":".*"}]]' ]
}

@test "without run.sh a binding or a pattern in resources stops the scan too, exit 2" {
  _stub_kubescape 0
  root="$(_repo)"
  local bad
  for bad in '{kind: rolebinding, name: a}' '{kind: User, name: a}' '{kind: Deployment, name: ".*"}' '{kind: Role, name: ""}'; do
    echo "exceptions: {kubescape: [{id: C-0015, reason: r, resources: [${bad}]}]}" >"${BATS_TEST_TMPDIR}/c.yaml"
    CONFIG_FILE="${BATS_TEST_TMPDIR}/c.yaml" PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${BATS_TEST_TMPDIR}/out"
    [ "${status}" -eq 2 ] || { echo "${bad}: ${status}"; return 1; }
    [[ "${output}" == *"exceptions.kubescape: "* ]]
  done
  [ ! -s "${KUBESCAPE_ARGV}" ]
}

@test "without run.sh a misspelt resources stops the scan, instead of excepting the control everywhere" {
  _stub_kubescape 0
  root="$(_repo)"
  local key
  for key in resource Resources; do
    echo "exceptions: {kubescape: [{id: C-0015, reason: r, ${key}: [{kind: Role, name: a}]}]}" >"${BATS_TEST_TMPDIR}/c.yaml"
    CONFIG_FILE="${BATS_TEST_TMPDIR}/c.yaml" PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${BATS_TEST_TMPDIR}/out"
    [ "${status}" -eq 2 ] || { echo "${key}: ${status}"; return 1; }
    [[ "${output}" == *"exceptions.kubescape: "* ]]
  done
  [ ! -s "${KUBESCAPE_ARGV}" ]
}

@test "a resource of an exception that excepted no finding is warned about, and the scan does not fail for it" {
  _stub_kubescape 0
  root="$(_repo)"
  cat >"${BATS_TEST_TMPDIR}/c.yaml" <<'YAML'
exceptions:
  kubescape:
    - {id: C-0015, reason: r, resources: [{kind: Role, name: used, namespace: ns}, {kind: Role, name: gone}]}
    - {id: C-0270, reason: r}
YAML
  printf '%s' '{"results":[{"resourceID":"a","controls":[{"controlID":"C-0015","status":{"status":"passed","subStatus":"w/exceptions"},"rules":[{"exception":[{"name":"exceptions.kubescape C-0015 for Role ns/used"}]}]}]}]}' >"${BATS_TEST_TMPDIR}/used.json"
  KUBESCAPE_JSON_FIXTURE="${BATS_TEST_TMPDIR}/used.json" CONFIG_FILE="${BATS_TEST_TMPDIR}/c.yaml" PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${BATS_TEST_TMPDIR}/out"
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"exceptions.kubescape C-0015 for Role gone excepted no finding"* ]]
  [[ "${output}" != *"ns/used excepted no finding"* && "${output}" != *"C-0270 excepted no"* ]]
}

@test "a .kubescapeignore that is a link stops the scan; the patterns of a file are named, cleaned" {
  _stub_kubescape 0
  root="$(_repo)"
  printf '# c\na/*\n::error::b\r\n' >"${root}/.kubescapeignore"
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${BATS_TEST_TMPDIR}/out"
  [[ "${output}" == *"2 pattern(s)"*"not scanned: a/*"$'\n'*"not scanned:  error b"* ]]
  [[ "${output}" != *"::error::b"* && "${output}" != *$'\r'* ]]
  mv "${root}/.kubescapeignore" "${BATS_TEST_TMPDIR}/elsewhere"
  ln -s "${BATS_TEST_TMPDIR}/elsewhere" "${root}/.kubescapeignore"
  : >"${KUBESCAPE_ARGV}"
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${BATS_TEST_TMPDIR}/out"
  [ "${status}" -eq 2 ]
  [ ! -s "${KUBESCAPE_ARGV}" ]
}

@test "a kustomization that names something outside the project stops the scan" {
  _stub_kubescape 0
  root="$(_repo)"
  mkdir -p "${root}/k"
  : >"${root}/k/pod.yaml"
  local -a bad=('resources: [pod.yaml, "https://h.example/x.yaml"]' 'bases: [github.com/o/r//d?ref=v1]' 'components: ["git@h.example:o/r"]'
    'patches: [{path: "https://h.example/p.yaml"}]' 'configMapGenerator: [{name: a, files: ["https://h.example/f"]}]' 'resources: [')
  for text in "${bad[@]}"; do
    for name in kustomization.yaml kustomization.yml Kustomization; do
      printf '%s\n' "${text}" >"${root}/k/${name}"
      PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${BATS_TEST_TMPDIR}/out"
      echo "${text}: ${status} ${output}"
      [ "${status}" -eq 2 ]
      rm "${root}/k/${name}"
    done
  done
  [ ! -s "${KUBESCAPE_ARGV}" ]
  printf '%s\n' 'resources: [pod.yaml]' 'commonAnnotations: {a: "https://h.example"}' 'patches: [{patch: "- op: add\n  value: https://h.example"}]' >"${root}/k/kustomization.yaml"
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${BATS_TEST_TMPDIR}/out"
  [ "${status}" -eq 0 ]
}

@test "a report without a resource is SKIPPED, exit 3" {
  _stub_kubescape 0
  root="$(_repo)"
  echo '{"results":[]}' >"${BATS_TEST_TMPDIR}/none.json"
  KUBESCAPE_JSON_FIXTURE="${BATS_TEST_TMPDIR}/none.json" PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${BATS_TEST_TMPDIR}/out"
  [ "${status}" -eq 3 ]
  [ "$(jq -r .status "${BATS_TEST_TMPDIR}/out/k8s/report.json")" = SKIPPED ]
}

@test "Kubescape's own output cannot inject a command into the log" {
  _stub_kubescape 0
  root="$(_repo)"
  sed -i '2i printf "a\\r::error::b ##[c\\n" >&2' "${BATS_TEST_TMPDIR}/bin/kubescape"
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${BATS_TEST_TMPDIR}/out"
  [[ "${output}" == *"a  error b"* ]]
  [[ "${output}" != *"::error::b"* && "${output}" != *$'\r'* && "${output}" != *"##["* ]]
}

@test "a block scalar is an address too: Kustomize trims it before it runs git fetch" {
  _stub_kubescape 0
  root="$(_repo)"
  mkdir "${root}/k"
  : >"${root}/k/pod.yaml"
  for field in resources bases components configurations; do
    printf '%s: [pod.yaml]\n' "${field}" >"${root}/k/kustomization.yaml"
    PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${BATS_TEST_TMPDIR}/out"
    [ "${status}" -eq 0 ]
    for text in 'https://h.example/o/r' 'github.com/o/r'; do
      printf '%s:\n- |\n  %s\n' "${field}" "${text}" >"${root}/k/kustomization.yaml"
      PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${BATS_TEST_TMPDIR}/out"
      [ "${status}" -eq 2 ]
    done
  done
  printf 'patches:\n- path: |\n\n    https://h.example/p.yaml\n' >"${root}/k/kustomization.yaml"
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${BATS_TEST_TMPDIR}/out"
  [ "${status}" -eq 2 ]
}

@test "a link out of a chart, a manifest that is a link out of the project and a kustomization's path out of it stop the scan" {
  root="$(_repo)"
  mkdir -p "${root}/k" "${root}/c" "${BATS_TEST_TMPDIR}/outside"
  : >"${root}/k/pod.yaml"
  : >"${BATS_TEST_TMPDIR}/outside/a.yaml"
  _refused() {
    _stub_kubescape 0
    PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${BATS_TEST_TMPDIR}/out"
    [ "${status}" -eq 2 ]
    [[ "${output}" == *"$1"* ]]
    [ ! -s "${KUBESCAPE_ARGV}" ]
  }
  ln -s ../k/pod.yaml "${root}/c/in.yaml"
  _stub_kubescape 0
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${BATS_TEST_TMPDIR}/out"
  [ "${status}" -eq 0 ]
  printf 'name: c\n' >"${root}/c/Chart.yaml"
  _refused "c/in.yaml is a link out of its chart"
  rm "${root}/c/in.yaml"
  ln -s "${BATS_TEST_TMPDIR}/outside/a.yaml" "${root}/k/out.yaml"
  _refused "k/out.yaml is a link out of the project"
  rm "${root}/k/out.yaml"
  echo 'resources: [../../outside]' >"${root}/k/kustomization.yaml"
  _refused "../../outside is outside the project"
  rm "${root}/k/kustomization.yaml" "${root}/c/Chart.yaml"
  printf 'name: c\n' >"${root}/c/meta.yaml"
  ln -s meta.yaml "${root}/c/Chart.yaml"
  _refused "c/Chart.yaml is a link out of its chart, or a linked Chart.yaml"
  rm "${root}/Chart.yaml" "${root}/k/pod.yaml" # the linked one is the only sign of Kubernetes
  _refused "c/Chart.yaml is a link out of its chart, or a linked Chart.yaml"
}

@test "a kustomization is refused before Kubescape: another spelling of a key, a folder named like a host, node_modules" {
  root="$(_repo)"
  mkdir -p "${root}/k/github.com/o/r" "${root}/node_modules/x"
  echo 'resources: []' | tee "${root}/k/github.com/o/r/kustomization.yaml" >"${root}/node_modules/x/kustomization.yaml"
  for text in 'Resources: [github.com/o/r]' 'Resources: [../../outside]' 'resources: [github.com/o/r]' 'resources: [../node_modules/x]' 'unknown: 1'; do
    echo "${text}" >"${root}/k/kustomization.yaml"
    _stub_kubescape 0
    PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${BATS_TEST_TMPDIR}/out"
    echo "${text}: ${status} ${output}"
    [ "${status}" -eq 2 ]
    [[ "${output}" == *"k/kustomization.yaml: "* ]]
    [ ! -s "${KUBESCAPE_ARGV}" ]
  done
}

@test "Kubescape runs without a network: closed proxies, and a call of git or another fetching program refuses the result" {
  _stub_kubescape 0
  root="$(_repo)"
  sed -i '2i env >"${KUBESCAPE_ARGV}.env"; [ -z "${CALLS:-}" ] || "${CALLS}" fetch https://h.example || true' "${BATS_TEST_TMPDIR}/bin/kubescape"
  NO_PROXY='*' no_proxy='*' HTTPS_PROXY=http://h.example PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${BATS_TEST_TMPDIR}/out"
  [ "${status}" -eq 0 ]
  for name in HTTP_PROXY HTTPS_PROXY ALL_PROXY http_proxy https_proxy all_proxy; do grep -qx "${name}=http://127.0.0.1:9" "${KUBESCAPE_ARGV}.env"; done
  for name in NO_PROXY no_proxy; do grep -qx "${name}=" "${KUBESCAPE_ARGV}.env"; done
  cp "${BATS_TEST_TMPDIR}/bin/kubescape" "${BATS_TEST_TMPDIR}/fetches"
  # what the real one does in a checkout
  sed -i 's|fetch https://h.example|rev-parse --is-inside-work-tree|' "${BATS_TEST_TMPDIR}/bin/kubescape"
  CALLS=git PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${BATS_TEST_TMPDIR}/out"
  [ "${status}" -eq 0 ]
  cp "${BATS_TEST_TMPDIR}/fetches" "${BATS_TEST_TMPDIR}/bin/kubescape"
  for tool in git ssh curl wget hg helm; do
    CALLS="${tool}" PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${BATS_TEST_TMPDIR}/out"
    [ "${status}" -eq 2 ]
    [[ "${output}" == *"${tool} was called: this scan has no network"*"Kubescape called ${tool}, which"*"this result does not count"* ]]
    [ "$(jq -r .status "${BATS_TEST_TMPDIR}/out/k8s/report.json")" = ERROR ]
  done
}

@test "the frameworks come from the pinned files; a missing one is exit 127, another content exit 2, never a scan" {
  _stub_kubescape 0
  root="$(_repo)"
  sed -i '2i p=""; for a in "$@"; do [ "$p" != --use-artifacts-from ] || cp -R "$a" "${KUBESCAPE_ARGV}.d"; p="$a"; done' "${BATS_TEST_TMPDIR}/bin/kubescape"
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${BATS_TEST_TMPDIR}/out"
  [ "${status}" -eq 0 ]
  [[ "$(cat "${KUBESCAPE_ARGV}")" == *" --keep-local "* ]]
  [ "$(jq -r .name "${KUBESCAPE_ARGV}.d/nsa.json" "${KUBESCAPE_ARGV}.d/mitre.json" | xargs)" = "nsa mitre" ]
  [ "$(jq -c . "${KUBESCAPE_ARGV}.d/controls-inputs.json")" = '{"a":["b"]}' ]
  : >"${KUBESCAPE_ARGV}"
  echo x >>"${TOOLS_DIR}/opt/kubescape-mitre-v1/kubescape-mitre"
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${BATS_TEST_TMPDIR}/out"
  [ "${status}" -eq 2 ]
  [[ "${output}" == *"kubescape-mitre does not match its pin"* ]]
  rm "${TOOLS_DIR}/opt/kubescape-mitre-v1/kubescape-mitre"
  PROJECT_ROOT="${root}" run -127 bash "${SCRIPT}" "${BATS_TEST_TMPDIR}/out"
  [[ "${output}" == *"scripts/tools.sh kubescape"* ]]
  [ ! -s "${KUBESCAPE_ARGV}" ]
}

@test "a chart or a nested kustomization that only the log says does not render is INCOMPLETE and named" {
  _stub_kubescape 0
  root="$(_repo)"
  cat >"${BATS_TEST_TMPDIR}/ks.log" <<LOG
{"level":"warn","msg":"Skipping Helm chart that failed to render","error":"failed to render Helm chart \"umb\" at \"${root}/u::m\": boom"}
{"level":"warn","msg":"Skipping nested Kustomize configuration that failed to render","path":"${root}/sub","error":"x"}
LOG
  sed -i '2i cat "$KS_LOG" >&2' "${BATS_TEST_TMPDIR}/bin/kubescape"
  KS_LOG="${BATS_TEST_TMPDIR}/ks.log" PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${BATS_TEST_TMPDIR}/out"
  [ "${status}" -eq 3 ]
  [ "$(jq -c '[.unscanned[].path]' "${BATS_TEST_TMPDIR}/out/k8s/report.json")" = '["sub","u m"]' ]
  echo ' ! Skipping Helm chart that failed to render. error: x' >"${BATS_TEST_TMPDIR}/ks.log"
  KS_LOG="${BATS_TEST_TMPDIR}/ks.log" PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${BATS_TEST_TMPDIR}/out"
  [ "${status}" -eq 3 ]
  [ "$(jq '.unscanned_count' "${BATS_TEST_TMPDIR}/out/k8s/report.json")" -eq 1 ]
}

@test "every .kubescapeignore pattern has a line of its own, however many there are" {
  _stub_kubescape 0
  root="$(_repo)"
  for i in {100..299}; do echo "a-long-folder-name/${i}/"; done >"${root}/.kubescapeignore"
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${BATS_TEST_TMPDIR}/out"
  [ "$(grep -c 'not scanned: a-long-folder-name/[0-9]*/$' <<<"${output}")" -eq 200 ]
}

@test "a tracked file in node_modules is listed as not scanned" {
  _stub_kubescape 0
  root="$(_repo)"
  mkdir -p "${root}/node_modules/a"
  : >"${root}/node_modules/a/x.yaml"
  git -C "${root}" init -q
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${BATS_TEST_TMPDIR}/out"
  [ "${status}" -eq 0 ]
  git -C "${root}" add node_modules
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${BATS_TEST_TMPDIR}/out"
  [ "${status}" -eq 3 ]
  [ "$(jq -c '[.unscanned[].path]' "${BATS_TEST_TMPDIR}/out/k8s/report.json")" = '["node_modules"]' ]
}

@test "a git checkout that git cannot read ends the run without a verdict" {
  _stub_kubescape 0
  root="$(_repo)"
  echo "gitdir: /nowhere" >"${root}/.git"
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${BATS_TEST_TMPDIR}/out"
  [ "${status}" -eq 1 ]
  [ "$(jq -r .status "${BATS_TEST_TMPDIR}/out/k8s/report.json")" = ERROR ]
}

# The charts are rendered before the scan, with the pinned Helm, as scan-iac.sh does.

# _chart — a repo whose chart needs a value that only its ci/scan-iac.yaml has.
_chart() {
  local root="${BATS_TEST_TMPDIR}/repo"
  mkdir -p "${root}/charts/app/templates" "${root}/charts/app/ci" "${root}/deploy" "${BATS_TEST_TMPDIR}/out"
  printf '%s\n' "apiVersion: v2" "name: app" "version: 0.1.0" >"${root}/charts/app/Chart.yaml"
  printf 'host: ""\n' >"${root}/charts/app/values.yaml"
  printf '%s\n' 'apiVersion: v1' 'kind: ConfigMap' 'metadata:' '  name: {{ required "host" .Values.host }}' >"${root}/charts/app/templates/cm.yaml"
  printf 'host: from-scan-values\n' >"${root}/charts/app/ci/scan-iac.yaml"
  printf '%s\n' 'apiVersion: v1' 'kind: ConfigMap' 'metadata:' '  name: plain' >"${root}/deploy/plain.yaml"
  printf '%s' "${root}"
}

# _spy — the stub also keeps a copy of the folder it was given.
_spy() {
  _stub_kubescape 0
  mv "${BATS_TEST_TMPDIR}/bin/kubescape" "${BATS_TEST_TMPDIR}/bin/kubescape.real"
  printf '%s\n' '#!/usr/bin/env bash' 'cp -R "$4" "${KUBESCAPE_SEEN}"' 'exec "$0.real" "$@"' >"${BATS_TEST_TMPDIR}/bin/kubescape"
  chmod +x "${BATS_TEST_TMPDIR}/bin/kubescape"
  export KUBESCAPE_SEEN="${BATS_TEST_TMPDIR}/seen"
}

@test "a chart is scanned as it renders with its ci/scan-iac.yaml, at the paths of its templates" {
  _spy
  root="$(_chart)"
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${BATS_TEST_TMPDIR}/out"
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"charts/app is rendered with its ci/scan-iac.yaml, which sets: host"* ]]
  grep -qxF '  name: from-scan-values' "${KUBESCAPE_SEEN}/charts/app/templates/cm.yaml"
  [ ! -e "${KUBESCAPE_SEEN}/charts/app/Chart.yaml" ]
  cmp "${root}/deploy/plain.yaml" "${KUBESCAPE_SEEN}/deploy/plain.yaml"
  grep -qF '{{ required' "${root}/charts/app/templates/cm.yaml" # the project is not written to
}

@test "a chart is rendered with its ci/identity.yaml, and its ci/scan-iac.yaml wins over that" {
  _spy
  root="$(_chart)"
  printf 'host: from-identity\n' >"${root}/charts/app/ci/identity.yaml"
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${BATS_TEST_TMPDIR}/out"
  [ "${status}" -eq 0 ]
  grep -qxF '  name: from-scan-values' "${KUBESCAPE_SEEN}/charts/app/templates/cm.yaml"
  rm "${root}/charts/app/ci/scan-iac.yaml"
  export KUBESCAPE_SEEN="${BATS_TEST_TMPDIR}/seen-2"
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${BATS_TEST_TMPDIR}/out"
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"charts/app is rendered with its ci/identity.yaml, which sets: host"* ]]
  grep -qxF '  name: from-identity' "${KUBESCAPE_SEEN}/charts/app/templates/cm.yaml"
}

@test "the shared CI's list of parts is left out of a chart project's scan, but not one that could be a manifest" {
  root="$(_chart)"
  mkdir -p "${root}/.github"
  _one() {
    export KUBESCAPE_SEEN="${BATS_TEST_TMPDIR}/seen-$1"
    PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${BATS_TEST_TMPDIR}/out"
    [ "${status}" -eq 0 ]
  }
  _spy
  printf '%s\n' 'kind:' '  patterns:' "    - '^(charts/|Makefile\.x$)'" >"${root}/.github/changes.yml"
  cp "${root}/.github/changes.yml" "${root}/.github/other.yml"
  _one list
  [ ! -e "${KUBESCAPE_SEEN}/.github/changes.yml" ]
  [ -f "${KUBESCAPE_SEEN}/.github/other.yml" ]
  [[ "${output}" == *".github/changes.yml is the shared CI's list of parts, no manifest: left out"* ]]
  local i=0 text
  for text in 'apiVersion: v1' '{"apiVersion": "v1", "kind": "Pod"}' '"\x61piVersion": v1'; do
    i=$((i + 1))
    printf 'kind: Pod\n%s\n' "${text}" >"${root}/.github/changes.yml"
    _one "${i}"
    [ -f "${KUBESCAPE_SEEN}/.github/changes.yml" ]
  done
  printf 'kind: Pod\n\0\n' >"${root}/.github/changes.yml"
  _one nul
  [ -f "${KUBESCAPE_SEEN}/.github/changes.yml" ]
}

@test "a chart that does not render is an incomplete scan, and its raw templates are not scanned" {
  _spy
  root="$(_chart)"
  rm "${root}/charts/app/ci/scan-iac.yaml"
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${BATS_TEST_TMPDIR}/out"
  [ "${status}" -eq 3 ]
  [ "$(jq -r '.status' "${BATS_TEST_TMPDIR}/out/k8s/report.json")" = "INCOMPLETE" ]
  [ "$(jq -r '.unscanned[0].path' "${BATS_TEST_TMPDIR}/out/k8s/report.json")" = "charts/app" ]
  [ ! -e "${KUBESCAPE_SEEN}/charts/app/templates" ]
  jq -e '.runs == []' "${BATS_TEST_TMPDIR}/out/k8s/k8s.sarif"
}

@test "without Helm a chart is not scanned" {
  _spy
  root="$(_chart)"
  mkdir -p "${BATS_TEST_TMPDIR}/nohelm"
  for t in bash env jq yq python3 find grep cp mkdir mktemp rm mv cat sed awk tr cut head sort tee dirname basename realpath readlink sha256sum wc chmod git xargs ls; do
    at="$(command -v "${t}")"
    ln -s "${at}" "${BATS_TEST_TMPDIR}/nohelm/${t}"
  done
  PATH="${BATS_TEST_TMPDIR}/bin:${BATS_TEST_TMPDIR}/nohelm" PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${BATS_TEST_TMPDIR}/out"
  [ "${status}" -eq 3 ]
  [[ "${output}" == *"charts/app"*"no helm"* ]]
}

@test "findings of a rendered file name the template, at line 1, once for each control; a file the project lacks is dropped" {
  _stub_kubescape 0
  root="$(_chart)"
  loc() { printf '{"ruleId":"%s","message":{"text":"m"},"fixes":[{}],"locations":[{"physicalLocation":{"artifactLocation":{"uri":"%s"},"region":{"startLine":9}}}]}' "$1" "$2"; }
  printf '{"version":"2.1.0","runs":[{"results":[%s,%s,%s,%s]}]}' "$(loc C-1 charts/app/templates/cm.yaml)" \
    "$(loc C-1 charts/app/templates/cm.yaml)" "$(loc C-1 charts/app/charts/dep/templates/x.yaml)" "$(loc C-2 deploy/plain.yaml)" >"${BATS_TEST_TMPDIR}/in.sarif"
  KUBESCAPE_SARIF_FIXTURE="${BATS_TEST_TMPDIR}/in.sarif" PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${BATS_TEST_TMPDIR}/out"
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"dropped 1 result(s) in files the project does not have"* ]]
  got="$(jq -r '.runs[0].results[] | [.ruleId, .locations[0].physicalLocation.artifactLocation.uri, .locations[0].physicalLocation.region.startLine, has("fixes")] | @csv' "${BATS_TEST_TMPDIR}/out/k8s/k8s.sarif" | sort)"
  [ "${got}" = '"C-1","charts/app/templates/cm.yaml",1,false
"C-2","deploy/plain.yaml",9,true' ]
}

# "Off" is for a project with neither a chart nor a manifest, and nothing else.

@test "no manifests is marked as nothing to scan, with an empty run for code scanning" {
  _stub_kubescape 0
  mkdir -p "${BATS_TEST_TMPDIR}/repo"
  printf 'name: ci\njobs:\n  - kind: x\n' >"${BATS_TEST_TMPDIR}/repo/ci.yaml"
  printf 'kind: a word in a text\n' >"${BATS_TEST_TMPDIR}/repo/notes.md"
  PROJECT_ROOT="${BATS_TEST_TMPDIR}/repo" run bash "${SCRIPT}" "${BATS_TEST_TMPDIR}/out"
  [ "${status}" -eq 3 ]
  [ "$(jq -c '[.status, .nothing]' "${BATS_TEST_TMPDIR}/out/k8s/report.json")" = '["SKIPPED",true]' ]
  [ "$(jq -c '[.runs[] | [.tool.driver.name, .results]]' "${BATS_TEST_TMPDIR}/out/k8s/k8s.sarif")" = '[["kubescape",[]]]' ]
  [ ! -s "${KUBESCAPE_ARGV}" ]
}

@test "a manifest is seen with JSON, quoted, indented and escaped keys" {
  _stub_kubescape 0
  n=0
  for body in '{"apiVersion": "v1", "kind": "Pod"}' '{"items":[{"apiVersion":"v1","kind":"Pod"}]}' $'"apiVersion": v1\n\'kind\': Pod' \
    $'  apiVersion: v1\n  kind: Pod' $'- apiVersion: v1\n  kind : Pod' $'apiVersion: v1\n"k\\u0069nd": Pod'; do
    n=$((n + 1))
    mkdir -p "${BATS_TEST_TMPDIR}/r${n}"
    end=yaml; [[ "${body}" != \{* ]] || end=json
    printf '%s\n' "${body}" >"${BATS_TEST_TMPDIR}/r${n}/m.${end}"
    : >"${KUBESCAPE_ARGV}"
    PROJECT_ROOT="${BATS_TEST_TMPDIR}/r${n}" run bash "${SCRIPT}" "${BATS_TEST_TMPDIR}/out${n}"
    echo "case ${n}: ${body}" >&2
    [ -s "${KUBESCAPE_ARGV}" ]
  done
}

@test "manifests of which Kubescape checked no resource are SKIPPED, not nothing" {
  _stub_kubescape 0
  root="$(_repo)"
  echo '{"results":[]}' >"${BATS_TEST_TMPDIR}/none.json"
  KUBESCAPE_JSON_FIXTURE="${BATS_TEST_TMPDIR}/none.json" PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${BATS_TEST_TMPDIR}/out"
  [ "${status}" -eq 3 ]
  [ "$(jq -c '[.status, .nothing]' "${BATS_TEST_TMPDIR}/out/k8s/report.json")" = '["SKIPPED",null]' ]
  jq -e '.runs == []' "${BATS_TEST_TMPDIR}/out/k8s/k8s.sarif"
}

@test "a manifest in UTF-16 is something to scan" {
  _stub_kubescape 0
  mkdir -p "${BATS_TEST_TMPDIR}/repo" "${BATS_TEST_TMPDIR}/out"
  printf 'apiVersion: v1\nkind: Pod\n' | sed 's/./&\x00/g' >"${BATS_TEST_TMPDIR}/repo/pod.yaml"
  ln -s nowhere "${BATS_TEST_TMPDIR}/repo/dangling.yaml"
  PROJECT_ROOT="${BATS_TEST_TMPDIR}/repo" run bash "${SCRIPT}" "${BATS_TEST_TMPDIR}/out"
  [ "$(jq -r '.nothing' "${BATS_TEST_TMPDIR}/out/k8s/report.json")" = null ]
}

# Every template of a chart is rendered, or named as not scanned.

_pod() { printf '%s\n' 'apiVersion: v1' 'kind: Pod' 'metadata:' "  name: $1"; }

# _mk DIR NAME [TYPE] — a chart in the repo, with a templates folder.
_mk() {
  local at="${BATS_TEST_TMPDIR}/repo/$1"
  mkdir -p "${at}/templates"
  printf '%s\n' "apiVersion: v2" "name: $2" "version: 0.1.0" "type: ${3:-application}" >"${at}/Chart.yaml"
}

_unscanned() { jq -r '.unscanned[].path' "${BATS_TEST_TMPDIR}/out/k8s/report.json" | LC_ALL=C sort; }

# _each_template_is_scanned_or_named — the rule itself: a template is in the folder Kubescape read with its rendered
# text, or in the report as not scanned. Partials and NOTES.txt are no manifests; "empty" renders to nothing.
_each_template_is_scanned_or_named() {
  local f
  while IFS= read -r f; do
    case "${f##*/}" in _* | NOTES.txt | empty.yaml) continue ;; esac
    grep -qxF -- "${f}" <<<"$(_unscanned)" || [ -f "${KUBESCAPE_SEEN}/${f}" ] || {
      echo "neither scanned nor named: ${f}" >&2; return 1
    }
  done < <(CDPATH='' cd -- "${BATS_TEST_TMPDIR}/repo" && find . -path '*/templates/*' -type f | sed 's|^\./||')
}

@test "a rendered file that Kubescape does not read, and a template that Helm leaves out, make the scan INCOMPLETE by name" {
  _spy
  _mk c c
  t="${BATS_TEST_TMPDIR}/repo/c/templates"
  for f in ok.yaml deploy.txt x.tpl Chart.yaml .hidden.yaml ignored.yaml _part.yaml NOTES.txt; do _pod "${f//[._]/}" >"${t}/${f}"; done
  printf '{{- if .Values.no }}\nkind: Pod\n{{- end }}\n' >"${t}/empty.yaml"
  echo 'templates/ignored.yaml' >"${BATS_TEST_TMPDIR}/repo/c/.helmignore"
  PROJECT_ROOT="${BATS_TEST_TMPDIR}/repo" run bash "${SCRIPT}" "${BATS_TEST_TMPDIR}/out"
  [ "${status}" -eq 3 ]
  [ "$(_unscanned)" = "$(printf '%s\n' c/templates/.hidden.yaml c/templates/Chart.yaml c/templates/deploy.txt c/templates/ignored.yaml c/templates/x.tpl)" ]
  [ ! -e "${KUBESCAPE_SEEN}/c/templates/Chart.yaml" ]
  _each_template_is_scanned_or_named
}

@test "a chart whose name starts with a dot is rendered, and named" {
  _spy
  _mk c .dot
  _pod p >"${BATS_TEST_TMPDIR}/repo/c/templates/p.yaml"
  PROJECT_ROOT="${BATS_TEST_TMPDIR}/repo" run bash "${SCRIPT}" "${BATS_TEST_TMPDIR}/out"
  [ "${status}" -eq 3 ]
  [ "$(_unscanned)" = "c/templates/p.yaml" ]
  _each_template_is_scanned_or_named
}

@test "a chart below a library chart is rendered on its own; a library's own template that is no partial is named" {
  _spy
  _mk lib lib library
  _mk lib/charts/app app
  _pod in-app >"${BATS_TEST_TMPDIR}/repo/lib/charts/app/templates/p.yaml"
  _pod in-lib >"${BATS_TEST_TMPDIR}/repo/lib/templates/own.yaml"
  PROJECT_ROOT="${BATS_TEST_TMPDIR}/repo" run bash "${SCRIPT}" "${BATS_TEST_TMPDIR}/out"
  [ "${status}" -eq 3 ]
  grep -qxF '  name: in-app' "${KUBESCAPE_SEEN}/lib/charts/app/templates/p.yaml"
  [ "$(_unscanned)" = "lib/templates/own.yaml" ]
  _each_template_is_scanned_or_named
}

@test "a subchart is rendered with its parent, not on its own" {
  _spy
  _mk p p
  _mk p/charts/sub sub
  printf '%s\n' 'global:' '  host: from-the-parent' >"${BATS_TEST_TMPDIR}/repo/p/values.yaml"
  _pod '{{ required "host" .Values.global.host }}' >"${BATS_TEST_TMPDIR}/repo/p/charts/sub/templates/p.yaml"
  PROJECT_ROOT="${BATS_TEST_TMPDIR}/repo" run bash "${SCRIPT}" "${BATS_TEST_TMPDIR}/out"
  [ "${status}" -eq 0 ]
  grep -qxF '  name: from-the-parent' "${KUBESCAPE_SEEN}/p/charts/sub/templates/p.yaml"
}

@test "a subchart that its parent leaves out is named" {
  _spy
  _mk p p
  _mk p/charts/sub sub
  printf '%s\n' 'dependencies:' '  - {name: sub, version: 0.1.0, condition: sub.enabled}' >>"${BATS_TEST_TMPDIR}/repo/p/Chart.yaml"
  printf '%s\n' 'sub:' '  enabled: false' >"${BATS_TEST_TMPDIR}/repo/p/values.yaml"
  _pod p >"${BATS_TEST_TMPDIR}/repo/p/templates/p.yaml"
  _pod s >"${BATS_TEST_TMPDIR}/repo/p/charts/sub/templates/s.yaml"
  PROJECT_ROOT="${BATS_TEST_TMPDIR}/repo" run bash "${SCRIPT}" "${BATS_TEST_TMPDIR}/out"
  [ "${status}" -eq 3 ]
  [ "$(_unscanned)" = "p/charts/sub/templates/s.yaml" ]
  _each_template_is_scanned_or_named
}

@test "a kustomization that only the render makes is checked too" {
  _spy
  _mk c c
  printf 'namePrefix: a-\n# {{ printf "\\nresources:\\n- https://example.invalid/x" }}\n' >"${BATS_TEST_TMPDIR}/repo/c/templates/kustomization.yaml"
  PROJECT_ROOT="${BATS_TEST_TMPDIR}/repo" run bash "${SCRIPT}" "${BATS_TEST_TMPDIR}/out"
  [ "${status}" -eq 2 ]
  [[ "${output}" == *"a rendered chart holds a kustomization"* ]]
  [ ! -s "${KUBESCAPE_ARGV}" ]
}

@test "with a chart, a manifest behind a link is in the folder that Kubescape reads, as a file" {
  _spy
  _mk c c
  _pod p >"${BATS_TEST_TMPDIR}/repo/c/templates/p.yaml"
  mkdir -p "${BATS_TEST_TMPDIR}/repo/deploy" "${BATS_TEST_TMPDIR}/repo/other"
  _pod linked >"${BATS_TEST_TMPDIR}/repo/other/real.txt"
  ln -s ../other/real.txt "${BATS_TEST_TMPDIR}/repo/deploy/link.yaml"
  PROJECT_ROOT="${BATS_TEST_TMPDIR}/repo" run bash "${SCRIPT}" "${BATS_TEST_TMPDIR}/out"
  [ "${status}" -eq 0 ]
  [ ! -L "${KUBESCAPE_SEEN}/deploy/link.yaml" ]
  grep -qxF '  name: linked' "${KUBESCAPE_SEEN}/deploy/link.yaml"
}

# _packaged — a chart with a committed package (a Deployment in "redis"), a template with two Deployments and one with one.
_packaged() {
  local root="${BATS_TEST_TMPDIR}/repo" sub="${BATS_TEST_TMPDIR}/redis"
  mkdir -p "${root}/charts/app/templates" "${root}/charts/app/charts" "${sub}/templates" "${BATS_TEST_TMPDIR}/out"
  dep() { printf -- '---\napiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: %s\n' "$1"; }
  printf '%s\n' 'apiVersion: v2' 'name: redis' 'version: 1.0.0' >"${sub}/Chart.yaml"
  dep r >"${sub}/templates/d.yaml"
  printf '%s\n' 'apiVersion: v2' 'name: app' 'version: 0.1.0' 'dependencies:' '  - name: redis' '    version: 1.0.0' >"${root}/charts/app/Chart.yaml"
  helm package "${sub}" -d "${root}/charts/app/charts" >/dev/null
  { dep one; dep two; } >"${root}/charts/app/templates/all.yaml"
  dep single >"${root}/charts/app/templates/single.yaml"
  printf '%s' "${root}"
}

# _reports NAME:FILE... — the SARIF and the JSON of a scan in which control C-1 fails on each of these Deployments.
_reports() {
  printf '%s\n' "$@" | jq -Rnc '[inputs | split(":")] as $a
    | {version: "2.1.0", runs: [{results: [$a[] | {ruleId: "C-1", message: {text: "m\n\nAffected fields:\nx"}, fixes: [{}],
        partialFingerprints: {kubescapeFindingFingerprint: "f"},
        locations: [{physicalLocation: {artifactLocation: {uri: .[1]}, region: {startLine: 9}}}]}]}]}' >"${BATS_TEST_TMPDIR}/in.sarif"
  printf '%s\n' "$@" | jq -Rnc '[inputs | split(":")] as $a
    | {results: [$a[] | {resourceID: .[0], controls: [{controlID: "C-1", status: {status: "failed"}}]}],
       resources: [$a[] | {resourceID: .[0], object: {kind: "Deployment", metadata: {name: .[0]}}, source: {relativePath: .[1]}}]}' >"${BATS_TEST_TMPDIR}/in.json"
  export KUBESCAPE_SARIF_FIXTURE="${BATS_TEST_TMPDIR}/in.sarif" KUBESCAPE_JSON_FIXTURE="${BATS_TEST_TMPDIR}/in.json"
}

_lines() {
  jq -r '.runs[].results[] | [.locations[0].physicalLocation.artifactLocation.uri, .locations[0].physicalLocation.region.startLine,
    .partialFingerprints.primaryLocationLineHash // "-", (.message.text | gsub("\n"; "/"))] | join(" | ")' "${BATS_TEST_TMPDIR}/out/k8s/k8s.sarif" | LC_ALL=C sort
}

@test "findings of a packaged chart are at the wrapper's Chart.yaml, and a template with several objects has one for each" {
  _stub_kubescape 0
  root="$(_packaged)"
  _reports one:charts/app/templates/all.yaml two:charts/app/templates/all.yaml \
    single:charts/app/templates/single.yaml r:charts/app/charts/redis/templates/d.yaml
  SCAN_ADVISORY=0 PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${BATS_TEST_TMPDIR}/out"
  [ "${status}" -eq 1 ]
  [ "$(jq -r '"\(.status) \(.results)"' "${BATS_TEST_TMPDIR}/out/k8s/report.json")" = "RED 4" ]
  [ "$(_lines)" = "charts/app/Chart.yaml | 5 | redis:Deployment/default/r | m//Resource: Deployment/default/r, of the packaged chart redis
charts/app/templates/all.yaml | 1 | Deployment/default/one | m//Resource: Deployment/default/one
charts/app/templates/all.yaml | 1 | Deployment/default/two | m//Resource: Deployment/default/two
charts/app/templates/single.yaml | 1 | - | m//Affected fields:/x" ]
  [[ "${output}" != *"dropped"* ]]
}
