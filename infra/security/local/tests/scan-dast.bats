#!/usr/bin/env bats
# -----------------------------------------------------------------------------
# scan-dast.bats: unit tests of ../scan-dast.sh. Two stubs go on PATH: `docker` (records its arguments; `run -d` prints a
# container id, `run --rm ... zap-baseline.py` writes ZAP's JSON and exits ${ZAP_EXIT:-0}, `info` exits
# ${STUB_DOCKER_INFO_EXIT:-0}) and `curl` (the health probe: succeeds after ${HEALTH_OK_AFTER:-0} calls).
# -----------------------------------------------------------------------------

bats_require_minimum_version 1.5.0

setup() {
  export SCAN_ADVISORY=1 # findings exit 0; without it they exit 1, see the end of this file
  SCRIPT="$(dirname "${BATS_TEST_DIRNAME}")/scan-dast.sh"
  # Preserve the real PATH (it carries yq, which the script's cfg() reads the pin
  # from) and just prepend the stub dir, so the stubs resolve first but
  # yq/python3/jq are still found.
  BASE_PATH="${PATH}"
}

# _stubs HEALTH_OK_AFTER ZAP_EXIT — install the docker + curl stubs and their env.
# STUB_DOCKER_INFO_EXIT (optional 3rd arg) drives the "docker unavailable" case.
# HEALTH_RETRIES (optional 4th arg) bounds the health-poll (small for the
# never-ready case). The app image / target URL / health-delay are exported here
# (inside the helper) rather than in the @test bodies, so shellcheck does not
# flag them as test-local (SC2030/SC2031: a @test runs in a subshell).
_stubs() {
  local health_ok="${1:-0}" zap_exit="${2:-0}"
  export STUB_DOCKER_INFO_EXIT="${3:-0}"
  export HEALTH_OK_AFTER="${health_ok}"
  export ZAP_EXIT="${zap_exit}"
  export DAST_HEALTH_RETRIES="${4:-5}"
  export SECURITY_DAST_HEALTH_DELAY_SECONDS=0
  # The app to start + scan (same for every case).
  export DAST_TARGET_IMAGE="app:tag" DAST_HEALTH_PATH=/api/v1/healthz
  export DAST_TARGET_URL="http://localhost:8000"
  # Where the ZAP stub writes its reports: the host OUT_DIR the script reads from.
  export DAST_STUB_OUT="${SEC_OUTPUT_DIR%/}/dast"
  mkdir -p "${DAST_STUB_OUT}"

  local bindir="${BATS_TEST_TMPDIR}/bin"
  mkdir -p "${bindir}"

  # docker stub: record argv; dispatch on the subcommand.
  cat >"${bindir}/docker" <<'EOF'
#!/usr/bin/env bash
printf '%s\n' "$*" >> "$DOCKER_ARGV"
case "${1:-}" in
  info) exit "${STUB_DOCKER_INFO_EXIT:-0}" ;;
  run)
    is_start=0; is_zap=0
    for a in "$@"; do
      case "$a" in -d) is_start=1 ;; --rm) is_zap=1 ;; esac
    done
    # Docker creates the container, writes its id to the --cidfile, then starts it.
    for a in "$@"; do
      [ "${prev:-}" != --cidfile ] || [ "$is_start:${STUB_APP:-}" = 1:name-taken ] || { [ "$is_start" = 1 ] && echo container123 || echo zap456; } >"$a"
      prev="$a"
    done
    if [ "$is_start" = 1 ]; then
      [ -z "${STUB_APP:-}" ] || exit 125
      echo "container123"   # the container id a real `run -d` prints
      exit 0
    fi
    if [ "$is_zap" = 1 ]; then
      json_arg=""
      args=("$@")
      for ((i=0; i<${#args[@]}; i++)); do
        case "${args[$i]}" in
          -J) json_arg="${args[$((i+1))]:-}" ;;
        esac
      done
      # ZAP writes its JSON report into the mounted /zap/wrk; the stub writes the same
      # basename into the host OUT_DIR the test controls (DAST_STUB_OUT).
      if [ -n "${ZAP_FIXTURE:-}" ]; then
        cp "$ZAP_FIXTURE" "${DAST_STUB_OUT:-/tmp}/$(basename "$json_arg")"
        exit "${ZAP_EXIT:-0}"
      fi
      [ -n "$json_arg" ] && [ -z "${ZAP_NO_JSON:-}" ] && cat > "${DAST_STUB_OUT:-/tmp}/$(basename "$json_arg")" <<'JSON'
{"site":[{"@name":"http://localhost:8000","alerts":[
 {"pluginid":"40012","alert":"Cross Site Scripting (Reflected)","riskcode":"3","instances":[{"uri":"http://localhost:8000/a"},{"uri":"http://localhost:8000/b"}]},
 {"pluginid":"10038","alert":"Content Security Policy (CSP) Header Not Set","riskcode":"2","instances":[{"uri":"http://localhost:8000/"}]},
 {"pluginid":"10036","alert":"Server Leaks Version Information","riskcode":"1","instances":[{"uri":"http://localhost:8000/p0"},{"uri":"http://localhost:8000/p1"},{"uri":"http://localhost:8000/p2"},{"uri":"http://localhost:8000/p3"},{"uri":"http://localhost:8000/p4"},{"uri":"http://localhost:8000/p5"},{"uri":"http://localhost:8000/p6"},{"uri":"http://localhost:8000/p7"},{"uri":"http://localhost:8000/p8"},{"uri":"http://localhost:8000/p9"},{"uri":"http://localhost:8000/p10"},{"uri":"http://localhost:8000/p11"}]},
 {"pluginid":"10049","alert":"Non-Storable Content","riskcode":"0","instances":[]}]}]}
JSON
      exit "${ZAP_EXIT:-0}"
    fi
    exit 0
    ;;
  rm) exit 0 ;;
  *)  exit 0 ;;
esac
EOF
  chmod +x "${bindir}/docker"

  # curl stub: the health probe — succeeds only after HEALTH_OK_AFTER calls.
  cat >"${bindir}/curl" <<'EOF'
#!/usr/bin/env bash
printf '%s\n' "$*" >> "$CURL_ARGV"
n=$(cat "$CURL_CALLS" 2>/dev/null || echo 0)
n=$((n+1)); printf '%s' "$n" > "$CURL_CALLS"
[ "$n" -ge "${HEALTH_OK_AFTER:-0}" ] && exit 0 || exit 1
EOF
  chmod +x "${bindir}/curl"

  export PATH="${bindir}:${BASE_PATH}"
  export SECURITY_DOCKER_BIN="${bindir}/docker"
  export CURL_BIN="${bindir}/curl"
  export DOCKER_ARGV="${BATS_TEST_TMPDIR}/docker.argv"
  : >"${DOCKER_ARGV}"
  export CURL_ARGV="${BATS_TEST_TMPDIR}/curl.argv"
  : >"${CURL_ARGV}"
  export CURL_CALLS="${BATS_TEST_TMPDIR}/curl.calls"
  : >"${CURL_CALLS}"
}

# _repo — a fixture repo root (the scan takes REPO_ROOT; here it is only the
# ZAP target's provenance, so any dir stands in).
_repo() {
  local root="${BATS_TEST_TMPDIR}/repo"
  mkdir -p "${root}" "${BATS_TEST_TMPDIR}/out"
  printf '%s\n' "app" >"${root}/README.md"
  printf '%s' "${root}"
}

@test "app up + clean scan: starts the app, health-checks, runs zap-baseline.py, writes SARIF+JSON, tears down, exits 0" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  _stubs 0 0 # app healthy on call 0; ZAP clean (exit 0)
  root="$(_repo)"
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "${status}" -eq 0 ]
  # app started, health probed, ZAP invoked against the target.
  grep -qF -- '-d' "${DOCKER_ARGV}"
  grep -qF 'http://localhost:8000/api/v1/healthz' "${CURL_ARGV}"
  grep -qF -- "--noproxy 127.0.0.1,localhost,::1" "${CURL_ARGV}" # a local target skips a proxy
  grep -qF 'zap-baseline.py' "${DOCKER_ARGV}"
  grep -qF 'http://localhost:8000' "${DOCKER_ARGV}"
  # both records written; the merged SARIF is a 2.1.0 SARIF doc.
  [ -s "${SEC_OUTPUT_DIR}/dast/report.json" ]
  [ "$(yq -r '.version' "${SEC_OUTPUT_DIR}/dast/dast.sarif")" = "2.1.0" ]
  [ "$(yq -r '.status' "${SEC_OUTPUT_DIR}/dast/report.json")" = "GREEN" ]
  # teardown ran on the running container.
  grep -qF 'rm -f' "${DOCKER_ARGV}"
  [[ "${output}" == *"clean"* ]]
}

@test "the health probe skips a proxy for this machine, and keeps the user's no_proxy list" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  _stubs 0 0
  root="$(_repo)"
  env -u NO_PROXY -u no_proxy PROJECT_ROOT="${root}" bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  grep -qE -- '--noproxy 127\.0\.0\.1,localhost,::1 ' "${CURL_ARGV}"
  : >"${CURL_ARGV}"
  : >"${CURL_CALLS}"
  env -u NO_PROXY no_proxy=.corp.example PROJECT_ROOT="${root}" bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  grep -qF -- '--noproxy 127.0.0.1,localhost,::1,.corp.example ' "${CURL_ARGV}"
  : >"${CURL_ARGV}"
  : >"${CURL_CALLS}"
  env -u no_proxy NO_PROXY=other.example PROJECT_ROOT="${root}" bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  grep -qF -- '--noproxy 127.0.0.1,localhost,::1,other.example ' "${CURL_ARGV}"
}

@test "no_proxy='*' alone is passed as *, NO_PROXY too" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  _stubs 0 0
  root="$(_repo)"
  env -u NO_PROXY no_proxy='*' PROJECT_ROOT="${root}" bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  grep -qF -- "--noproxy * " "${CURL_ARGV}"
  : >"${CURL_ARGV}"
  : >"${CURL_CALLS}"
  env -u no_proxy NO_PROXY='*' PROJECT_ROOT="${root}" bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  grep -qF -- "--noproxy * " "${CURL_ARGV}"
}

@test "a finding (ZAP exits non-zero) still writes the reports, tears down, and exits 0 for an advisory caller" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  _stubs 0 2 # app healthy; ZAP reports findings (exit 2)
  root="$(_repo)"
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "${status}" -eq 0 ] 
  [ -s "${SEC_OUTPUT_DIR}/dast/report.json" ]
  [ -s "${SEC_OUTPUT_DIR}/dast/dast.sarif" ]
  [ "$(yq -r '.status' "${SEC_OUTPUT_DIR}/dast/report.json")" = "RED" ]
  grep -qF 'rm -f' "${DOCKER_ARGV}" # teardown still ran
}

@test "app never-ready degrades to SKIPPED — exits 3, no hang, and the app is torn down" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  _stubs 999 0 0 3 # health never succeeds within the bound
  root="$(_repo)"
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "${status}" -eq 3 ]
  [ "$(yq -r '.status' "${SEC_OUTPUT_DIR}/dast/report.json")" = "SKIPPED" ]
  [[ "${output}" == *"SKIPPED"* ]]
  grep -qF 'rm -f' "${DOCKER_ARGV}" # the started container is torn down even on skip
}

# The old names of the two knobs still work for one minor release (SECURITY_DOCKER_BIN was DOCKER_BIN,
# SECURITY_DAST_HEALTH_DELAY_SECONDS was DAST_HEALTH_DELAY): one warning, the new name wins.
# _docker_alias — a second docker stub (so the old and the new name can be told apart) that leaves a marker.
_docker_alias() {
  local bindir="${BATS_TEST_TMPDIR}/bin"
  {
    printf '#!/usr/bin/env bash\ntouch "%s/old-used"\n' "${BATS_TEST_TMPDIR}"
    tail -n +2 "${bindir}/docker"
  } >"${bindir}/docker-old"
  chmod +x "${bindir}/docker-old"
}

@test "SECURITY_DOCKER_BIN runs docker through that command, with no warning" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  _stubs 0 0
  _docker_alias
  root="$(_repo)"
  SECURITY_DOCKER_BIN="${BATS_TEST_TMPDIR}/bin/docker-old" PROJECT_ROOT="${root}" run --separate-stderr bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "${status}" -eq 0 ]
  [ -e "${BATS_TEST_TMPDIR}/old-used" ]
  [[ "${stderr}" != *"is deprecated"* ]]
}

# _sleep_stub — a sleep that records its argument, so the health delay can be read back.
_sleep_stub() {
  printf '#!/usr/bin/env bash\necho "$*" >> "%s/sleep.argv"\n' "${BATS_TEST_TMPDIR}" >"${BATS_TEST_TMPDIR}/bin/sleep"
  chmod +x "${BATS_TEST_TMPDIR}/bin/sleep"
}

@test "SECURITY_DAST_HEALTH_DELAY_SECONDS is the wait between health probes, with no warning" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  _stubs 999 0 0 2
  _sleep_stub
  root="$(_repo)"
  SECURITY_DAST_HEALTH_DELAY_SECONDS=7 PROJECT_ROOT="${root}" run --separate-stderr bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "${status}" -eq 3 ]
  [ "$(sort -u "${BATS_TEST_TMPDIR}/sleep.argv")" = "7" ]
  [[ "${stderr}" != *"is deprecated"* ]]
}

@test "docker unavailable degrades to SKIPPED — exits 3, no hard-die, nothing started" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  _stubs 0 0 1 # STUB_DOCKER_INFO_EXIT=1 → daemon down
  root="$(_repo)"
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "${status}" -eq 3 ]
  [ "$(yq -r '.status' "${SEC_OUTPUT_DIR}/dast/report.json")" = "SKIPPED" ]
  [[ "${output}" == *"SKIPPED"* ]]
  [[ "${output}" != *"ERROR @"* ]] # did not hard-die via trap_err
  # a skip still writes the empty Merged SARIF, so the code scanning upload has a file in CI
  [ -s "${SEC_OUTPUT_DIR}/dast/dast.sarif" ]
  [ "$(yq -r '.version' "${SEC_OUTPUT_DIR}/dast/dast.sarif")" = "2.1.0" ]
  # nothing started, so no teardown was needed.
  grep -qF -- '-d' "${DOCKER_ARGV}" && return 1 || true
}

@test "the ZAP image defaults to the digest pin in config.yaml" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  _stubs 0 0
  root="$(_repo)"
  pin="$(yq -r '.dast.zap_image' "$(dirname "${BATS_TEST_DIRNAME}")/../config.yaml")"
  [[ "${pin}" =~ @sha256:[0-9a-f]{64}$ ]]
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "${status}" -eq 0 ]
  grep -qF -- "${pin} zap-baseline.py" "${DOCKER_ARGV}"
}

@test "DAST_ZAP_IMAGE overrides the config pin" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  _stubs 0 0
  root="$(_repo)"
  DAST_ZAP_IMAGE="zap:override" PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "${status}" -eq 0 ]
  grep -qF -- 'zap:override zap-baseline.py' "${DOCKER_ARGV}"
}

@test "the report dir is mode 750 and ZAP runs as the caller" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  _stubs 0 0
  root="$(_repo)"
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "${status}" -eq 0 ]
  [ "$(stat -c %a "${SEC_OUTPUT_DIR}/dast" 2>/dev/null || stat -f %Lp "${SEC_OUTPUT_DIR}/dast")" = "750" ]
  grep -qF -- "--user $(id -u):$(id -g)" "${DOCKER_ARGV}"
}

@test "the health path is the project's dast.health_path, a plain path only; DAST_HEALTH_PATH overrides it" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  _stubs 0 0
  root="$(_repo)"
  export CONFIG_FILE="${BATS_TEST_TMPDIR}/c.yaml" DAST_ZAP_IMAGE=zap:1
  echo 'dast: {health_path: /live}' >"${CONFIG_FILE}"
  DAST_HEALTH_PATH="" PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  grep -qF -- 'http://localhost:8000/live' "${CURL_ARGV}"
  : >"${CURL_ARGV}"
  DAST_HEALTH_PATH=/ready PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  grep -qF 'http://localhost:8000/ready' "${CURL_ARGV}"
  : >"${DOCKER_ARGV}"
  for bad in '@h.example/' '.h.example/' '/a b' '/a?b' '/{a,b}' '/a\nb'; do
    printf 'dast: {health_path: "%s"}\n' "${bad}" >"${CONFIG_FILE}"
    DAST_HEALTH_PATH="" PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
    [ "${status}" -eq 2 ]
  done
  [ ! -s "${DOCKER_ARGV}" ]
}

@test "ZAP JSON becomes SARIF 2.1.0: one result per rule, one repository-file location, URLs in the message; JSON kept" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  _stubs 0 2
  root="$(_repo)"
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "${status}" -eq 0 ]
  sarif="${SEC_OUTPUT_DIR}/dast/dast.sarif"
  [ -s "${SEC_OUTPUT_DIR}/dast/zap.json" ]
  [ "$(jq -r '.version' "${sarif}")" = "2.1.0" ]
  [ "$(jq '.runs | length' "${sarif}")" -eq 1 ]
  [ "$(jq '.runs[0].results | length' "${sarif}")" -eq 4 ]
  [ "$(jq -r '.runs[0].results[0].ruleId' "${sarif}")" = "40012-cross-site-scripting-reflected" ]
  [ "$(jq -r '[.runs[0].results[].level] | join(",")' "${sarif}")" = "error,warning,note,note" ]
  [ "$(jq '.runs[0].tool.driver.rules | length' "${sarif}")" -eq 4 ]
  # exactly one location per result: the config file, line 1
  [ "$(jq '[.runs[0].results[].locations | length] | unique == [1]' "${sarif}")" = "true" ]
  [ "$(jq -r '[.runs[0].results[].locations[0].physicalLocation.artifactLocation.uri] | unique | join(",")' "${sarif}")" = "infra/security/config.yaml" ]
  [ "$(jq -r '[.runs[0].results[].locations[0].physicalLocation.region.startLine] | unique | join(",")' "${sarif}")" = "1" ]
  # no fingerprint: the upload action computes it
  [ "$(jq '[.. | objects | select(has("partialFingerprints"))] | length' "${sarif}")" -eq 0 ]
  # the tested URLs are in the message
  [ "$(jq -r '.runs[0].results[0].message.text' "${sarif}")" = "Cross Site Scripting (Reflected): http://localhost:8000/a, http://localhost:8000/b" ]
  # capped at 10, then "and N more"
  jq -r '.runs[0].results[2].message.text' "${sarif}" | grep -qF 'http://localhost:8000/p7 and 2 more'
  [ "$(jq -r '.runs[0].results[2].message.text' "${sarif}" | grep -o 'http://' | wc -l)" -eq 10 ]
  # an alert with no instances gets the target URL
  [ "$(jq -r '.runs[0].results[3].message.text' "${sarif}")" = "Non-Storable Content: http://localhost:8000" ]
  [ "$(jq -r '.alerts' "${SEC_OUTPUT_DIR}/dast/report.json")" = "4" ]
}

@test "no uri in the SARIF has a scheme; DAST_SARIF_LOCATION names the file" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  _stubs 0 2
  root="$(_repo)"
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "${status}" -eq 0 ]
  sarif="${SEC_OUTPUT_DIR}/dast/dast.sarif"
  [ "$(jq '[.. | objects | select(has("uri")) | .uri] | length' "${sarif}")" -gt 0 ]
  [ "$(jq '[.. | objects | select(has("uri")) | .uri | select(test("^[A-Za-z][A-Za-z0-9+.-]*:"))] | length' "${sarif}")" -eq 0 ]
  [ "$(jq -r '[.. | objects | select(has("uri")) | .uri] | unique | join(" ")' "${sarif}")" = infra/security/config.yaml ]
  DAST_SARIF_LOCATION=README.md PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "$(jq -r '[.. | objects | select(has("uri")) | .uri] | unique | join(" ")' "${sarif}")" = README.md ]
}

@test "alerts with the same rule id merge: instances combined, highest level, first-seen order" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  _stubs 0 2
  ZAP_FIXTURE="${BATS_TEST_TMPDIR}/zap-fixture.json"
  export ZAP_FIXTURE
  cat >"${ZAP_FIXTURE}" <<'JSON'
{"site":[
 {"@name":"http://localhost:8000","alerts":[
  {"pluginid":"10038","alert":"CSP Header Not Set","riskcode":"1","instances":[{"uri":"http://localhost:8000/x"}]},
  {"pluginid":"10020","alert":"Missing Anti-clickjacking Header","riskcode":"2","instances":[{"uri":"http://localhost:8000/c"}]}]},
 {"@name":"http://other:8000","alerts":[
  {"pluginid":"10038","alert":"CSP Header Not Set","riskcode":"3","instances":[{"uri":"http://other:8000/y"},{"uri":"http://localhost:8000/x"}]}]}]}
JSON
  root="$(_repo)"
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "${status}" -eq 0 ]
  sarif="${SEC_OUTPUT_DIR}/dast/dast.sarif"
  [ "$(jq '.runs[0].results | length' "${sarif}")" -eq 2 ]
  [ "$(jq '.runs[0].tool.driver.rules | length' "${sarif}")" -eq 2 ]
  [ "$(jq -r '.runs[0].results[0].ruleId' "${sarif}")" = "10038-csp-header-not-set" ]
  [ "$(jq -r '.runs[0].results[0].level' "${sarif}")" = "error" ]
  [ "$(jq -r '.runs[0].results[0].message.text' "${sarif}")" = "CSP Header Not Set: http://localhost:8000/x, http://other:8000/y" ]
  [ "$(jq -r '.runs[0].results[1].ruleId' "${sarif}")" = "10020-missing-anti-clickjacking-header" ]
}

@test "a URL with [ ] { } or a backslash is escaped so the SARIF reader shows it literally" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  _stubs 0 2
  ZAP_FIXTURE="${BATS_TEST_TMPDIR}/zap-fixture.json"
  export ZAP_FIXTURE
  cat >"${ZAP_FIXTURE}" <<'JSON'
{"site":[{"@name":"http://localhost:8000","alerts":[
  {"pluginid":"1","alert":"Odd [name]","riskcode":"1","instances":[{"uri":"http://localhost:8000/a[0]?q={0}\\z"}]}]}]}
JSON
  root="$(_repo)"
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "${status}" -eq 0 ]
  want='Odd \[name\]: http://localhost:8000/a\[0\]?q={{0}}\\z'
  [ "$(jq -r '.runs[0].results[0].message.text' "${SEC_OUTPUT_DIR}/dast/dast.sarif")" = "${want}" ]
  # the rule's shortDescription is a message string too
  [ "$(jq -r '.runs[0].tool.driver.rules[0].shortDescription.text' "${SEC_OUTPUT_DIR}/dast/dast.sarif")" = 'Odd \[name\]' ]
}

@test "instances without a usable uri are dropped: no uri, empty uri and no instances fall back to the target" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  _stubs 0 2
  ZAP_FIXTURE="${BATS_TEST_TMPDIR}/zap-fixture.json"
  export ZAP_FIXTURE
  cat >"${ZAP_FIXTURE}" <<'JSON'
{"site":[{"@name":"http://localhost:8000","alerts":[
  {"pluginid":"1","alert":"X","riskcode":"2","instances":[{"method":"GET"}]},
  {"pluginid":"2","alert":"Y","riskcode":"2","instances":[{"method":"GET"},{"uri":"http://localhost:8000/m"}]},
  {"pluginid":"3","alert":"Z","riskcode":"2","instances":[{"uri":""}]},
  {"pluginid":"4","alert":"W","riskcode":"2","instances":[]}]}]}
JSON
  root="$(_repo)"
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "${status}" -eq 0 ]
  sarif="${SEC_OUTPUT_DIR}/dast/dast.sarif"
  [ "$(jq -r '.runs[0].results[0].message.text' "${sarif}")" = "X: http://localhost:8000" ]
  [ "$(jq -r '.runs[0].results[1].message.text' "${sarif}")" = "Y: http://localhost:8000/m" ]
  [ "$(jq -r '.runs[0].results[2].message.text' "${sarif}")" = "Z: http://localhost:8000" ]
  [ "$(jq -r '.runs[0].results[3].message.text' "${sarif}")" = "W: http://localhost:8000" ]
}

@test "a relative SEC_OUTPUT_DIR from another cwd still gives docker an absolute -v source" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/work/rel/sec" # where the ZAP stub writes (absolute)
  _stubs 0 0 0 5
  root="$(_repo)"
  cd "${BATS_TEST_TMPDIR}/work"
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "rel/sec"
  [ "${status}" -eq 0 ]
  grep -qE -- '-v /' "${DOCKER_ARGV}"
  run grep -E -- '-v [^/]' "${DOCKER_ARGV}"
  [ "${status}" -ne 0 ]
}

@test "findings (ZAP exit 1 or 2) are RED, exit 0 for an advisory caller" {
  for rc in 1 2; do
    SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out${rc}"
    mkdir -p "${SEC_OUTPUT_DIR}"
    _stubs 0 "${rc}"
    root="$(_repo)"
    PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
    [ "${status}" -eq 0 ]
    [ "$(jq -r '.status' "${SEC_OUTPUT_DIR}/dast/report.json")" = "RED" ]
  done
}

@test "a tool error (ZAP exit 3, docker exit 125) is ERROR with a non-zero exit" {
  for rc in 3 125; do
    SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out${rc}"
    mkdir -p "${SEC_OUTPUT_DIR}"
    _stubs 0 "${rc}"
    root="$(_repo)"
    PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
    [ "${status}" -ne 0 ]
    [ "$(jq -r '.status' "${SEC_OUTPUT_DIR}/dast/report.json")" = "ERROR" ]
    grep -qF 'rm -f' "${DOCKER_ARGV}" # teardown still ran
  done
}

@test "a missing zap.json after a clean ZAP exit is ERROR with a non-zero exit" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  _stubs 0 0
  export ZAP_NO_JSON=1
  root="$(_repo)"
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "${status}" -ne 0 ]
  [ "$(jq -r '.status' "${SEC_OUTPUT_DIR}/dast/report.json")" = "ERROR" ]
}

@test "a dry run exits 0, writes no report, and runs no docker command" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  _stubs 0 0
  root="$(_repo)"
  DRY_RUN=true PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "${status}" -eq 0 ]
  [ ! -e "${SEC_OUTPUT_DIR}/dast/report.json" ]
  [ ! -s "${DOCKER_ARGV}" ]
}

@test "DAST_TARGET_RUNNING=true scans the running target: no app container, no image needed, health-checked" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  _stubs 0 2
  root="$(_repo)"
  DAST_TARGET_RUNNING=true DAST_TARGET_IMAGE="" DAST_TARGET_URL="http://127.0.0.1:41234" \
    PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "${status}" -eq 0 ]
  grep -qF 'http://127.0.0.1:41234/api/v1/healthz' "${CURL_ARGV}"
  grep -qF -- '-t http://127.0.0.1:41234' "${DOCKER_ARGV}"
  grep -qE -- '^run -d|^rm -f container123' "${DOCKER_ARGV}" && return 1 || true
  [ "$(yq -r '.status' "${SEC_OUTPUT_DIR}/dast/report.json")" = "RED" ]
}

@test "an app that does not start ends the run at once as SKIPPED; only a container that Docker created is removed, by its id" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  _stubs 0 0
  root="$(_repo)"
  : >"${CURL_ARGV}"
  STUB_APP=name-taken PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "${status}" -eq 3 ]
  [ "$(jq -r .status "${SEC_OUTPUT_DIR}/dast/report.json")" = SKIPPED ]
  [ ! -s "${CURL_ARGV}" ]
  run ! grep -qE '^rm|zap-baseline' "${DOCKER_ARGV}"
  STUB_APP=port-taken PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "${status}" -eq 3 ]
  [ ! -s "${CURL_ARGV}" ]
  [ "$(grep '^rm' "${DOCKER_ARGV}")" = "rm -f container123" ]
}

@test "DAST_ZAP_CONTAINER names the ZAP container; it is removed by its id, also on a tool error" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  _stubs 0 3
  root="$(_repo)"
  DAST_ZAP_CONTAINER=fst-zap-bats DAST_TARGET_RUNNING=true PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "${status}" -eq 1 ]
  grep -qE -- '^run --rm --cidfile [^ ]+ --name fst-zap-bats --user' "${DOCKER_ARGV}"
  [ "$(tail -n 1 "${DOCKER_ARGV}")" = "rm -f zap456" ]
}

@test "without DAST_ZAP_CONTAINER the ZAP container stays unnamed (the dast workflow's run)" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  _stubs 0 0
  root="$(_repo)"
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "${status}" -eq 0 ]
  grep -qE -- '^run --rm --cidfile [^ ]+ --user' "${DOCKER_ARGV}"
}

@test "without SCAN_ADVISORY a finding exits 1" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  _stubs 0 2
  root="$(_repo)"
  SCAN_ADVISORY="" PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "${status}" -eq 1 ]
  [ "$(jq -r .status "${SEC_OUTPUT_DIR}/dast/report.json")" = RED ]
}

@test "a ZAP report that is broken or names no site is ERROR, whatever ZAP's exit code" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  _stubs 0 0
  root="$(_repo)"
  export ZAP_FIXTURE="${BATS_TEST_TMPDIR}/zap"
  for text in '{' '{"site":[]}' '{}' ''; do
    printf '%s' "${text}" >"${ZAP_FIXTURE}"
    PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
    [ "${status}" -eq 1 ]
    [ "$(jq -r .status "${SEC_OUTPUT_DIR}/dast/report.json")" = ERROR ]
    [ "$(jq '.runs | length' "${SEC_OUTPUT_DIR}/dast/dast.sarif")" -eq 0 ]
  done
}

@test "the project's configuration cannot name the image, the address or the port" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  _stubs 0 0
  root="$(_repo)"
  export CONFIG_FILE="${BATS_TEST_TMPDIR}/c.yaml" DAST_ZAP_IMAGE=zap:1
  echo 'dast: {health_path: /, target_url: "http://evil.example", target_image: evil, port: 1, container: evil}' >"${CONFIG_FILE}"
  unset DAST_TARGET_URL
  DAST_CONTAINER_PORT=8080 PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "${status}" -eq 0 ]
  _nomatch() { ! grep -q evil "$@"; }
  _nomatch "${DOCKER_ARGV}" "${CURL_ARGV}"
  grep -qF -- '-p 127.0.0.1:8000:8080 app:tag' "${DOCKER_ARGV}"
}
