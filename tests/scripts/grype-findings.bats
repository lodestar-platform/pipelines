#!/usr/bin/env bats
# -----------------------------------------------------------------------------
# grype-findings.bats — scripts/ci/grype-findings.sh prints the severity counts and the table of the
# findings the Grype gate blocks on, read against fail-on and only-fixed in the Grype config. The
# reports and configs are small synthetic fixtures; no real report is read.
# -----------------------------------------------------------------------------

bats_require_minimum_version 1.5.0

# The script puts the .tools/bin beside it first on PATH: a copy without one, so a stand-in is not hidden.
own_copy() {
  OWN="${BATS_TEST_TMPDIR}/own"
  mkdir -p "${OWN}/.github" "${OWN}/.tools"
  cp -R "${REPO_ROOT}/scripts" "${OWN}/scripts"
  cp -R "${REPO_ROOT}/.github/scripts" "${OWN}/.github/scripts"
  ln -s "${REPO_ROOT}/.tools/venv" "${OWN}/.tools/venv"
}

setup() {
  REPO_ROOT="$(cd "${BATS_TEST_DIRNAME}/../.." && pwd)"
  own_copy
  SCRIPT="${OWN}/scripts/ci/grype-findings.sh"
  REPORT="${BATS_TEST_TMPDIR}/report.json"
  CONFIG="${BATS_TEST_TMPDIR}/grype.yaml"
}

# config FAIL_ON ONLY_FIXED
config() { printf 'fail-on: %s\nonly-fixed: %s\n' "$1" "$2" >"${CONFIG}"; }

# match ID SEVERITY PACKAGE VERSION FIX_STATE [FIXED_VERSION...] prints one match object
match() {
  local id="$1" sev="$2" pkg="$3" ver="$4" state="$5"
  shift 5
  jq -nc --arg id "${id}" --arg sev "${sev}" --arg pkg "${pkg}" --arg ver "${ver}" --arg state "${state}" \
    '{vulnerability: {id: $id, severity: $sev, fix: {state: $state, versions: $ARGS.positional}},
      artifact: {name: $pkg, version: $ver}}' --args "$@"
}

# report MATCH... writes the report fixture
report() { printf '%s\n' "$@" | jq -s '{matches: .}' >"${REPORT}"; }

run_script() { run bash "${SCRIPT}" "${REPORT}" "${CONFIG}" "backend (linux-amd64)"; }

@test "grype-findings lists a fixed High finding as blocking at fail-on high" {
  config high true
  report "$(match CVE-1 High libc6 1.0 fixed 1.1)"
  run_script
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"**Blocking findings** (fail-on: high, only-fixed: true): 1"* ]]
  [[ "${output}" == *"| CVE-1 | High | libc6 | 1.0 | 1.1 |"* ]]
}

@test "grype-findings leaves out a High finding without a fix when only-fixed is true" {
  config high true
  report "$(match CVE-1 High libc6 1.0 not-fixed)"
  run_script
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"only-fixed: true): none"* ]]
  [[ "${output}" != *"CVE-1 |"* ]]
}

@test "grype-findings lists a High finding without a fix when only-fixed is false" {
  config high false
  report "$(match CVE-1 High libc6 1.0 not-fixed)"
  run_script
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"(fail-on: high, only-fixed: false): 1"* ]]
  [[ "${output}" == *"| CVE-1 | High | libc6 | 1.0 |  |"* ]]
}

@test "grype-findings does not block a Medium finding at fail-on high" {
  config high true
  report "$(match CVE-1 Medium libc6 1.0 fixed 1.1)"
  run_script
  [ "${status}" -eq 0 ]
  [[ "${output}" == *": none"* ]]
  [[ "${output}" != *"CVE-1 |"* ]]
}

@test "grype-findings reads the threshold from the config: fail-on critical leaves a High finding out" {
  config critical true
  report "$(match CVE-1 High libc6 1.0 fixed 1.1)" "$(match CVE-2 Critical libc6 1.0 fixed 1.1)"
  run_script
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"(fail-on: critical, only-fixed: true): 1"* ]]
  [[ "${output}" == *"CVE-2 |"* ]]
  [[ "${output}" != *"CVE-1 |"* ]]
}

@test "grype-findings prints the same advisory and package once" {
  config high true
  m="$(match CVE-1 High libc6 1.0 fixed 1.1)"
  report "${m}" "${m}"
  run_script
  [ "${status}" -eq 0 ]
  [ "$(grep -c '^| CVE-1 ' <<<"${output}")" -eq 1 ]
}

@test "grype-findings sorts Critical before High, then by advisory" {
  config high true
  report "$(match CVE-3 High a 1 fixed 2)" "$(match CVE-2 High a 1 fixed 2)" "$(match CVE-9 Critical a 1 fixed 2)"
  run_script
  [ "${status}" -eq 0 ]
  rows="$(grep -o '^| CVE-[0-9]*' <<<"${output}" | tr -d '| ' | paste -sd, -)"
  [ "${rows}" = "CVE-9,CVE-2,CVE-3" ]
}

@test "grype-findings escapes a pipe in a value" {
  config high true
  report "$(match CVE-1 High 'pa|ck' 1.0 fixed 1.1)"
  run_script
  [ "${status}" -eq 0 ]
  [[ "${output}" == *'| pa\|ck |'* ]]
}

@test "grype-findings prints the severity counts and the total" {
  config high true
  report "$(match CVE-1 High a 1 fixed 2)" "$(match CVE-2 High b 1 fixed 2)" "$(match CVE-3 Low c 1 fixed 2)" "$(match CVE-4 Critical d 1 fixed 2)"
  run_script
  [ "${status}" -eq 0 ]
  expected=$'### Grype: backend (linux-amd64)\n- Critical: 1\n- High: 2\n- Low: 1\n- total: 4\n'
  [[ "${output}" == "${expected}"* ]]
}

@test "grype-findings says none when nothing blocks" {
  config high true
  report
  run_script
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"- total: 0"* ]]
  [[ "${output}" == *"only-fixed: true): none" ]]
}

@test "grype-findings prints no report produced for a missing report, exit 0" {
  config high true
  run_script
  [ "${status}" -eq 0 ]
  [ "${output}" = $'### Grype: backend (linux-amd64)\n- no report produced' ]
}

@test "grype-findings fails on a report that is not JSON" {
  config high true
  echo 'not json' >"${REPORT}"
  run_script
  [ "${status}" -ne 0 ]
}

@test "grype-findings fails when the config cannot be read" {
  report
  run_script
  [ "${status}" -ne 0 ]
}

@test "grype-findings keeps every value on one line, so a report cannot start a workflow command" {
  config high true
  report "$(match CVE-1 High $'pk\rg' $'1.0\n::warning::injected' fixed 1.1)"
  run bash "${SCRIPT}" "${REPORT}" "${CONFIG}" $'ti\n::warning::title'
  [ "${status}" -eq 0 ]
  [[ "${output}" != ::* && "${output}" != *$'\n::'* ]]
  [[ "${output}" == *"| CVE-1 | High | pk g | 1.0 ::warning::injected | 1.1 |"* ]]
  [[ "${output}" == *"### Grype: ti ::warning::title"* ]]
}

@test "grype-findings treats a report without matches as empty" {
  config high true
  echo '{}' >"${REPORT}"
  run_script
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"- total: 0"* ]]
  [[ "${output}" == *"only-fixed: true): none" ]]
}

@test "-h and --help print the header on stdout and exit 0" {
  for flag in -h --help; do
    run --separate-stderr bash "${SCRIPT}" "${flag}"
    [ "${status}" -eq 0 ]
    [[ "${output}" == *"Usage: grype-findings.sh"* ]]
    [ -z "${stderr}" ]
  done
}

@test "wrong arguments print the usage on stderr and exit 2" {
  run --separate-stderr bash "${SCRIPT}" "${REPORT}"
  [ "${status}" -eq 2 ]
  [ -z "${output}" ]
  [[ "${stderr}" == *"usage: grype-findings.sh REPORT CONFIG TITLE"* ]]
}

# yq_fails_on PATTERN: a yq in front of PATH that fails when its arguments hold PATTERN, otherwise the real yq.
yq_fails_on() {
  local real
  real="$(command -v yq)"
  mkdir -p "${BATS_TEST_TMPDIR}/stubbin"
  printf '%s\n' '#!/usr/bin/env bash' "[[ \"\$*\" != *'$1'* ]] || exit 1" "exec \"${real}\" \"\$@\"" >"${BATS_TEST_TMPDIR}/stubbin/yq"
  chmod +x "${BATS_TEST_TMPDIR}/stubbin/yq"
  PATH="${BATS_TEST_TMPDIR}/stubbin:${PATH}"
}

@test "a yq that fails reading only-fixed gives the same message as one that fails reading fail-on" {
  config high true
  report
  yq_fails_on 'only-fixed'
  run --separate-stderr bash "${SCRIPT}" "${REPORT}" "${CONFIG}" t
  [ "${status}" -eq 1 ]
  [[ "${stderr}" == *"grype-findings: cannot read ${CONFIG}"* ]]
  [ "${output}" = "### Grype: t" ]
  yq_fails_on 'fail-on'
  run --separate-stderr bash "${SCRIPT}" "${REPORT}" "${CONFIG}" t
  [ "${status}" -eq 1 ]
  [[ "${stderr}" == *"grype-findings: cannot read ${CONFIG}"* ]]
}

@test "a report whose matches is not an array is not a Grype report" {
  config high true
  for body in '{"matches":"x"}' '{"matches":{}}' '{"matches":null}' '{"matches":3}'; do
    echo "${body}" >"${REPORT}"
    run --separate-stderr bash "${SCRIPT}" "${REPORT}" "${CONFIG}" t
    [ "${status}" -eq 1 ] || {
      echo "${body}: status ${status}"; return 1
    }
    [[ "${stderr}" == *"${REPORT} is not a JSON Grype report"* ]] || {
      echo "${body}: ${stderr}"; return 1
    }
    [ "${output}" = "### Grype: t" ]
  done
}

# path_with TOOL...: PATH is a folder of the system tools plus TOOL... (real ones), nothing else.
path_with() {
  local t
  mkdir -p "${BATS_TEST_TMPDIR}/sys"
  for t in bash env sed dirname cat tr date "$@"; do ln -sf "$(command -v "${t}")" "${BATS_TEST_TMPDIR}/sys/${t}"; done
}

@test "a missing jq exits 127 and names jq only" {
  config high true
  report
  path_with yq
  run -127 env PATH="${BATS_TEST_TMPDIR}/sys" "$(command -v bash)" "${SCRIPT}" "${REPORT}" "${CONFIG}" t
  [[ "${output}" == *"jq"* && "${output}" != *"yq"* ]]
}

@test "a missing yq exits 127 and names yq only" {
  config high true
  report
  path_with jq
  run -127 env PATH="${BATS_TEST_TMPDIR}/sys" "$(command -v bash)" "${SCRIPT}" "${REPORT}" "${CONFIG}" t
  [[ "${output}" == *"yq"* && "${output}" != *"jq"* ]]
}

@test "the help says a report without matches is empty and a matches that is no array fails" {
  run bash "${SCRIPT}" --help
  [[ "${output}" == *"present and not an array"* ]]
  [[ "${output}" == *"a report with no \`matches\` is empty"* ]]
}

