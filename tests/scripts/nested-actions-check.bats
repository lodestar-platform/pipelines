#!/usr/bin/env bats
# scripts/ci/nested-actions-check.sh against fixture action.yml files (NESTED_ACTIONS_FIXTURES) in a small project
# (PROJECT_ROOT), and against a stub curl. No real network is used.

bats_require_minimum_version 1.5.0

setup() {
  SCRIPT="$(cd "${BATS_TEST_DIRNAME}/../.." && pwd)/scripts/ci/nested-actions-check.sh"
  T="${BATS_TEST_TMPDIR}/tree"
  FX="${BATS_TEST_TMPDIR}/fx"
  mkdir -p "${T}/.github/workflows" "${FX}"
  export PROJECT_ROOT="${T}" NESTED_ACTIONS_FIXTURES="${FX}"
  # The caller's allow-list: GitHub's own actions that the tests use, and made-up wrappers as the project's own.
  export ALLOWED_ACTIONS_FILE="${BATS_TEST_TMPDIR}/allowed.txt"
  printf '%s@*\n' actions/attest actions/attest-sbom actions/attest-build-provenance actions/cache actions/checkout \
    github/codeql-action/init acme/wrap acme/other acme/tools/sub acme/gone acme/a0 \
    acme/flows/.github/workflows/call.yml >"${ALLOWED_ACTIONS_FILE}"
  unset GITHUB_TOKEN
  SHA_A=1111111111111111111111111111111111111111
  SHA_B=2222222222222222222222222222222222222222
}

# uses NAME@SHA: a workflow step that uses it. fixture OWNER/REPO[/SUB] BODY: its action.yml.
uses() {
  [[ -s "${T}/.github/workflows/w.yml" ]] || printf 'jobs:\n  a:\n    steps:\n' >"${T}/.github/workflows/w.yml"
  printf '      - uses: %s@%s # v1\n' "$1" "${2:-${SHA_A}}" >>"${T}/.github/workflows/w.yml"
}
fixture() {
  mkdir -p "${FX}/$1"
  printf '%s\n' "$2" >"${FX}/$1/action.yml"
}

@test "a nested action that the allow-list covers passes" {
  uses actions/attest-sbom
  fixture actions/attest-sbom $'runs:\n  using: composite\n  steps:\n    - uses: actions/attest@'"${SHA_B}"
  fixture actions/attest 'runs: {using: node24, main: index.js}'
  run "${SCRIPT}"
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"all 1 pinned actions"* ]]
}

@test "a nested action missing from the allow-list fails, naming the wrapper, the action and the fix" {
  uses acme/wrap
  fixture acme/wrap $'runs:\n  using: composite\n  steps:\n    - uses: evil/inner@'"${SHA_B}"
  fixture evil/inner 'runs: {using: node24, main: index.js}'
  run "${SCRIPT}"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"acme/wrap calls evil/inner"* ]]
  [[ "${output}" == *"add evil/inner to the allow-list (ALLOWED_ACTIONS_FILE)"* ]]
}

@test "the second level is followed" {
  uses acme/wrap
  fixture acme/wrap $'runs:\n  using: composite\n  steps:\n    - uses: actions/attest@'"${SHA_B}"
  fixture actions/attest $'runs:\n  using: composite\n  steps:\n    - uses: deep/er@'"${SHA_B}"
  fixture deep/er 'runs: {using: node24, main: index.js}'
  run "${SCRIPT}"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"actions/attest (called by acme/wrap) calls deep/er"* ]]
}

@test "a subpath action is read at its subpath" {
  uses github/codeql-action/init
  fixture github/codeql-action/init $'runs:\n  using: composite\n  steps:\n    - uses: evil/inner@'"${SHA_B}"
  fixture evil/inner 'runs: {using: node24, main: index.js}'
  run "${SCRIPT}"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"github/codeql-action/init calls evil/inner"* ]]
}

@test "local and docker:// uses are skipped, and action.yaml is accepted" {
  uses acme/wrap
  mkdir -p "${FX}/acme/wrap"
  printf '%s\n' 'runs:' '  steps:' '    - uses: ./.github/actions/local' '    - uses: docker://alpine:3' '    - uses: actions/attest@'"${SHA_B}" >"${FX}/acme/wrap/action.yaml"
  fixture actions/attest 'runs: {using: node24, main: index.js}'
  run "${SCRIPT}"
  [ "${status}" -eq 0 ]
}

@test "a pin that cannot be fetched fails closed" {
  uses acme/gone
  run "${SCRIPT}"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"no action.yml or action.yaml for acme/gone"* ]]
}

@test "a nested action that cannot be fetched fails closed" {
  uses acme/wrap
  fixture acme/wrap $'runs:\n  steps:\n    - uses: actions/attest@'"${SHA_B}"
  run "${SCRIPT}"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"no action.yml or action.yaml for actions/attest"* ]]
}

@test "a tree with no pinned uses is an error, not a pass" {
  printf 'on: push\n' >"${T}/.github/workflows/w.yml"
  run "${SCRIPT}"
  [ "${status}" -eq 1 ]
}

# A stub curl: answers per $CURL_CODE ($CURL_RAW_CODE for the file server), records argv.
stub_curl() {
  mkdir -p "${BATS_TEST_TMPDIR}/bin"
  cat >"${BATS_TEST_TMPDIR}/bin/curl" <<'STUB'
#!/usr/bin/env bash
echo "curl $*" >> "$CURL_LOG"
url="${*: -1}"
while (($#)); do case "$1" in -o) out="$2"; shift ;; -H) [[ "$2" != @* ]] || hdr="$2"; shift ;; esac; shift; done
[[ -z "${hdr-}" ]] || cat "${hdr#@}" >> "$CURL_LOG"
[[ -z "${hdr-}" ]] || stat -c '%a %n' "${hdr#@}" >> "${CURL_LOG}.header"
if [[ -n "${CURL_BODY+x}" ]]; then printf '%s' "$CURL_BODY" > "$out"
elif [[ "$url" == */attest-build-provenance/* || "$url" == */attest-sbom/* ]]; then
  printf 'runs:\n  using: composite\n  steps:\n    - uses: actions/attest@%s\n' "$(printf 'a%.0s' {1..40})" > "$out"
else printf 'runs: {using: node24, main: index.js}\n' > "$out"; fi
if [[ "$url" == https://raw.githubusercontent.com/* && -n "${CURL_RAW_CODE:-}" ]]; then printf '%s' "$CURL_RAW_CODE"
else printf '%s' "${CURL_CODE:-200}"; fi
STUB
  chmod +x "${BATS_TEST_TMPDIR}/bin/curl"
  export PATH="${BATS_TEST_TMPDIR}/bin:${PATH}" CURL_LOG="${BATS_TEST_TMPDIR}/curl.log"
  unset NESTED_ACTIONS_FIXTURES
}

# A stub curl that serves $CURL_DIR/OWNER/REPO/PATH for https://raw.githubusercontent.com/OWNER/REPO/REF/PATH, REF being
# one segment or refs/tags/TAG (404 otherwise), and logs every request.
stub_curl_dir() {
  mkdir -p "${BATS_TEST_TMPDIR}/bin"
  cat >"${BATS_TEST_TMPDIR}/bin/curl" <<'STUB'
#!/usr/bin/env bash
echo "curl $*" >> "$CURL_LOG"
url="${*: -1}"
while (($#)); do case "$1" in -o) out="$2"; shift ;; esac; shift; done
url="${url/\/refs\/tags\//\/}"
IFS=/ read -r o r _ path <<<"${url#https://raw.githubusercontent.com/}"
if [[ -f "$CURL_DIR/$o/$r/$path" ]]; then cp "$CURL_DIR/$o/$r/$path" "$out"; printf 200; else : > "$out"; printf 404; fi
STUB
  chmod +x "${BATS_TEST_TMPDIR}/bin/curl"
  CURL_DIR="${FX}"
  export PATH="${BATS_TEST_TMPDIR}/bin:${PATH}" CURL_LOG="${BATS_TEST_TMPDIR}/curl.log" CURL_DIR
  unset NESTED_ACTIONS_FIXTURES
}

@test "a busy file server: the API is read at the same commit, and stays first" {
  stub_curl
  uses acme/wrap
  uses acme/other
  run env GITHUB_TOKEN=ghs_secrettoken123 CURL_RAW_CODE=503 "${SCRIPT}"
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"raw.githubusercontent.com does not answer (HTTP 503); reading through api.github.com"* ]]
  [ "$(grep -c '^curl .* https://raw' "${CURL_LOG}")" -eq 1 ]
  [ "$(grep -c '^curl .*Accept: application/vnd.github.raw+json.* https://api' "${CURL_LOG}")" -eq 2 ]
  grep -Eq 'https://api\.github\.com/repos/acme/wrap/contents/action\.yml\?ref=[0-9a-f]{40}$' "${CURL_LOG}"
  run grep -E '^curl .*ghs_secrettoken123' "${CURL_LOG}"
  [ "${status}" -eq 1 ]
}

@test "what the API serves is judged like the file server's answer" {
  stub_curl
  uses actions/attest-sbom
  grep -v '^actions/attest@' "${ALLOWED_ACTIONS_FILE}" >"${BATS_TEST_TMPDIR}/less"
  run env ALLOWED_ACTIONS_FILE="${BATS_TEST_TMPDIR}/less" CURL_RAW_CODE=000 "${SCRIPT}"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"calls actions/attest, which is not in the Actions allow-list"* ]]
}

@test "both servers fail: an error with both answers, after one more round on the file server" {
  stub_curl
  uses acme/wrap
  run env CURL_RAW_CODE=503 CURL_CODE=403 "${SCRIPT}"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"failed (HTTP 503; api.github.com: HTTP 403)"* ]]
  [ "$(grep -c '^curl .* https://raw' "${CURL_LOG}")" -eq 2 ]
}

@test "the token goes in a header file and never in the output or the command line" {
  stub_curl
  uses acme/wrap
  run env GITHUB_TOKEN=ghs_secrettoken123 "${SCRIPT}"
  [ "${status}" -eq 0 ]
  [[ "${output}" != *ghs_secrettoken123* ]]
  grep -q 'raw.githubusercontent.com/acme/wrap/1111' "${CURL_LOG}"
  grep -q 'Authorization: Bearer ghs_secrettoken123' "${CURL_LOG}"
  run grep -E '^curl .*ghs_secrettoken123' "${CURL_LOG}"
  [ "${status}" -eq 1 ]
}

@test "a server error after the retries fails closed and does not leak the token" {
  stub_curl
  uses acme/wrap
  run env GITHUB_TOKEN=ghs_secrettoken123 CURL_CODE=503 "${SCRIPT}"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"failed (HTTP 503; api.github.com: HTTP 503)"* ]]
  [[ "${output}" != *ghs_secrettoken123* ]]
}

@test "an empty body is an error, not a pass" {
  stub_curl
  uses acme/wrap
  run env CURL_BODY= "${SCRIPT}"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"empty or has no top-level runs:"* ]]
}

@test "a body without runs: (a proxy page) is an error, not a pass" {
  stub_curl
  uses acme/wrap
  run env CURL_BODY='<html>blocked</html>' "${SCRIPT}"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"empty or has no top-level runs:"* ]]
}

@test "an empty fixture is an error too" {
  uses acme/wrap
  fixture acme/wrap ''
  run "${SCRIPT}"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"empty or has no top-level runs:"* ]]
}

@test "an empty body for a subpath action names the path once" {
  uses acme/tools/sub
  fixture acme/tools/sub ''
  run "${SCRIPT}"
  [ "${status}" -ne 0 ]
  [[ "${output}" == *"acme/tools/sub at "* ]]
  [[ "${output}" != *"subsub"* ]]
}

@test "a subpath of an already-listed repository fails when its full path isn't listed" {
  uses acme/wrap
  fixture acme/wrap $'runs:\n  steps:\n    - uses: github/codeql-action/unlisted@'"${SHA_B}"
  fixture github/codeql-action/unlisted 'runs: {using: node24, main: index.js}'
  run "${SCRIPT}"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"acme/wrap calls github/codeql-action/unlisted,"* ]]
  [[ "${output}" == *"add github/codeql-action/unlisted to the allow-list"* ]]
}

@test "a nested subpath action passes when its full path is listed" {
  uses acme/wrap
  fixture acme/wrap $'runs:\n  steps:\n    - uses: github/codeql-action/init@'"${SHA_B}"
  fixture github/codeql-action/init 'runs: {using: node24, main: index.js}'
  run "${SCRIPT}"
  [ "${status}" -eq 0 ]
}

@test "quoted values are parsed" {
  uses acme/wrap
  fixture acme/wrap $'runs:\n  steps:\n    - uses: "evil/one@'"${SHA_B}"$'"\n    - uses: \'evil/two@'"${SHA_B}"$'\''
  fixture evil/one 'runs: {using: node24}'
  fixture evil/two 'runs: {using: node24}'
  run "${SCRIPT}"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"acme/wrap calls evil/one,"* ]]
  [[ "${output}" == *"acme/wrap calls evil/two,"* ]]
}

@test "a tag-pinned nested action is followed and judged" {
  uses acme/wrap
  fixture acme/wrap $'runs:\n  steps:\n    - uses: evil/inner@v1.2.3'
  fixture evil/inner 'runs: {using: node24}'
  run "${SCRIPT}"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"acme/wrap calls evil/inner,"* ]]
}

@test "a uses: in a YAML comment is ignored" {
  uses acme/wrap
  fixture acme/wrap $'runs:\n  steps:\n    # - uses: evil/inner@'"${SHA_B}"$'\n    - uses: actions/attest@'"${SHA_B}"' # uses: evil/other@'"${SHA_B}"
  fixture actions/attest 'runs: {using: node24}'
  run "${SCRIPT}"
  [ "${status}" -eq 0 ]
}

@test "a uses: line inside a run: block is not an action" {
  uses acme/wrap
  fixture acme/wrap $'runs:\n  steps:\n    - run: |\n        echo hi\n        uses: evil/inner@'"${SHA_B}"
  run "${SCRIPT}"
  [ "${status}" -eq 0 ]
}

# ---- the YAML is read as YAML (the pinned yq), to any depth ----

# nested BODY-LINE: acme/wrap calls evil/inner through the step BODY-LINE (a YAML snippet).
nested_step() {
  uses acme/wrap
  fixture acme/wrap "$(printf 'runs:\n  using: composite\n  steps:\n%s' "$1")"
  fixture evil/inner 'runs: {using: node24}'
}

@test "a nested uses is found in every YAML spelling, not only at the start of a line" {
  local body
  for body in \
    "    - 'uses': evil/inner@${SHA_B}" \
    "    - \"uses\": evil/inner@${SHA_B}" \
    "    - uses : evil/inner@${SHA_B}" \
    "    - { uses: evil/inner@${SHA_B} }" \
    "    - {uses: 'evil/inner@${SHA_B}', name: x}" \
    $'    - uses: >-\n        evil/inner@'"${SHA_B}" \
    $'    - uses: |-\n        evil/inner@'"${SHA_B}" \
    "    - uses: &a evil/inner@${SHA_B}" \
    $'    - name: x\n      uses: evil/inner@'"${SHA_B}"; do
    rm -rf "${FX}"
    mkdir -p "${FX}"
    nested_step "${body}"
    run "${SCRIPT}"
    [ "${status}" -eq 1 ] || {
      echo "passed: ${body}" >&2
      false
    }
    [[ "${output}" == *"acme/wrap calls evil/inner,"* ]]
  done
}

@test "an alias of an anchored uses is resolved" {
  uses acme/wrap
  fixture acme/wrap $'runs:\n  steps:\n    - uses: &x evil/inner@'"${SHA_B}"$'\n    - uses: *x'
  fixture evil/inner 'runs: {using: node24}'
  run "${SCRIPT}"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"acme/wrap calls evil/inner,"* ]]
}

@test "the workflow's own uses in a flow map or with a quoted key is read" {
  printf 'jobs:\n  a:\n    steps:\n      - { uses: acme/wrap@%s }\n      - "uses": acme/other@%s\n' "${SHA_A}" "${SHA_A}" >"${T}/.github/workflows/w.yml"
  fixture acme/wrap $'runs:\n  steps:\n    - uses: evil/inner@'"${SHA_B}"
  fixture acme/other 'runs: {using: node24}'
  fixture evil/inner 'runs: {using: node24}'
  run "${SCRIPT}"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"acme/wrap calls evil/inner,"* ]]
}

@test "a reusable workflow call at job level is fetched as that workflow file and read, a local one is skipped" {
  printf 'jobs:\n  a:\n    uses: ./.github/workflows/other.yml\n  b:\n    uses: acme/flows/.github/workflows/call.yml@%s\n' "${SHA_A}" >"${T}/.github/workflows/w.yml"
  mkdir -p "${FX}/acme/flows/.github/workflows"
  printf 'jobs:\n  x:\n    steps:\n      - uses: evil/inner@%s\n' "${SHA_B}" >"${FX}/acme/flows/.github/workflows/call.yml"
  fixture evil/inner 'runs: {using: node24}'
  run "${SCRIPT}"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"acme/flows/.github/workflows/call.yml calls evil/inner,"* ]]
}

@test "a reusable workflow that is not on the allow-list fails, although its own steps are fine; a listed one passes" {
  mkdir -p "${FX}/acme/unlisted/.github/workflows" "${FX}/acme/flows/.github/workflows"
  printf 'jobs:\n  x:\n    steps:\n      - run: "true"\n' >"${FX}/acme/unlisted/.github/workflows/call.yml"
  cp "${FX}/acme/unlisted/.github/workflows/call.yml" "${FX}/acme/flows/.github/workflows/call.yml"
  printf 'jobs:\n  b:\n    uses: acme/unlisted/.github/workflows/call.yml@%s\n' "${SHA_A}" >"${T}/.github/workflows/w.yml"
  run "${SCRIPT}"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"uses acme/unlisted/.github/workflows/call.yml, which is not in the Actions allow-list"* ]]
  printf 'jobs:\n  b:\n    uses: acme/flows/.github/workflows/call.yml@%s\n' "${SHA_A}" >"${T}/.github/workflows/w.yml"
  run "${SCRIPT}"
  [ "${status}" -eq 0 ]
}

@test "a reusable workflow file without jobs: is an error" {
  printf 'jobs:\n  b:\n    uses: acme/flows/.github/workflows/call.yml@%s\n' "${SHA_A}" >"${T}/.github/workflows/w.yml"
  mkdir -p "${FX}/acme/flows/.github/workflows"
  printf 'on: push\n' >"${FX}/acme/flows/.github/workflows/call.yml"
  run "${SCRIPT}"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"call.yml"*"top-level jobs:"* ]]
}

@test "an action of the repository's own files that is not on the allow-list fails, whatever the YAML spelling" {
  local body
  for body in "      - { uses: acme/unlisted@${SHA_A} }" "      - 'uses': acme/unlisted@${SHA_A}" "      - uses : acme/unlisted@${SHA_A}"; do
    printf 'jobs:\n  a:\n    steps:\n%s\n' "${body}" >"${T}/.github/workflows/w.yml"
    fixture acme/unlisted 'runs: {using: node24}'
    run "${SCRIPT}"
    [ "${status}" -eq 1 ] || {
      echo "passed: ${body}" >&2
      false
    }
    [[ "${output}" == *"w.yml uses acme/unlisted"*"allow-list"* ]]
  done
}

@test "a composite action of the repository that uses an unlisted action fails too" {
  mkdir -p "${T}/.github/actions/mine"
  printf 'runs:\n  using: composite\n  steps:\n    - { uses: acme/unlisted@%s }\n' "${SHA_A}" >"${T}/.github/actions/mine/action.yml"
  uses acme/wrap
  fixture acme/wrap 'runs: {using: node24}'
  fixture acme/unlisted 'runs: {using: node24}'
  run "${SCRIPT}"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"mine/action.yml uses acme/unlisted"* ]]
}

@test "a reference that is not a full commit fails, in our own files and in nested actions" {
  printf 'jobs:\n  a:\n    steps:\n      - uses: acme/wrap@v1\n      - uses: acme/other@%s\n' "${SHA_A}" >"${T}/.github/workflows/w.yml"
  fixture acme/wrap 'runs: {using: node24}'
  fixture acme/other $'runs:\n  steps:\n    - uses: actions/attest@main'
  fixture actions/attest 'runs: {using: node24}'
  run "${SCRIPT}"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"acme/wrap@v1 is not pinned to a full commit"* ]]
  [[ "${output}" == *"actions/attest@main is not pinned to a full commit"* ]]
  [[ "${output}" == *"sha_pinning_required"* ]]
  run grep -c "not pinned" <<<"${output}"
  [ "${output}" -eq 2 ]
}

@test "a composite action of this repository is read for its pinned uses" {
  mkdir -p "${T}/.github/actions/mine"
  printf 'runs:\n  using: composite\n  steps:\n    - uses: acme/wrap@%s\n' "${SHA_A}" >"${T}/.github/actions/mine/action.yml"
  printf 'jobs: {}\n' >"${T}/.github/workflows/w.yml"
  fixture acme/wrap $'runs:\n  steps:\n    - uses: evil/inner@'"${SHA_B}"
  fixture evil/inner 'runs: {using: node24}'
  run "${SCRIPT}"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"acme/wrap calls evil/inner,"* ]]
}

@test "a uses that is not a string, or not an action reference, is an error naming the file and the value" {
  local value
  # shellcheck disable=SC2016 # ${{ }} is literal text here
  for value in 5 '[a]' 'null' '"just-a-word"' '"evil/inner"' '"a b/c@d"' '"${{ matrix.action }}"' '"evil/inner@"' '"/inner@v1"'; do
    rm -rf "${FX}"
    mkdir -p "${FX}"
    uses acme/wrap
    fixture acme/wrap "$(printf 'runs:\n  steps:\n    - uses: %s\n' "${value}")"
    run "${SCRIPT}"
    [ "${status}" -eq 1 ] || {
      echo "passed: ${value}" >&2
      false
    }
    [[ "${output}" == *"acme/wrap"* ]]
    [[ "${output}" == *"uses"* ]]
  done
}

@test "a workflow uses that is not an action reference is an error naming the file and the value" {
  printf 'jobs:\n  a:\n    steps:\n      - uses: 7\n' >"${T}/.github/workflows/w.yml"
  run "${SCRIPT}"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"w.yml"* ]]
  [[ "${output}" == *"7"* ]]
}

@test "a workflow that yq cannot read is an error naming the file, not a pass" {
  uses acme/wrap
  fixture acme/wrap 'runs: {using: node24}'
  printf 'jobs: [\n' >"${T}/.github/workflows/broken.yml"
  run "${SCRIPT}"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"broken.yml"* ]]
}

@test "a workflow with several YAML documents is an error naming the file" {
  uses acme/wrap
  fixture acme/wrap 'runs: {using: node24}'
  printf 'jobs: {}\n---\njobs: {}\n' >"${T}/.github/workflows/two.yml"
  run "${SCRIPT}"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"two.yml"* ]]
  [[ "${output}" == *"documents"* ]]
}

@test "an action with several YAML documents is an error naming it" {
  uses acme/wrap
  fixture acme/wrap $'runs: {using: node24}\n---\nruns: {using: node24}'
  run "${SCRIPT}"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"acme/wrap"*"documents"* ]]
}

@test "the third level and deeper are followed, and the message names the whole chain" {
  uses acme/wrap
  fixture acme/wrap $'runs:\n  steps:\n    - uses: actions/attest@'"${SHA_B}"
  fixture actions/attest $'runs:\n  steps:\n    - uses: actions/checkout@'"${SHA_B}"
  fixture actions/checkout $'runs:\n  steps:\n    - uses: evil/deep@'"${SHA_B}"
  fixture evil/deep 'runs: {using: node24}'
  run "${SCRIPT}"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"actions/checkout (called by acme/wrap -> actions/attest) calls evil/deep,"* ]]
  [[ "${output}" == *"add evil/deep to the allow-list"* ]]
}

@test "a call cycle ends, and a diamond reads the shared action once" {
  uses acme/wrap
  fixture acme/wrap $'runs:\n  steps:\n    - uses: actions/attest@'"${SHA_B}"$'\n    - uses: actions/checkout@'"${SHA_B}"
  fixture actions/attest $'runs:\n  steps:\n    - uses: actions/cache@'"${SHA_B}"
  fixture actions/checkout $'runs:\n  steps:\n    - uses: actions/cache@'"${SHA_B}"
  fixture actions/cache $'runs:\n  steps:\n    - uses: actions/attest@'"${SHA_B}"
  stub_curl_dir
  run "${SCRIPT}"
  [ "${status}" -eq 0 ]
  [ "$(grep -c 'actions/cache/.*/action.yml$' "${CURL_LOG}")" -eq 1 ]
  [ "$(grep -c 'actions/attest/.*/action.yml$' "${CURL_LOG}")" -eq 1 ]
  [ "$(grep -c 'acme/wrap/.*/action.yml$' "${CURL_LOG}")" -eq 1 ]
}

@test "more than 200 different actions is an error, not an endless run" {
  uses acme/a0
  local i
  for ((i = 0; i < 210; i++)); do
    fixture "acme/a${i}" "$(printf 'runs:\n  steps:\n    - uses: actions/checkout@%s\n    - uses: acme/a%d@%s' "${SHA_B}" "$((i + 1))" "${SHA_B}")"
  done
  fixture actions/checkout 'runs: {using: node24}'
  fixture acme/a210 'runs: {using: node24}'
  run "${SCRIPT}"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"more than 200"* ]]
}

# ---- nothing unreadable is a pass ----

@test "an unreadable workflow file is an error naming it, not a missing pin" {
  [ "$(id -u)" -ne 0 ] || skip "root reads everything"
  uses acme/wrap
  fixture acme/wrap 'runs: {using: node24}'
  chmod 000 "${T}/.github/workflows/w.yml"
  run "${SCRIPT}"
  chmod 600 "${T}/.github/workflows/w.yml"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"w.yml"* ]]
}

@test "an unreadable .github/actions folder is an error, a missing one is not" {
  [ "$(id -u)" -ne 0 ] || skip "root reads everything"
  uses acme/wrap
  fixture acme/wrap 'runs: {using: node24}'
  run "${SCRIPT}"
  [ "${status}" -eq 0 ]
  mkdir -p "${T}/.github/actions/x"
  chmod 000 "${T}/.github/actions"
  run "${SCRIPT}"
  chmod 700 "${T}/.github/actions"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *".github/actions"* ]]
}

@test "a missing .github/workflows folder is an error" {
  rm -rf "${T}/.github/workflows"
  run "${SCRIPT}"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *".github/workflows"* ]]
}

# ---- the tools, the library, the usage ----

@test "a missing yq is exit 127 naming it; a yq that is not the pinned one is exit 1" {
  uses acme/wrap
  fixture acme/wrap 'runs: {using: node24}'
  mkdir -p "${BATS_TEST_TMPDIR}/tools" "${BATS_TEST_TMPDIR}/fake"
  # A copy of the scripts without a .tools folder, so the pinned yq does not hide the one on PATH.
  mkdir -p "${BATS_TEST_TMPDIR}/root/scripts"
  cp -R "${SCRIPT%/ci/*}/ci" "${SCRIPT%/ci/*}/lib" "${BATS_TEST_TMPDIR}/root/scripts/"
  cp "${SCRIPT%/scripts/*}/mise.toml" "${BATS_TEST_TMPDIR}/root/"
  local copy="${BATS_TEST_TMPDIR}/root/scripts/ci/nested-actions-check.sh"
  for t in bash env git sed dirname cat awk grep mktemp rm cp id date sort head tail tr find wc cut; do
    [ ! -e "/usr/bin/${t}" ] || ln -sf "/usr/bin/${t}" "${BATS_TEST_TMPDIR}/tools/${t}"
  done
  PATH="${BATS_TEST_TMPDIR}/tools" run -127 "${copy}"
  [[ "${output}" == *"missing tool"*"yq"* ]]
  printf '#!/bin/sh\necho "yq (https://github.com/mikefarah/yq/) version v1.0.0"\n' >"${BATS_TEST_TMPDIR}/fake/yq"
  chmod +x "${BATS_TEST_TMPDIR}/fake/yq"
  PATH="${BATS_TEST_TMPDIR}/fake:${BATS_TEST_TMPDIR}/tools" run "${copy}"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"not the pinned"* ]]
}

@test "an argument is a usage error (2) with the usage; --help prints the usage and exits 0" {
  run --separate-stderr "${SCRIPT}" --bogus
  [ "${status}" -eq 2 ]
  [[ "${stderr}" == *"usage: nested-actions-check.sh (no arguments)"* ]]
  [[ "${stderr}" == *"Usage:"* ]]
  run "${SCRIPT}" --help
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"Usage:"* ]]
}

@test "the token is in the header file only: not in the output, not in an argument, even when the run fails" {
  stub_curl
  uses acme/wrap
  run env GITHUB_TOKEN=ghs_secrettoken123 CURL_BODY='<html>blocked</html>' "${SCRIPT}"
  [ "${status}" -eq 1 ]
  [[ "${output}" != *ghs_secrettoken123* ]]
  run grep -E '^curl .*ghs_secrettoken123' "${CURL_LOG}"
  [ "${status}" -eq 1 ]
}

@test "in a reusable workflow of another repository, a job-level ./ call means that repository at the same commit and is read" {
  printf 'jobs:\n  b:\n    uses: acme/flows/.github/workflows/call.yml@%s\n' "${SHA_A}" >"${T}/.github/workflows/w.yml"
  mkdir -p "${FX}/acme/flows/.github/workflows"
  printf 'jobs:\n  x:\n    uses: ./.github/workflows/inner.yml\n' >"${FX}/acme/flows/.github/workflows/call.yml"
  printf 'jobs:\n  y:\n    steps:\n      - uses: evil/inner@%s\n' "${SHA_B}" >"${FX}/acme/flows/.github/workflows/inner.yml"
  fixture evil/inner 'runs: {using: node24}'
  run "${SCRIPT}"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"acme/flows/.github/workflows/inner.yml (called by "*"call.yml) calls evil/inner"* ]]
  # a listed neighbour with only listed actions passes; the inner workflow itself must be on the allow-list
  printf 'jobs:\n  y:\n    steps:\n      - run: "true"\n' >"${FX}/acme/flows/.github/workflows/inner.yml"
  run "${SCRIPT}"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"calls acme/flows/.github/workflows/inner.yml, which is not in the Actions allow-list"* ]]
  printf '%s\n' 'acme/flows/.github/workflows/inner.yml@*' >>"${ALLOWED_ACTIONS_FILE}"
  run "${SCRIPT}"
  [ "${status}" -eq 0 ]
}

@test "a step-level ./ in a reusable workflow of another repository stays skipped" {
  printf 'jobs:\n  b:\n    uses: acme/flows/.github/workflows/call.yml@%s\n' "${SHA_A}" >"${T}/.github/workflows/w.yml"
  mkdir -p "${FX}/acme/flows/.github/workflows"
  printf 'jobs:\n  x:\n    steps:\n      - uses: ./.github/actions/local\n' >"${FX}/acme/flows/.github/workflows/call.yml"
  run "${SCRIPT}"
  [ "${status}" -eq 0 ]
}

@test "a reusable workflow without a pin is not read: the message names this repository's rule" {
  printf 'jobs:\n  b:\n    uses: acme/flows/.github/workflows/call.yml@main\n' >"${T}/.github/workflows/w.yml"
  run "${SCRIPT}"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"this repository requires it for a reusable workflow too"* ]]
}

@test "a neighbour workflow that calls back to the first one ends, and passes when all is listed" {
  printf 'jobs:\n  b:\n    uses: acme/flows/.github/workflows/call.yml@%s\n' "${SHA_A}" >"${T}/.github/workflows/w.yml"
  mkdir -p "${FX}/acme/flows/.github/workflows"
  printf 'jobs:\n  x:\n    uses: ./.github/workflows/inner.yml\n' >"${FX}/acme/flows/.github/workflows/call.yml"
  printf 'jobs:\n  y:\n    uses: ./.github/workflows/call.yml\n' >"${FX}/acme/flows/.github/workflows/inner.yml"
  printf '%s\n' 'acme/flows/.github/workflows/inner.yml@*' >>"${ALLOWED_ACTIONS_FILE}"
  run timeout 20 "${SCRIPT}"
  [ "${status}" -eq 0 ]
}

# --- the caller's list, the project's tree and the token --------------------------------------

# good: one listed action that calls nothing.
good() {
  uses acme/wrap
  fixture acme/wrap 'runs: {using: node24}'
}

@test "without ALLOWED_ACTIONS_FILE it is exit 2" {
  good
  ALLOWED_ACTIONS_FILE='' run "${SCRIPT}"
  [ "${status}" -eq 2 ]
}

@test "an allow-list that is missing or holds nothing is an error" {
  good
  ALLOWED_ACTIONS_FILE="${BATS_TEST_TMPDIR}/none" run "${SCRIPT}"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"is no file"* ]]
  printf ' \n\n' >"${ALLOWED_ACTIONS_FILE}"
  run "${SCRIPT}"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"holds no pattern"* ]]
}

@test "a relative allow-list counts from PROJECT_ROOT, and no script of the project runs" {
  good
  cp "${ALLOWED_ACTIONS_FILE}" "${T}/allowed.txt"
  mkdir -p "${T}/scripts"
  printf '#!/bin/sh\ntouch "%s"\n' "${BATS_TEST_TMPDIR}/ran" >"${T}/scripts/github-settings.sh"
  chmod +x "${T}/scripts/github-settings.sh"
  cd /
  ALLOWED_ACTIONS_FILE=allowed.txt run "${SCRIPT}"
  [ "${status}" -eq 0 ]
  [ ! -e "${BATS_TEST_TMPDIR}/ran" ]
}

@test "the current folder is the default project; a PROJECT_ROOT that is no folder is exit 2" {
  good
  cd "${T}"
  PROJECT_ROOT='' run "${SCRIPT}"
  [ "${status}" -eq 0 ]
  PROJECT_ROOT="${T}/none" run "${SCRIPT}"
  [ "${status}" -eq 2 ]
}

@test "a link under .github, or a name with a control character, is an error, not skipped" {
  good
  printf 'jobs:\n  a:\n    steps:\n      - uses: evil/x@%s\n' "${SHA_A}" >"${BATS_TEST_TMPDIR}/outside.yml"
  ln -s "${BATS_TEST_TMPDIR}/outside.yml" "${T}/.github/workflows/link.yml"
  run "${SCRIPT}"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"a link or a name"* ]]
  rm "${T}/.github/workflows/link.yml"
  : >"${T}/.github/workflows/"$'a\n::error::b.yml'
  run "${SCRIPT}"
  [ "${status}" -eq 1 ]
  [[ "${output}" != *$'\n::error::'* ]]
}

@test "a redirect is not followed: it fails, and the token goes to raw.githubusercontent.com only" {
  stub_curl
  uses acme/wrap
  run env GITHUB_TOKEN=ghs_secrettoken123 CURL_CODE=302 "${SCRIPT}"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"HTTP 302"* ]]
  run grep -E '^curl .*( -[a-zA-Z]*L| --location)' "${CURL_LOG}"
  [ "${status}" -eq 1 ]
  run grep -E '^curl -q ' "${CURL_LOG}"
  [ "${status}" -eq 0 ]
  run grep -Ev '^curl .* https://(raw\.githubusercontent|api\.github)\.com/[^ ]+$|^Authorization' "${CURL_LOG}"
  [ "${status}" -eq 1 ]
}

# local_action DIR BODY: an action.yml in the project at DIR. step DIR: a workflow step that uses ./DIR.
local_action() {
  mkdir -p "${T}/$1"
  printf '%s\n' "$2" >"${T}/$1/action.yml"
}
step() {
  uses actions/checkout
  fixture actions/checkout 'runs: {using: node24, main: index.js}'
  printf '      - uses: ./%s\n' "$1" >>"${T}/.github/workflows/w.yml"
}

@test "a local action anywhere in the project is read, and what it calls is judged" {
  step tools/x
  local_action tools/x $'runs:\n  using: composite\n  steps:\n    - uses: ./tools/y/'
  local_action tools/y $'runs:\n  using: composite\n  steps:\n    - uses: evil/unlisted@'"${SHA_B}"
  fixture evil/unlisted 'runs: {using: node24, main: index.js}'
  run "${SCRIPT}"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"tools/y/action.yml uses evil/unlisted, which is not in the Actions allow-list"* ]]
}

@test "local actions that call listed actions pass, also the project's own root and a cycle" {
  step ''
  local_action . $'runs:\n  using: composite\n  steps:\n    - uses: ./tools/x'
  local_action tools/x $'runs:\n  using: composite\n  steps:\n    - uses: ./'
  run "${SCRIPT}"
  [ "${status}" -eq 0 ]
}

@test "a folder whose name starts with a space is read, not its neighbour without one" {
  printf 'on: push\njobs:\n  a:\n    runs-on: x\n    steps:\n      - uses: "./ x"\n' >"${T}/.github/workflows/w.yml"
  local_action x 'runs: {using: node24, main: index.js}'
  local_action ' x' $'runs:\n  using: composite\n  steps:\n    - uses: evil/unlisted@'"${SHA_B}"
  fixture evil/unlisted 'runs: {using: node24, main: index.js}'
  run "${SCRIPT}"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *" x/action.yml uses evil/unlisted, which is not in the Actions allow-list"* ]]
}

@test "a folder named like an option is read, not taken as an option" {
  local name
  for name in --lua-prefix=x -n; do
    step "${name}"
    local_action "./${name}" $'runs:\n  using: composite\n  steps:\n    - uses: evil/unlisted@'"${SHA_B}"
    fixture evil/unlisted 'runs: {using: node24, main: index.js}'
    run "${SCRIPT}" < <(:)
    [ "${status}" -eq 1 ]
    [[ "${output}" == *"${name}/action.yml uses evil/unlisted, which is not in the Actions allow-list"* ]]
  done
}

@test "a line break in the name of a local action's folder fails" {
  local dir=$'.github/actions/a\nb'
  uses actions/checkout
  fixture actions/checkout 'runs: {using: node24, main: index.js}'
  printf '      - uses: "./.github/actions/a\\nb"\n' >>"${T}/.github/workflows/w.yml"
  local_action "${dir}" $'runs:\n  using: composite\n  steps:\n    - uses: evil/unlisted@'"${SHA_B}"
  local_action b 'runs: {using: node24, main: index.js}'
  printf 'runs: {using: node24, main: index.js}\n' >"${T}/.github/actions/a"
  run "${SCRIPT}"
  [ "${status}" -eq 1 ]
}

@test "a local action that is not there fails" {
  step sub/module
  run "${SCRIPT}"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"w.yml: uses: ./sub/module: no action.yml or action.yaml there"* ]]
}

@test "a local action behind a link fails" {
  step tools/x
  mkdir -p "${BATS_TEST_TMPDIR}/out"
  printf 'runs: {using: node24, main: index.js}\n' >"${BATS_TEST_TMPDIR}/out/action.yml"
  ln -s "${BATS_TEST_TMPDIR}/out" "${T}/tools"
  mkdir -p "${BATS_TEST_TMPDIR}/out/x"
  cp "${BATS_TEST_TMPDIR}/out/action.yml" "${BATS_TEST_TMPDIR}/out/x/"
  run "${SCRIPT}"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"uses: ./tools/x: a link"* ]]
}

@test "a local action file that is a link fails" {
  step tools/x
  mkdir -p "${T}/tools/x"
  printf 'runs: {using: node24, main: index.js}\n' >"${BATS_TEST_TMPDIR}/out.yml"
  ln -s "${BATS_TEST_TMPDIR}/out.yml" "${T}/tools/x/action.yml"
  run "${SCRIPT}"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"uses: ./tools/x: a link"* ]]
}

@test "a local action outside the project fails" {
  step ../out
  mkdir -p "${T}/../out"
  printf 'runs: {using: node24, main: index.js}\n' >"${T}/../out/action.yml"
  run "${SCRIPT}"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"uses: ./../out: outside the project"* ]]
}

# `$/PATH` in another repository's file is that repository at the same commit: the shared workflows write their own
# actions so.
@test "a \$/ action of another repository is read there, and has to be on the allow-list" {
  uses acme/wrap
  fixture acme/wrap $'runs:\n  using: composite\n  steps:\n    - uses: $/.github/actions/own'
  fixture acme/wrap/.github/actions/own $'runs:\n  using: composite\n  steps:\n    - uses: evil/inner@'"${SHA_B}"
  fixture evil/inner 'runs: {using: node24, main: index.js}'
  run "${SCRIPT}"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"calls acme/wrap/.github/actions/own, which is not in the Actions allow-list"* ]]
  [[ "${output}" == *"calls evil/inner"* ]]
  printf '%s@*\n' acme/wrap/.github/actions/own evil/inner >>"${ALLOWED_ACTIONS_FILE}"
  run "${SCRIPT}"
  [ "${status}" -eq 0 ]
}

@test "the header file has mode 600 and is gone afterwards, also when curl fails" {
  stub_curl
  uses acme/wrap
  for code in 200 503; do
    rm -f "${CURL_LOG}.header"
    run env GITHUB_TOKEN=ghs_secrettoken123 CURL_CODE="${code}" "${SCRIPT}"
    read -r mode file <"${CURL_LOG}.header"
    [ "${mode}" = 600 ]
    [ -n "${file}" ] && [ ! -e "${file}" ]
  done
}

@test "curl retries, and has a connect timeout, a stall limit and a time limit" {
  stub_curl
  uses acme/wrap
  run -0 "${SCRIPT}"
  local limits='--retry-connrefused --connect-timeout 15 --speed-limit 1024 --speed-time 30 --max-time 60 '
  grep -q -- "--retry 2 ${limits}" "${CURL_LOG}"
  run env CURL_CODE=503 "${SCRIPT}"
  [ "${status}" -eq 1 ]
  grep -q -- "--retry 3 ${limits}.*https://api" "${CURL_LOG}"
  grep -q -- "--retry 7 ${limits}.*https://raw" "${CURL_LOG}"
}

@test "a \$/ step in a called workflow file of another repository is read there, and has to be on the allow-list" {
  printf 'jobs:\n  b:\n    uses: acme/flows/.github/workflows/call.yml@%s\n' "${SHA_A}" >"${T}/.github/workflows/w.yml"
  mkdir -p "${FX}/acme/flows/.github/workflows"
  printf 'jobs:\n  x:\n    steps:\n      - uses: $/.github/actions/own\n' >"${FX}/acme/flows/.github/workflows/call.yml"
  fixture acme/flows/.github/actions/own 'runs: {using: node24, main: index.js}'
  run "${SCRIPT}"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"calls acme/flows/.github/actions/own, which is not in the Actions allow-list"* ]]
  printf '%s\n' 'acme/flows/.github/actions/own@*' >>"${ALLOWED_ACTIONS_FILE}"
  run "${SCRIPT}"
  [ "${status}" -eq 0 ]
}

# The shared workflows of lodestar-platform/pipelines, called by a final tag.
# shared_call REF: a job that calls the image release at REF. shared_fixtures: what it reaches, with STEP as the
# one step of its action.
SHARED=lodestar-platform/pipelines/.github/workflows/reusable-build-sign-attest.yml
shared_call() {
  printf 'jobs:\n  b:\n    uses: %s@%s\n' "${1%@*}" "${1##*@}" >"${T}/.github/workflows/w.yml"
  printf '%s@*\n' "${SHARED}" lodestar-platform/pipelines/.github/actions/x \
    lodestar-platform/pipelines/.github/workflows/inner.yml >>"${ALLOWED_ACTIONS_FILE}"
}
shared_fixtures() {
  local base="${FX}/lodestar-platform/pipelines/.github"
  mkdir -p "${base}/workflows" "${base}/actions/x"
  printf 'jobs:\n  x:\n    steps:\n      - uses: $/.github/actions/x\n  y:\n    uses: ./.github/workflows/inner.yml\n' >"${base}/workflows/reusable-build-sign-attest.yml"
  printf 'jobs:\n  z:\n    steps:\n      - uses: $/.github/actions/x\n' >"${base}/workflows/inner.yml"
  printf 'runs:\n  using: composite\n  steps:\n    - %s\n' "$1" >"${base}/actions/x/action.yml"
}

@test "a shared workflow called by a final tag passes, and what it calls is read at that tag" {
  shared_call "${SHARED}@v1.2.3"
  shared_fixtures "uses: actions/attest@${SHA_B}"
  fixture actions/attest 'runs: {using: node24, main: index.js}'
  run "${SCRIPT}"
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"all 1 pinned actions"* ]]
}

@test "a shared workflow's tag is fetched as a tag, never as a branch of that name" {
  shared_call "${SHARED}@v1.2.3"
  shared_fixtures "uses: actions/attest@${SHA_B}"
  fixture actions/attest 'runs: {using: node24, main: index.js}'
  stub_curl_dir
  run "${SCRIPT}"
  [ "${status}" -eq 0 ]
  grep -q 'lodestar-platform/pipelines/refs/tags/v1.2.3/.github/workflows/reusable-build-sign-attest.yml' "${CURL_LOG}"
  grep -q 'lodestar-platform/pipelines/refs/tags/v1.2.3/.github/actions/x/action.yml' "${CURL_LOG}"
  grep -q "actions/attest/${SHA_B}/action.yml" "${CURL_LOG}"
  if grep -q 'pipelines/v1.2.3/' "${CURL_LOG}"; then false; fi
}

@test "behind a shared workflow's tag an action off the allow-list still fails" {
  shared_call "${SHARED}@v1.2.3"
  shared_fixtures "uses: evil/inner@${SHA_B}"
  fixture evil/inner 'runs: {using: node24, main: index.js}'
  run "${SCRIPT}"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"calls evil/inner"* ]]
}

@test "a tag written inside a shared workflow is refused" {
  shared_call "${SHARED}@v1.2.3"
  shared_fixtures "uses: lodestar-platform/pipelines/.github/actions/x@v1.2.3"
  run "${SCRIPT}"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"not pinned to a full commit"* ]]
}

@test "no other reference by tag is taken" {
  local ref
  shared_fixtures 'run: "true"'
  for ref in "${SHARED}@v1" "${SHARED}@v1.2" "${SHARED}@v1.2.3-rc.1" "${SHARED}@v01.2.3" "${SHARED}@main" "${SHARED}@0123456" \
    "${SHARED/lodestar-platform/someone}@v1.2.3" "${SHARED/lodestar/Lodestar}@v1.2.3" "${SHARED/build-sign-attest/backend}@v1.2.3"; do
    shared_call "${ref}"
    run "${SCRIPT}"
    [ "${status}" -eq 1 ]
    [[ "${output}" == *"${ref}"* && "${output}" == *"not pinned to a full commit"* ]]
  done
}

@test "a shared workflow by tag as a step's action is refused" {
  uses "${SHARED}" v1.2.3
  printf '%s@*\n' "${SHARED}" >>"${ALLOWED_ACTIONS_FILE}"
  shared_fixtures 'run: "true"'
  run "${SCRIPT}"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"not pinned to a full commit"* ]]
}
