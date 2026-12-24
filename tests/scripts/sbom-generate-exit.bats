#!/usr/bin/env bats
# -----------------------------------------------------------------------------
# sbom-generate-exit.bats -- characterization tests (T1c, "tests" tag) for the exit
# and output paths of infra/security/sbom-generate.sh (reusable-build.yml runs it
# with -q -O; a non-zero exit fails the build job). A stub syft prints a SBOM of
# the requested format; yq and jq are the real readers. No docker, no registry,
# no network. Bugs are tagged "# bug: fixed in T2x".
# -----------------------------------------------------------------------------

# shellcheck disable=SC2016 # stub bodies and fixtures are single-quoted on purpose
bats_require_minimum_version 1.5.0

load lib/stubs

setup() {
  SCRIPT="$(cd "${BATS_TEST_DIRNAME}/../../infra/security" && pwd)/sbom-generate.sh"
  stubs_init
  export LIB_TS=0 NO_COLOR=1
  # Run from an empty directory: the script reads ./image-ref.txt, ./scan.env and ./image-digests.env by default.
  cd "${BATS_TEST_TMPDIR}" || return 1
  OUT="${BATS_TEST_TMPDIR}/out"
  export SEC_OUTPUT_DIR="${OUT}"
  export CONFIG_FILE="${BATS_TEST_TMPDIR}/config.yaml"
  cat >"${CONFIG_FILE}" <<'YAML'
sbom:
  format: cyclonedx-json
  enable:
    image: true
    project: false
    root: false
image:
  env_file: scan.env
  digest_file: image-digests.env
  services:
    - name: demo
      env_var: DEMO_IMAGE
      docker_env_var: DEMO_IMAGE_DOCKER
      match: demo
paths:
  projects: []
YAML
  # syft prints a SBOM in the format given by -o (SYFT_BODY overrides it, SYFT_RC is the exit code).
  stub syft '
if [[ "$1" == version ]]; then echo "syft 0.0.0"; exit 0; fi
body=""
while [[ $# -gt 0 ]]; do [[ "$1" == -o ]] && fmt="$2"; shift; done
case "$fmt" in
  cyclonedx-json) body="{\"bomFormat\":\"CycloneDX\"}" ;;
  spdx-json) body="{\"spdxVersion\":\"SPDX-2.3\"}" ;;
  syft-json) body="{\"artifacts\":[]}" ;;
esac
printf "%s\n" "${SYFT_BODY:-$body}"
exit "${SYFT_RC:-0}"'
  DIGEST="sha256:$(printf 'a%.0s' {1..64})"
}

@test "-h prints the usage on stdout and exits 0" {
  run bash "${SCRIPT}" -h
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"Usage: sbom-generate.sh"* ]]
}

@test "an image SBOM from a digest names the registry target, and the index lists it" {
  printf 'DEMO_IMAGE=registry.example.test/team/demo:1.0\n' >scan.env
  printf 'DEMO_IMAGE_DIGEST=%s\n' "${DIGEST}" >image-digests.env
  run bash "${SCRIPT}" -q -O "${OUT}"
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"SBOM generation complete (2 files)"* ]]
  stub_called "syft registry:registry.example.test/team/demo@${DIGEST} "
  [ -f "${OUT}/sbom/demo.image.sbom.cdx.json" ]
  run jq -r '.format, .entries[0].name, .entries[0].path' "${OUT}/sbom/index.json"
  [ "${output}" = $'cyclonedx-json\ndemo.image.sbom.cdx\ndemo.image.sbom.cdx.json' ]
}

@test "without a digest the tag is scanned from the registry; a local daemon ref wins over the tag" {
  printf 'DEMO_IMAGE=registry.example.test/team/demo:1.0\n' >scan.env
  run bash "${SCRIPT}" -q -O "${OUT}"
  [ "${status}" -eq 0 ]
  stub_called "syft registry:registry.example.test/team/demo:1.0 "
  printf 'DEMO_IMAGE_DOCKER=docker:demo:local\n' >>scan.env
  run bash "${SCRIPT}" -q -O "${OUT}"
  [ "${status}" -eq 0 ]
  stub_called "syft docker:demo:local "
}

@test "SBOM_FORMAT=spdx-json is passed to syft and names the file .spdx.json" {
  printf 'DEMO_IMAGE=registry.example.test/team/demo:1.0\n' >scan.env
  SBOM_FORMAT=spdx-json run bash "${SCRIPT}" -q -O "${OUT}"
  [ "${status}" -eq 0 ]
  stub_called "-o spdx-json"
  [ -f "${OUT}/sbom/demo.image.sbom.spdx.json" ]
}

@test "project mode writes one SBOM per existing path and skips a missing one with a warning" {
  mkdir -p "${BATS_TEST_TMPDIR}/svc"
  SBOM_ENABLE_IMAGE=false SBOM_ENABLE_PROJECT=true SBOM_PROJECT_PATHS="${BATS_TEST_TMPDIR}/svc ${BATS_TEST_TMPDIR}/gone" \
    run bash "${SCRIPT}" -q -O "${OUT}"
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"Project path not found: ${BATS_TEST_TMPDIR}/gone (skipped)"* ]]
  stub_called "syft dir:${BATS_TEST_TMPDIR}/svc "
  [ -n "$(find "${OUT}/sbom" -name "*.project.sbom.cdx.json")" ]
}

@test "-p sets the project paths and replaces the environment's list" {
  mkdir -p "${BATS_TEST_TMPDIR}/svc" "${BATS_TEST_TMPDIR}/other"
  SBOM_ENABLE_IMAGE=false SBOM_ENABLE_PROJECT=true SBOM_PROJECT_PATHS="${BATS_TEST_TMPDIR}/other" \
    run bash "${SCRIPT}" -q -O "${OUT}" -p "${BATS_TEST_TMPDIR}/svc"
  [ "${status}" -eq 0 ]
  stub_called "syft dir:${BATS_TEST_TMPDIR}/svc "
  run ! stub_called "syft dir:${BATS_TEST_TMPDIR}/other "
}

@test "-p with no environment list or config path scans the given path" {
  mkdir -p "${BATS_TEST_TMPDIR}/svc"
  SBOM_ENABLE_IMAGE=false SBOM_ENABLE_PROJECT=true run bash "${SCRIPT}" -q -O "${OUT}" -p "${BATS_TEST_TMPDIR}/svc"
  [ "${status}" -eq 0 ]
  [[ "${output}" != *"No project paths configured"* ]]
  stub_called "syft dir:${BATS_TEST_TMPDIR}/svc "
}

@test "no image resolved and project mode off exits 2" {
  run bash "${SCRIPT}" -q -O "${OUT}"
  [ "${status}" -eq 2 ]
  [[ "${output}" == *"No runtime images resolved from scan.env or image-ref.txt"* ]]
  [ ! -e "${OUT}/sbom/index.json" ]
}

@test "no image resolved but project mode on warns and continues" {
  mkdir -p "${BATS_TEST_TMPDIR}/svc"
  SBOM_ENABLE_PROJECT=true SBOM_PROJECT_PATHS="${BATS_TEST_TMPDIR}/svc" run bash "${SCRIPT}" -q -O "${OUT}"
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"No images found, continuing with project scan only"* ]]
}

@test "a syft that prints invalid JSON exits 2 and leaves no SBOM behind" {
  printf 'DEMO_IMAGE=registry.example.test/team/demo:1.0\n' >scan.env
  SYFT_BODY='not json' run bash "${SCRIPT}" -q -O "${OUT}"
  [ "${status}" -eq 2 ]
  [[ "${output}" == *"Invalid JSON"* ]]
  [ ! -e "${OUT}/sbom/demo.image.sbom.cdx.json" ]
}

@test "a SBOM of the wrong format exits 2" {
  printf 'DEMO_IMAGE=registry.example.test/team/demo:1.0\n' >scan.env
  SYFT_BODY='{"spdxVersion":"SPDX-2.3"}' run bash "${SCRIPT}" -q -O "${OUT}"
  [ "${status}" -eq 2 ]
  [[ "${output}" == *"Not CycloneDX"* ]]
}

@test "a failing syft stops the run with its own exit code and an ERROR line" {
  printf 'DEMO_IMAGE=registry.example.test/team/demo:1.0\n' >scan.env
  SYFT_RC=4 run bash "${SCRIPT}" -q -O "${OUT}"
  [ "${status}" -eq 4 ]
  [[ "${output}" == *"(exit 4)"* ]]
  [ ! -e "${OUT}/sbom/index.json" ]
}

@test "an unsupported format from the environment exits 2" {
  SBOM_FORMAT=bogus run bash "${SCRIPT}" -q -O "${OUT}"
  [ "${status}" -eq 2 ]
  [[ "${output}" == *"Unsupported SBOM format: bogus"* ]]
}

@test "a missing syft exits 2 and names it" {
  rm "${STUB_BIN}/syft"
  stubs_path_without syft
  run bash "${SCRIPT}" -q -O "${OUT}"
  [ "${status}" -eq 2 ]
  [[ "${output}" == *"missing required command(s):"*"syft"* ]]
}

@test "an unknown option exits 2" {
  run bash "${SCRIPT}" -q -x
  [ "${status}" -eq 2 ]
  [[ "${output}" == *"Invalid option -x"* ]]
}

@test "an option with no value exits 2 with its own message" {
  run bash "${SCRIPT}" -q -O
  [ "${status}" -eq 2 ]
  [[ "${output}" == *"Option -O requires an argument"* ]]
}

@test "a positional word exits 2 and names it" {
  printf 'DEMO_IMAGE=registry.example.test/team/demo:1.0\n' >scan.env
  run bash "${SCRIPT}" -q -O "${OUT}" stray
  [ "${status}" -eq 2 ]
  [[ "${output}" == *"Unexpected argument: stray"* ]]
  [ ! -e "${OUT}/sbom/index.json" ]
}

@test "-F sets the format before the extension is chosen: syft gets it and the file is .spdx.json" {
  printf 'DEMO_IMAGE=registry.example.test/team/demo:1.0\n' >scan.env
  run bash "${SCRIPT}" -q -O "${OUT}" -F spdx-json
  [ "${status}" -eq 0 ]
  stub_called "-o spdx-json"
  [ -f "${OUT}/sbom/demo.image.sbom.spdx.json" ]
  [ ! -e "${OUT}/sbom/demo.image.sbom.cdx.json" ]
}

@test "-F with an unsupported format exits 2" {
  run bash "${SCRIPT}" -q -O "${OUT}" -F bogus
  [ "${status}" -eq 2 ]
  [[ "${output}" == *"Unsupported SBOM format: bogus"* ]]
}

@test "-p alone turns project SBOMs on although sbom.enable.project is false" {
  mkdir -p "${BATS_TEST_TMPDIR}/svc"
  SBOM_ENABLE_IMAGE=false run bash "${SCRIPT}" -q -O "${OUT}" -p "${BATS_TEST_TMPDIR}/svc"
  [ "${status}" -eq 0 ]
  stub_called "syft dir:${BATS_TEST_TMPDIR}/svc "
}

@test "-v logs the syft command on stderr, quoted, with no xtrace and no environment value; the SBOM equals a run without -v" {
  export SCAN_TOKEN=env-secret-value-1234
  printf 'DEMO_IMAGE=registry.example.test/team/demo:1.0\n' >scan.env
  run --separate-stderr bash "${SCRIPT}" -q -O "${OUT}"
  [ "${status}" -eq 0 ]
  plain="${output}"
  cp "${OUT}/sbom/demo.image.sbom.cdx.json" "${BATS_TEST_TMPDIR}/plain.json"
  run --separate-stderr bash "${SCRIPT}" -q -v -O "${OUT}"
  [ "${status}" -eq 0 ]
  [ "${output}" = "${plain}" ]
  cmp "${OUT}/sbom/demo.image.sbom.cdx.json" "${BATS_TEST_TMPDIR}/plain.json"
  [[ "${stderr}" == *"cmd: syft registry:registry.example.test/team/demo:1.0 --exclude "* ]]
  [[ "${stderr}" == *'--exclude \*\*/node_modules/\*\*/yarn.lock'* ]]
  [[ "${stderr}" != *env-secret-value* ]]
  [[ "${stderr}" != *SYFT_CHECK_FOR_APP_UPDATE* ]]
  run grep -c '^+' <<<"${stderr}"
  [ "${output}" = 0 ]
}

@test "-v hides credentials in an image reference (user:password@ in a URL or before a host)" {
  printf 'DEMO_IMAGE=https://user:hunter2@reg.example.test/demo:1\n' >scan.env
  run --separate-stderr bash "${SCRIPT}" -q -v -O "${OUT}"
  [ "${status}" -eq 0 ]
  [[ "${stderr}" == *"cmd: syft registry:***@reg.example.test/demo:1 "* ]]
  [[ "${stderr}" != *hunter2* ]]
  printf 'DEMO_IMAGE=user:hunter2@reg.example.test/demo:1\n' >scan.env
  run --separate-stderr bash "${SCRIPT}" -q -v -O "${OUT}"
  [ "${status}" -eq 0 ]
  [[ "${stderr}" == *"cmd: syft registry:***@reg.example.test/demo:1 "* ]]
  [[ "${stderr}" != *hunter2* ]]
}

@test "-v keeps a digest reference (repo@sha256:...) readable" {
  printf 'DEMO_IMAGE=registry.example.test/team/demo:1.0\n' >scan.env
  printf 'DEMO_IMAGE_DIGEST=%s\n' "${DIGEST}" >image-digests.env
  run --separate-stderr bash "${SCRIPT}" -q -v -O "${OUT}"
  [ "${status}" -eq 0 ]
  [[ "${stderr}" == *"cmd: syft registry:registry.example.test/team/demo@${DIGEST} "* ]]
}

# vlog_cmd of the script, called on its own: each argument is shown with the credentials hidden.
_vlog() {
  export VERBOSE=true
  eval "$(sed -n '/^vlog_cmd() {/,/^}/p' "${SCRIPT}")"
  vlog_cmd "$@" 2>&1
}

@test "vlog_cmd hides everything up to the last @ and after a ?, keeping the scheme" {
  D=$(printf 'b%.0s' {1..64})
  [ "$(_vlog syft registry:user:p@ss@reg.example.test/demo:1)" = "cmd: syft registry:***@reg.example.test/demo:1" ]
  [ "$(_vlog syft https://user:p@ss@host/x)" = "cmd: syft https://***@host/x" ]
  [ "$(_vlog syft user:pa/ss@host/x)" = "cmd: syft ***@host/x" ]
  [ "$(_vlog syft https://user:pa/ss@host/x)" = "cmd: syft https://***@host/x" ]
  [ "$(_vlog syft registry:user:pa/ss@host/x)" = "cmd: syft registry:***@host/x" ]
  [ "$(_vlog syft 'user:pa ss@host/x')" = "cmd: syft ***@host/x" ]
  [ "$(_vlog syft TOKEN-abc123@host/x)" = "cmd: syft ***@host/x" ]
  [ "$(_vlog syft 'docker:tok@en@host/x')" = "cmd: syft docker:***@host/x" ]
  [ "$(_vlog syft 'https://host/x?token=sekrit&a=b')" = "cmd: syft https://host/x\\?***" ]
  [ "$(_vlog syft "https://u:p@ss@host/x@sha256:${D}")" = "cmd: syft https://***@host/x@sha256:${D}" ]
  [ "$(_vlog syft 'https://user:PWabc?def@host/x')" = "cmd: syft https://***" ]
  [ "$(_vlog syft 'registry:user:PWabc?def@host/x:1')" = "cmd: syft registry:***" ]
  [ "$(_vlog syft 'user:PW?@host/x')" = "cmd: syft ***" ]
  [ "$(_vlog syft 'https://host/x?mail=a@b&token=PW')" = "cmd: syft https://***" ]
  [ "$(_vlog syft 'user:PW@host/x?token=PW')" = "cmd: syft ***@host/x\\?***" ]
  run _vlog syft 'https://user:PWabc?def@host/x' 'user:PW?@host/x' 'user:PW@host/x?token=PW'
  [[ "${output}" != *PW* ]]
  run _vlog syft registry:user:p@ss@reg.example.test/demo:1 'user:pa ss@host/x' 'h/x?token=sekrit'
  [[ "${output}" != *p@ss* && "${output}" != *"pa ss"* && "${output}" != *sekrit* && "${output}" != *"ss@"* ]]
}

@test "vlog_cmd keeps references, options and paths readable" {
  D=$(printf 'c%.0s' {1..64})
  [ "$(_vlog syft "host:5000/repo@sha256:${D}")" = "cmd: syft host:5000/repo@sha256:${D}" ]
  [ "$(_vlog syft "demo:1.0@sha256:${D}")" = "cmd: syft demo:1.0@sha256:${D}" ]
  [ "$(_vlog syft "registry:host:5000/repo@sha256:${D}")" = "cmd: syft registry:host:5000/repo@sha256:${D}" ]
  [ "$(_vlog syft registry:host:5000/repo:tag)" = "cmd: syft registry:host:5000/repo:tag" ]
  [ "$(_vlog syft dir:node@20/app)" = "cmd: syft dir:node@20/app" ]
  [ "$(_vlog grype sbom:/t/a@b/x.json -o json --fail-on high)" = "cmd: grype sbom:/t/a@b/x.json -o json --fail-on high" ]
  [ "$(_vlog grant list /t/a@b/x.json -f ./o/x.json)" = "cmd: grant list /t/a@b/x.json -f ./o/x.json" ]
}

@test "the three scripts carry the same vlog_cmd" {
  d="$(dirname "${SCRIPT}")"
  want="$(sed -n '/^vlog_cmd() {/,/^}/p' "${SCRIPT}")"
  [ -n "${want}" ]
  [ "$(sed -n '/^vlog_cmd() {/,/^}/p' "${d}/scan-licenses.sh")" = "${want}" ]
  [ "$(sed -n '/^vlog_cmd() {/,/^}/p' "${d}/scan-vulnerabilities.sh")" = "${want}" ]
}
