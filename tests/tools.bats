#!/usr/bin/env bats
# scripts/tools.sh: nothing is linked or run from a download that does not match its pin.

setup() {
  script="${BATS_TEST_DIRNAME}/../scripts/tools.sh"
  export TOOLS_DIR="${BATS_TEST_TMPDIR}/tools" PINS="${BATS_TEST_TMPDIR}/pins.tsv"
}

@test "tools refuses a download with another checksum" {
  printf 'fake\n' >"${BATS_TEST_TMPDIR}/mise"
  for platform in linux-amd64 darwin-arm64; do
    printf 'mise\t1.0.0\t%s\tfile://%s\t%064d\n' "${platform}" "${BATS_TEST_TMPDIR}/mise" 0
  done >"${PINS}"
  TOOLS_PROTO='=file' run bash "${script}" install
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"checksum mismatch"* ]]
  [ ! -e "${TOOLS_DIR}/bin/mise" ]
}

@test "tools lists what it would install and changes nothing on a dry run" {
  unset PINS
  run bash "${script}" --dry-run install
  [ "${status}" -eq 0 ]
  for tool in uv actionlint zizmor gitleaks shellcheck shfmt bats jq yq cosign hadolint squawk oasdiff helm kubeconform promtool node k8s-openapi; do
    [[ "${output}" == *"${tool}"* ]]
  done
  [[ "${output}" == *"--require-hashes"* ]]
  [ ! -e "${TOOLS_DIR}" ]
}

@test "tools exits 2 on an unknown command" {
  run bash "${script}" remove
  [ "${status}" -eq 2 ]
}
