#!/usr/bin/env bats
# -----------------------------------------------------------------------------
# playwright-deps.bats — scripts/ci/playwright-deps.sh with stub sudo and pnpm and APT_CONF_DIR in a temp dir:
# the CI-only guard, the apt drop-in, and the retry.sh call it ends in. Nothing touches apt or the network.
# -----------------------------------------------------------------------------

# shellcheck disable=SC2016 # stub bodies are single-quoted on purpose
bats_require_minimum_version 1.5.0

load lib/stubs

setup() {
  REPO_ROOT="$(cd "${BATS_TEST_DIRNAME}/../.." && pwd)"
  SCRIPT="${REPO_ROOT}/scripts/ci/playwright-deps.sh"
  stubs_init
  stub_nosleep
  stub sudo '"$@"'
  stub pnpm 'exit "${STUB_PNPM_RC:-0}"'
  export APT_CONF_DIR="${BATS_TEST_TMPDIR}/apt"
  mkdir -p "${APT_CONF_DIR}"
  export GITHUB_ACTIONS=true
}

@test "outside GitHub Actions it refuses, exit 2, before sudo or apt config" {
  GITHUB_ACTIONS=false run bash "${SCRIPT}"
  [ "${status}" -eq 2 ]
  [[ "${output}" == *"runs on a GitHub Actions runner only"* ]]
  [ ! -s "${STUB_LOG}" ]
  [ -z "$(ls "${APT_CONF_DIR}")" ]
}

@test "an unset GITHUB_ACTIONS refuses too" {
  run env -u GITHUB_ACTIONS bash "${SCRIPT}"
  [ "${status}" -eq 2 ]
  [ ! -s "${STUB_LOG}" ]
}

@test "the apt drop-in is written through sudo tee, with the lock wait, the retries and the timeouts" {
  run bash "${SCRIPT}"
  [ "${status}" -eq 0 ]
  stub_called "sudo tee ${APT_CONF_DIR}/80-ci-network"
  f="${APT_CONF_DIR}/80-ci-network"
  grep -qF 'DPkg::Lock::Timeout "600";' "${f}"
  grep -qF 'Acquire::Retries "5";' "${f}"
  grep -qF 'Acquire::http::Timeout "30";' "${f}"
  grep -qF 'Acquire::https::Timeout "30";' "${f}"
}

@test "it ends in retry.sh: 2 attempts, 30 s apart, 600 s each, pnpm exec playwright install-deps chromium" {
  run bash "${SCRIPT}"
  [ "${status}" -eq 0 ]
  stub_called "pnpm exec playwright install-deps chromium"
}

@test "a failing install is attempted twice with one 30 s wait, and its status is the script's" {
  STUB_PNPM_RC=4 run bash "${SCRIPT}"
  [ "${status}" -eq 4 ]
  [ "$(grep -c '^pnpm ' "${STUB_LOG}")" -eq 2 ]
  [ "$(grep -c '^sleep 30$' "${STUB_LOG}")" -eq 1 ]
  [[ "${output}" == *"::error::'pnpm' failed after 2 attempts"* ]]
}

@test "running it twice rewrites the same drop-in" {
  run bash "${SCRIPT}"
  [ "${status}" -eq 0 ]
  cp "${APT_CONF_DIR}/80-ci-network" "${BATS_TEST_TMPDIR}/first"
  run bash "${SCRIPT}"
  [ "${status}" -eq 0 ]
  cmp "${BATS_TEST_TMPDIR}/first" "${APT_CONF_DIR}/80-ci-network"
}

@test "-h and --help print the usage and exit 0, outside GitHub Actions too" {
  GITHUB_ACTIONS=false run bash "${SCRIPT}" -h
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"Usage: playwright-deps.sh"* ]]
  GITHUB_ACTIONS=false run bash "${SCRIPT}" --help
  [ "${status}" -eq 0 ]
  [ ! -s "${STUB_LOG}" ]
}

@test "an argument is misuse, exit 2, before sudo or apt config" {
  run bash "${SCRIPT}" now
  [ "${status}" -eq 2 ]
  [ ! -s "${STUB_LOG}" ]
  [ -z "$(ls "${APT_CONF_DIR}")" ]
}

@test "a missing sudo is exit 127, before apt config" {
  stubs_path_without sudo
  run -127 bash "${SCRIPT}"
  [ -z "$(ls "${APT_CONF_DIR}")" ]
}

@test "a missing pnpm is exit 127, before apt config" {
  stubs_path_without pnpm
  run -127 bash "${SCRIPT}"
  [ -z "$(ls "${APT_CONF_DIR}")" ]
}
