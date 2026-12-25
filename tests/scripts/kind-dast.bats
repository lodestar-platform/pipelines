#!/usr/bin/env bats
# kind-dast.bats: scripts/ci/kind-dast.sh, with stand-ins for docker (it writes ZAP's report) and curl.

bats_require_minimum_version 1.5.0

setup() {
  REPO_ROOT="$(cd "${BATS_TEST_DIRNAME}/../.." && pwd)"
  SCRIPT="${REPO_ROOT}/scripts/ci/kind-dast.sh"
  PROJECT="${BATS_TEST_TMPDIR}/project"
  export DAST_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out" DAST_TARGET_URL="http://127.0.0.1:40123"
  export STUB_LOG="${BATS_TEST_TMPDIR}/calls" STUB_ZAP_EXIT=0 STUB_CURL_EXIT=0
  export DAST_HEALTH_RETRIES=1 SECURITY_DAST_HEALTH_DELAY_SECONDS=0
  mkdir -p "${PROJECT}/infra/security" "${BATS_TEST_TMPDIR}/bin"
  : >"${STUB_LOG}"
  printf 'dast:\n  health_path: /api/v1/health\n' >"${PROJECT}/infra/security/config.yaml"
  # On a runner run.sh wants a checkout, as the job has one.
  git -C "${PROJECT}" init -q
  git -C "${PROJECT}" add infra/security/config.yaml
  cat >"${BATS_TEST_TMPDIR}/bin/docker" <<'STUB'
#!/usr/bin/env bash
printf 'docker %s\n' "$*" >>"${STUB_LOG}"
if [[ "$1" == run ]]; then
  echo '{"site":[{"alerts":[]}]}' >"${DAST_OUTPUT_DIR}/dast/zap.json"
  exit "${STUB_ZAP_EXIT}"
fi
STUB
  cat >"${BATS_TEST_TMPDIR}/bin/curl" <<'STUB'
#!/usr/bin/env bash
printf 'curl %s\n' "$*" >>"${STUB_LOG}"
exit "${STUB_CURL_EXIT}"
STUB
  chmod +x "${BATS_TEST_TMPDIR}/bin/docker" "${BATS_TEST_TMPDIR}/bin/curl"
  export PATH="${BATS_TEST_TMPDIR}/bin:${PATH}"
  cd "${PROJECT}"
}

status_of() { jq -r .status "${DAST_OUTPUT_DIR}/dast/report.json"; }

@test "kind-dast scans the address that the project's target gives, with this repository's ZAP image" {
  run -0 bash "${SCRIPT}"
  [ "$(status_of)" = GREEN ]
  grep -q '127.0.0.1:40123/api/v1/health' "${STUB_LOG}"
  image="$(yq -r .dast.zap_image "${REPO_ROOT}/infra/security/config.yaml")"
  grep '^docker run' "${STUB_LOG}" | grep -F -- "${image} zap-baseline.py -t http://127.0.0.1:40123 "
}

@test "kind-dast fails on findings, whatever the environment says" {
  STUB_ZAP_EXIT=2 SCAN_ADVISORY=1 run -1 bash "${SCRIPT}"
  [ "$(status_of)" = RED ]
}

@test "kind-dast takes no other ZAP image and no other app from the environment" {
  DAST_ZAP_IMAGE=evil/zap DAST_TARGET_IMAGE=evil/app DAST_TARGET_RUNNING=false run -0 bash "${SCRIPT}"
  run ! grep evil "${STUB_LOG}"
}

@test "kind-dast is not green when the app does not answer" {
  STUB_CURL_EXIT=7 run -3 bash "${SCRIPT}"
  [ "$(status_of)" = SKIPPED ]
}

@test "kind-dast refuses an address that is not this machine's" {
  for url in "" "https://example.com" "http://127.0.0.1" "http://127.0.0.1.example.com:80" "http://localhost:80/x" "http://127.0.0.1:80 -z"; do
    DAST_TARGET_URL="${url}" run -2 bash "${SCRIPT}"
    [[ "${output}" == *"DAST_TARGET_URL"* ]]
  done
  [ ! -s "${STUB_LOG}" ]
}

@test "kind-dast needs a folder for its report" {
  DAST_OUTPUT_DIR="" run -2 bash "${SCRIPT}"
  [[ "${output}" == *"DAST_OUTPUT_DIR"* ]]
}
