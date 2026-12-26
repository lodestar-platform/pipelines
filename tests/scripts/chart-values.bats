#!/usr/bin/env bats
# shellcheck disable=SC2016 # stub bodies are single-quoted on purpose
# chart-values.sh: every values file of the project's chart is linted and rendered, against a stand-in helm.

bats_require_minimum_version 1.5.0

load lib/stubs

setup() {
  REPO_ROOT="$(cd "${BATS_TEST_DIRNAME}/../.." && pwd)"
  stubs_init
  # A copy of the scripts with no tools beside it, so the stand-in helm is the one that runs.
  mkdir -p "${BATS_TEST_TMPDIR}/own/scripts"
  cp -R "${REPO_ROOT}/scripts/ci" "${REPO_ROOT}/scripts/lib" "${BATS_TEST_TMPDIR}/own/scripts/"
  SCRIPT="${BATS_TEST_TMPDIR}/own/scripts/ci/chart-values.sh"
  P="${BATS_TEST_TMPDIR}/my proj"
  mkdir -p "${P}/charts/app/ci"
  echo 'name: myservice' >"${P}/project.yaml"
  : >"${P}/charts/app/values.dev.yaml"
  : >"${P}/charts/app/values.prod.yaml"
  : >"${P}/charts/app/ci/identity.yaml"
  : >"${P}/charts/app/ci/edge-values.yaml"
  stub helm '[[ -z "${STUB_HELM_FAIL_WHEN:-}" || "$*" != *"$STUB_HELM_FAIL_WHEN"* ]] || exit 3
echo "kind: ConfigMap"'
  export PROJECT_ROOT="${P}"
  unset CHART DEPLOY_RELEASE SERVICE_NAME GITHUB_STEP_SUMMARY
}

@test "each environment renders with its own file, each ci file with the identity one" {
  GITHUB_STEP_SUMMARY="${BATS_TEST_TMPDIR}/summary" run bash "${SCRIPT}"
  [ "${status}" -eq 0 ]
  local chart="${P}/charts/app"
  stub_called "helm lint ${chart} -f ${chart}/ci/identity.yaml"
  stub_called "helm template myservice ${chart} -f ${chart}/values.dev.yaml"
  stub_called "helm lint ${chart} -f ${chart}/values.prod.yaml"
  stub_called "helm template myservice ${chart} -f ${chart}/ci/identity.yaml -f ${chart}/ci/edge-values.yaml"
  grep -q 'values.dev.*lint and template ok' "${BATS_TEST_TMPDIR}/summary"
}

@test "a lint that fails fails the run" {
  STUB_HELM_FAIL_WHEN=values.prod run bash "${SCRIPT}"
  [ "${status}" -ne 0 ]
}

@test "the release name of the caller wins over project.yaml" {
  DEPLOY_RELEASE=other run bash "${SCRIPT}"
  [ "${status}" -eq 0 ]
  stub_called "helm template other "
}

@test "a chart without a values file or an identity renders its default values" {
  rm "${P}/charts/app/values.dev.yaml" "${P}/charts/app/values.prod.yaml" "${P}"/charts/app/ci/*.yaml
  run bash "${SCRIPT}"
  [ "${status}" -eq 0 ]
  stub_called "helm lint ${P}/charts/app"
  stub_called "helm template myservice ${P}/charts/app"
}

@test "no chart folder, an argument or no project folder is refused" {
  CHART=charts/none run bash "${SCRIPT}"
  [ "${status}" -eq 1 ]
  run bash "${SCRIPT}" x
  [ "${status}" -eq 2 ]
  PROJECT_ROOT="${P}/none" run bash "${SCRIPT}"
  [ "${status}" -eq 2 ]
}

@test "a link that leaves the chart is refused before helm reads it" {
  ln -s /etc/hostname "${P}/charts/app/files.txt"
  run bash "${SCRIPT}"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"link"* ]]
  run ! stub_called "helm "
}
