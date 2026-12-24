#!/usr/bin/env bats
# -----------------------------------------------------------------------------
# kubeconform.bats — scripts/ci/kubeconform.sh in a small copy of the tree, against stand-in helm, kubeconform,
# yq, python3 and k8s-bootstrap.sh: the pass and fail lines, the exit codes, the canaries, the render floor, the
# generated schemas, the guards, and the arguments kubeconform gets (local schemas only).
# -----------------------------------------------------------------------------

# shellcheck disable=SC2016 # stub bodies are single-quoted on purpose
bats_require_minimum_version 1.5.0

load lib/stubs

setup() {
  REPO_ROOT="$(cd "${BATS_TEST_DIRNAME}/../.." && pwd)"
  stubs_init
  printf 'abc' >"${BATS_TEST_TMPDIR}/spec"
  ABC=ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad
  # The gates in a copy with their own pins and spec and no tools, and a project outside it.
  OWN="${BATS_TEST_TMPDIR}/own"
  P="${BATS_TEST_TMPDIR}/my proj"
  mkdir -p "${OWN}/scripts" "${OWN}/tools" "${OWN}/.tools/opt/k8s-openapi-1.0.0" \
    "${P}/scripts" "${P}/charts/app/ci/crds" "${P}/deploy/external-secrets" "${P}/deploy/cloudflared"
  cp -R "${REPO_ROOT}/scripts/ci" "${REPO_ROOT}/scripts/lib" "${OWN}/scripts/"
  echo '# generator' >"${OWN}/scripts/ci/kube_schemas.py"
  echo 'name: myservice' >"${P}/project.yaml"
  cp "${BATS_TEST_TMPDIR}/spec" "${OWN}/.tools/opt/k8s-openapi-1.0.0/k8s-openapi"
  printf 'k8s-openapi\t1.0.0\tany\thttps://example.invalid/x\t%s\n' "${ABC}" >"${OWN}/tools/pins.tsv"
  export PROJECT_ROOT="${P}"
  unset CHART BOOTSTRAP_SCRIPT SECRETSTORE_DIR CLOUDFLARED_DIR RENDER_FLOOR DEPLOY_RELEASE
  : >"${P}/charts/app/values.dev.yaml"
  : >"${P}/charts/app/ci/edge-values.yaml"
  : >"${P}/deploy/external-secrets/secretstore-a.yaml"
  : >"${P}/deploy/cloudflared/c.yaml"
  printf '#!/usr/bin/env bash\necho "kind: ConfigMap"\n' >"${P}/scripts/k8s-bootstrap.sh"
  chmod +x "${P}/scripts/k8s-bootstrap.sh"
  # helm: 30 kinds (the floor is 27); fails when its arguments hold $STUB_HELM_FAIL_WHEN; adds a bad document
  # when they hold $STUB_HELM_BAD
  stub helm '[[ -z "${STUB_HELM_FAIL_WHEN:-}" || "$*" != *"$STUB_HELM_FAIL_WHEN"* ]] || { echo "boom from helm" >&2; exit 1; }
for _ in $(seq 30); do echo "kind: ConfigMap"; done
[[ -z "${STUB_HELM_BAD:-}" || "$*" != *"$STUB_HELM_BAD"* ]] || echo "# BADDOC"'
  # kubeconform: the canaries (unknownField, Widget) fail unless $STUB_CANARY_PASS; a BADDOC fails
  stub kubeconform 'f="${@: -1}"
if grep -qE "unknownField|Widget" "$f"; then [[ -z "${STUB_CANARY_PASS:-}" ]] || exit 0; echo "canary rejected"; exit 1; fi
if grep -q BADDOC "$f"; then echo "bad document"; exit 1; fi
echo "Summary: 30 resources found parsing stdin - Valid: 30, Invalid: 0, Errors: 0, Skipped: 0"'
  stub yq ':'
  # python3: the generator writes one file into its last argument, then dies when $STUB_GENERATOR_DIE
  stub python3 'if [[ "$*" == *" core "* ]]; then mkdir -p "${@: -1}"; echo "{}" > "${@: -1}/a.json"; [[ -z "${STUB_GENERATOR_DIE:-}" ]] || exit 1; fi'
  ORIG_PATH="${PATH}"
  export TMPDIR="${BATS_TEST_TMPDIR}/tmp"
  mkdir -p "${TMPDIR}"
  SCRIPT="${OWN}/scripts/ci/kubeconform.sh"
  CORE="${OWN}/.tools/k8s-schemas/v1.0.0-standalone-strict"
}

# A curated PATH without the named tool, with sha256sum added (the pin check runs first).
path_without() {
  local sha
  sha="$(PATH=/usr/bin:/bin command -v sha256sum)"
  stubs_path_without "$@"
  /usr/bin/ln -sf "${sha}" "${BATS_TEST_TMPDIR}/curated-path/"
}

@test "every render valid: one ok line each and the closing line, on stdout" {
  run --separate-stderr bash "${SCRIPT}"
  [ "${status}" -eq 0 ]
  [ "$(grep -c '^ok   ' <<<"${output}")" -eq 8 ]
  [[ "${output}" == *"ok   dev edge prometheus-operator: Valid: 30, Invalid: 0, Errors: 0, Skipped: 0"* ]]
  [[ "${output}" == *"ok   manifest deploy/cloudflared/c.yaml: Valid: 30"* ]]
  [ "${lines[-1]}" = "kubeconform: all 8 renders valid (strict, offline, Kubernetes 1.0.0)" ]
}

@test "a failed render shows its stderr, the run goes on, exit 1, the count and the name in the last message" {
  STUB_HELM_FAIL_WHEN="monitoring.flavour=gmp" run --separate-stderr bash "${SCRIPT}"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"FAIL dev edge gmp: the render failed"* ]]
  [[ "${output}" == *"boom from helm"* ]]
  [ "$(grep -c '^ok   ' <<<"${output}")" -eq 7 ]
  [[ "${stderr}" == *"kubeconform: 1 of 8 renders failed: dev edge gmp"* ]]
}

@test "a failed validation prints FAIL and the validator's text, exit 1" {
  STUB_HELM_BAD="cloudSqlProxy.enabled" run --separate-stderr bash "${SCRIPT}"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *$'FAIL dev cloud sql proxy\nbad document'* ]]
  [[ "${stderr}" == *"kubeconform: 1 of 8 renders failed: dev cloud sql proxy"* ]]
}

@test "a canary that validates ends the run at once, before any render" {
  STUB_CANARY_PASS=1 run --separate-stderr bash "${SCRIPT}"
  [ "${status}" -eq 1 ]
  [[ "${stderr}" == *"kubeconform: the core kind canary validated; the schemas are not strict"* ]]
  run ! stub_called "helm"
}

@test "a default render below the floor ends the run, exit 1" {
  stub helm 'echo "kind: ConfigMap"'
  run --separate-stderr bash "${SCRIPT}"
  [ "${status}" -eq 1 ]
  [[ "${stderr}" == *"kubeconform: the default render is below its resource floor"* ]]
  [[ "${stderr}" == *"has 1 resources, below the floor of 27"* ]]
}

@test "kubeconform gets local schema locations only: no URL, no -ignore-missing-schemas, no default" {
  run bash "${SCRIPT}"
  [ "${status}" -eq 0 ]
  run ! grep -E 'ignore-missing-schemas|://|schema-location default' <(grep '^kubeconform ' "${STUB_LOG}")
  [ "$(grep -c '^kubeconform .*-strict' "${STUB_LOG}")" -ge 8 ]
  grep -q -- "-schema-location ${OWN}/.tools/k8s-schemas/" "${STUB_LOG}"
  grep -q -- "-schema-location ${P}/charts/app/ci/crds/" "${STUB_LOG}"
}

@test "every missing tool is named with the install hint, exit 127" {
  local t
  for t in helm kubeconform yq python3; do
    PATH="${ORIG_PATH}"
    path_without "${t}"
    run -127 bash "${SCRIPT}"
    [[ "${output}" == *"missing tool(s): ${t}; run make tools"* ]]
  done
}

@test "--help prints the usage on stdout and exits 0 before any tool is needed" {
  path_without helm kubeconform yq python3
  run --separate-stderr bash "${SCRIPT}" --help
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"kubeconform.sh"* ]]
  [ -z "${stderr}" ]
  run -0 bash "${SCRIPT}" -h
}

@test "a stray argument exits 2 and runs nothing" {
  run --separate-stderr bash "${SCRIPT}" extra
  [ "${status}" -eq 2 ]
  [[ "${stderr}" == *"extra"* ]]
  run ! stub_called "helm"
}

@test "a pins file without the k8s-openapi row says so, exit 1" {
  : >"${OWN}/tools/pins.tsv"
  run bash "${SCRIPT}"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"kubeconform: tools/pins.tsv has no k8s-openapi row"* ]]
}

@test "a missing spec says how to install it, exit 1" {
  rm "${OWN}/.tools/opt/k8s-openapi-1.0.0/k8s-openapi"
  run bash "${SCRIPT}"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"is missing: run make tools"* ]]
}

@test "a pin row without a checksum never accepts the spec" {
  printf 'k8s-openapi\t1.0.0\tany\thttps://example.invalid/x\t\n' >"${OWN}/tools/pins.tsv"
  run bash "${SCRIPT}"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"does not match its pin"* ]]
  run ! stub_called "python3"
  run ! stub_called "helm"
}

@test "a pin row with only four columns never accepts the spec" {
  printf 'k8s-openapi\t1.0.0\tany\thttps://example.invalid/x\n' >"${OWN}/tools/pins.tsv"
  run bash "${SCRIPT}"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"does not match its pin"* ]]
}

@test "a spec that differs from its pin is refused, exit 1" {
  printf 'x' >>"${OWN}/.tools/opt/k8s-openapi-1.0.0/k8s-openapi"
  run bash "${SCRIPT}"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"does not match its pin; reinstall it"* ]]
}

@test "schemas are generated once: the second run does not call the generator" {
  run bash "${SCRIPT}"
  [ "${status}" -eq 0 ]
  [ -f "${CORE}/.stamp" ]
  [ -f "${CORE}/a.json" ]
  : >"${STUB_LOG}"
  run bash "${SCRIPT}"
  [ "${status}" -eq 0 ]
  run ! stub_called "python3"
}

@test "a generator that stops half way leaves no schemas the next run takes as complete" {
  STUB_GENERATOR_DIE=1 run bash "${SCRIPT}"
  [ "${status}" -ne 0 ]
  [ ! -e "${CORE}/.stamp" ]
  [ ! -e "${CORE}" ]
  run bash "${SCRIPT}"
  [ "${status}" -eq 0 ]
  stub_called "python3 -I ${OWN}/scripts/ci/kube_schemas.py core"
  [ -f "${CORE}/.stamp" ]
  [ -f "${CORE}/a.json" ]
  [ ! -e "${CORE}.part" ]
}

@test "a changed generator regenerates the schemas" {
  run bash "${SCRIPT}"
  [ "${status}" -eq 0 ]
  echo '# changed' >>"${OWN}/scripts/ci/kube_schemas.py"
  : >"${STUB_LOG}"
  run bash "${SCRIPT}"
  [ "${status}" -eq 0 ]
  stub_called "python3 -I"
}

@test "the work directory is removed on exit, also after a failure" {
  run bash "${SCRIPT}"
  [ -z "$(ls -A "${TMPDIR}")" ]
  STUB_HELM_FAIL_WHEN="gmp" run bash "${SCRIPT}"
  [ "${status}" -eq 1 ]
  [ -z "$(ls -A "${TMPDIR}")" ]
}

@test "the folders are settings, relative to PROJECT_ROOT" {
  mkdir -p "${P}/helm" "${P}/x"
  mv "${P}/charts/app" "${P}/helm/svc"
  mv "${P}/deploy/external-secrets" "${P}/x/stores"
  mv "${P}/deploy/cloudflared" "${P}/x/tunnel"
  mv "${P}/scripts/k8s-bootstrap.sh" "${P}/x/boot.sh"
  CHART=helm/svc SECRETSTORE_DIR=x/stores CLOUDFLARED_DIR="${P}/x/tunnel" BOOTSTRAP_SCRIPT=x/boot.sh run -0 bash "${SCRIPT}"
  [[ "${output}" == *"ok   manifest x/stores/secretstore-a.yaml"* ]]
  [[ "${output}" == *"ok   manifest x/tunnel/c.yaml"* ]]
  [[ "${output}" == *"all 8 renders valid"* ]]
  grep -q -- "-schema-location ${P}/helm/svc/ci/crds/" "${STUB_LOG}"
}

@test "a folder or script that is missing fails, a named one and a default one" {
  local v
  for v in SECRETSTORE_DIR CLOUDFLARED_DIR BOOTSTRAP_SCRIPT; do
    run -1 env "${v}=nope" bash "${SCRIPT}"
    [[ "${output}" == *"renders failed"* ]]
  done
  CHART=nope run -1 bash "${SCRIPT}"
  [[ "${output}" == *"kubeconform: no chart folder ${P}/nope"* ]]
  rm -r "${P}/deploy/cloudflared"
  run -1 bash "${SCRIPT}"
  [[ "${output}" == *"1 of 8 renders failed: manifest deploy/cloudflared/*.yaml"* ]]
}

@test "RENDER_FLOOR sets the floor of the default render" {
  RENDER_FLOOR=31 run -1 bash "${SCRIPT}"
  [[ "${output}" == *"below the floor of 31"* ]]
}

@test "the release is the name of the project's project.yaml, or DEPLOY_RELEASE" {
  run -0 bash "${SCRIPT}"
  stub_called "helm template myservice ${P}/charts/app"
  DEPLOY_RELEASE=other run -0 bash "${SCRIPT}"
  stub_called "helm template other ${P}/charts/app"
  rm "${P}/project.yaml"
  run -2 bash "${SCRIPT}"
  [[ "${output}" == *"project.yaml: not found or not readable"* ]]
}

@test "the pinned tools win over the PATH's" {
  mkdir -p "${OWN}/.tools/bin"
  printf '#!/usr/bin/env bash\necho pinned >&2\nexit 9\n' >"${OWN}/.tools/bin/helm"
  chmod +x "${OWN}/.tools/bin/helm"
  run -1 bash "${SCRIPT}"
  run ! stub_called "helm template"
}

# A curated PATH without sha256sum (macOS), with a shasum that stands for it.
nosha() {
  path_without
  rm "${BATS_TEST_TMPDIR}/curated-path/sha256sum"
  /usr/bin/ln -s /usr/bin/mv "${BATS_TEST_TMPDIR}/curated-path/"
  printf '#!/bin/sh\nshift 2\nexec /usr/bin/sha256sum "$@"\n' >"${BATS_TEST_TMPDIR}/curated-path/shasum"
  /usr/bin/chmod +x "${BATS_TEST_TMPDIR}/curated-path/shasum"
}

@test "without sha256sum the spec is checked with shasum" {
  nosha
  run -0 bash "${SCRIPT}"
  printf 'x' >>"${OWN}/.tools/opt/k8s-openapi-1.0.0/k8s-openapi"
  run -1 bash "${SCRIPT}"
  [[ "${output}" == *"does not match its pin"* ]]
}
