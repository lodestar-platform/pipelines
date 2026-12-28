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

@test "a download from a busy server is tried for about two minutes" {
  mkdir -p "${BATS_TEST_TMPDIR}/bin"
  # shellcheck disable=SC2016 # expanded by the stand-in
  printf '%s\n' '#!/usr/bin/env bash' 'echo "$*" >"${BATS_TEST_TMPDIR}/arguments"' 'exit 22' >"${BATS_TEST_TMPDIR}/bin/curl"
  chmod +x "${BATS_TEST_TMPDIR}/bin/curl"
  for platform in linux-amd64 darwin-arm64; do
    printf 'mise\t1.0.0\t%s\thttps://example.invalid/mise\t%064d\n' "${platform}" 0
  done >"${PINS}"
  run env PATH="${BATS_TEST_TMPDIR}/bin:${PATH}" bash "${script}" install
  [ "${status}" -eq 22 ]
  # curl waits 1, 2, 4 ... 64 seconds between eight tries
  [[ "$(cat "${BATS_TEST_TMPDIR}/arguments")" == *"--retry 7 --retry-connrefused "* ]]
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

@test "checkov and guarddog get a venv of their own, by hash, after install" {
  unset PINS
  run bash "${script}" checkov
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"make tools"* ]]
  mkdir -p "${TOOLS_DIR}/bin"
  # shellcheck disable=SC2016 # the stand-in expands it
  printf '%s\n' '#!/usr/bin/env bash' 'echo "$*" >>"${TOOLS_DIR}/uv.log"' >"${TOOLS_DIR}/bin/uv"
  chmod +x "${TOOLS_DIR}/bin/uv"
  for tool in checkov guarddog; do
    run bash "${script}" --dry-run "${tool}"
    [[ "${output}" == *"tools/requirements/${tool}.txt (--require-hashes)"* ]]
    run bash "${script}" "${tool}"
    [ "${status}" -eq 0 ]
    [ "$(readlink "${TOOLS_DIR}/bin/${tool}")" = "${TOOLS_DIR}/venv-${tool}/bin/${tool}" ]
    # without --no-bin uv links python3.x into ~/.local/bin
    grep -q -- "^python install --no-bin [0-9]" "${TOOLS_DIR}/uv.log"
    grep -q -- "--python ${TOOLS_DIR}/venv-${tool}/bin/python --require-hashes --no-deps -r .*/tools/requirements/${tool}.txt" "${TOOLS_DIR}/uv.log"
  done
}

@test "kubescape gets its framework files by hash; another content is refused" {
  mkdir -p "${BATS_TEST_TMPDIR}/bin"
  # shellcheck disable=SC2016 # the stand-in expands it
  printf '%s\n' '#!/usr/bin/env bash' 'while [ "$#" -gt 0 ]; do [ "$1" != -o ] || printf data >"$2"; shift; done' >"${BATS_TEST_TMPDIR}/bin/curl"
  chmod +x "${BATS_TEST_TMPDIR}/bin/curl"
  export PATH="${BATS_TEST_TMPDIR}/bin:${PATH}" PINS="${BATS_TEST_TMPDIR}/kubescape.tsv"
  sum="$(printf data | sha256sum | cut -d' ' -f1)"
  for name in nsa mitre inputs; do printf 'kubescape-%s\tv1\tany\thttps://h.example/%s\t%s\n' "${name}" "${name}" "${sum}"; done >"${PINS}"
  run bash "${script}" kubescape
  [ "${status}" -eq 0 ]
  for name in nsa mitre inputs; do [ "$(cat "${TOOLS_DIR}/opt/kubescape-${name}-v1/kubescape-${name}")" = data ]; done
  rm -r "${TOOLS_DIR:?}/opt"
  sed -i "s/${sum}/${sum//[0-9]/0}/" "${PINS}"
  run bash "${script}" kubescape
  [ "${status}" -ne 0 ]
  [ ! -e "${TOOLS_DIR}/opt/kubescape-nsa-v1/kubescape-nsa" ]
}

@test "tools mise runs the pinned mise in the repository with these settings and no token" {
  mkdir -p "${TOOLS_DIR}/bin"
  # shellcheck disable=SC2016 # the stand-in expands it
  printf '%s\n' '#!/usr/bin/env bash' 'echo "$* token=${GITHUB_TOKEN:-none} config=${MISE_OVERRIDE_CONFIG_FILENAMES}"' >"${TOOLS_DIR}/bin/mise"
  chmod +x "${TOOLS_DIR}/bin/mise"
  GITHUB_TOKEN=x run bash "${script}" mise lock --platform linux-x64
  [ "${status}" -eq 0 ]
  [ "${output}" = "lock --platform linux-x64 token=none config=mise.toml" ]
}

@test "tools only installs mise and the named tools" {
  unset PINS
  run bash "${script}" --dry-run only jq yq
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"==> mise "* && "${output}" == *"==> jq "* && "${output}" == *"==> yq "* ]]
  [[ "${output}" != *"==> helm "* && "${output}" != *"==> uv "* && "${output}" != *python* ]]
}

@test "tools only refuses no name and an unknown one" {
  run bash "${script}" --dry-run only
  [ "${status}" -eq 2 ]
  run bash "${script}" --dry-run only jq nope
  [ "${status}" -eq 2 ]
  [[ "${output}" == *nope* && "${output}" != *"==> "* ]]
}

@test "tools only installs a helm plugin by its tool's name" {
  unset PINS
  run bash "${script}" --dry-run only helm-unittest ct kyverno
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"==> helm-unittest "* && "${output}" == *"==> ct "* && "${output}" == *"==> kyverno "* ]]
}

@test "a helm plugin is linked as a folder into helm-plugins, not as a program" {
  mkdir -p "${BATS_TEST_TMPDIR}/bin" "${TOOLS_DIR}" "${BATS_TEST_TMPDIR}/installed"
  # The pinned mise is a stand-in that says where the tool is.
  # shellcheck disable=SC2016 # the stand-in expands it
  printf '%s\n' '#!/usr/bin/env bash' 'case "$1" in where) echo "${PLUGIN_AT}" ;; esac' >"${BATS_TEST_TMPDIR}/mise"
  sum="$(sha256sum "${BATS_TEST_TMPDIR}/mise" | cut -d' ' -f1)"
  for platform in linux-amd64 darwin-arm64; do
    printf 'mise\t1.0.0\t%s\tfile://%s\t%s\n' "${platform}" "${BATS_TEST_TMPDIR}/mise" "${sum}"
  done >"${BATS_TEST_TMPDIR}/pins.tsv"
  export PLUGIN_AT="${TOOLS_DIR}/mise/data/installs/plugin/1"
  mkdir -p "${PLUGIN_AT}"
  : >"${PLUGIN_AT}/plugin.yaml"
  TOOLS_PROTO='=file' run bash "${script}" only helm-unittest
  [ "${status}" -eq 0 ]
  [ "$(readlink "${TOOLS_DIR}/helm-plugins/helm-unittest")" = "${PLUGIN_AT}" ]
  [ ! -e "${TOOLS_DIR}/bin/-" ]
}

@test "helm3 is a tool of its own, linked by that name beside helm" {
  export AT="${TOOLS_DIR}/mise/data/installs"
  for dir in helm3 helm; do
    mkdir -p "${AT}/${dir}/1"
    printf '#!/bin/sh\n' >"${AT}/${dir}/1/helm"
    chmod +x "${AT}/${dir}/1/helm"
  done
  # The pinned mise is a stand-in that says where each tool is.
  # shellcheck disable=SC2016 # the stand-in expands it
  printf '%s\n' '#!/usr/bin/env bash' 'dir="${AT}/helm/1"; [ "$2" != helm3 ] || dir="${AT}/helm3/1"' \
    'case "$1" in where | bin-paths) echo "${dir}" ;; esac' >"${BATS_TEST_TMPDIR}/mise"
  sum="$(sha256sum "${BATS_TEST_TMPDIR}/mise" | cut -d' ' -f1)"
  for platform in linux-amd64 darwin-arm64; do
    printf 'mise\t1.0.0\t%s\tfile://%s\t%s\n' "${platform}" "${BATS_TEST_TMPDIR}/mise" "${sum}"
  done >"${BATS_TEST_TMPDIR}/pins.tsv"
  TOOLS_PROTO='=file' run bash "${script}" only helm3
  [ "${status}" -eq 0 ]
  [ "$(readlink "${TOOLS_DIR}/bin/helm3")" = "${AT}/helm3/1/helm" ]
  [ ! -e "${TOOLS_DIR}/bin/helm" ]
  TOOLS_PROTO='=file' run bash "${script}" only helm
  [ "${status}" -eq 0 ]
  [ "$(readlink "${TOOLS_DIR}/bin/helm")" = "${AT}/helm/1/helm" ]
  [ "$(readlink "${TOOLS_DIR}/bin/helm3")" = "${AT}/helm3/1/helm" ]
}

@test "tools k8s-openapi installs only the schema source" {
  unset PINS
  run bash "${script}" --dry-run k8s-openapi
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"==> k8s-openapi "* && "${output}" != *"==> mise "* && "${output}" != *python* ]]
}

@test "tools kyverno-chart installs only the chart" {
  unset PINS
  run bash "${script}" --dry-run kyverno-chart
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"==> kyverno-chart "* && "${output}" != *"==> mise "* && "${output}" != *python* ]]
}

@test "no uv call reads the configuration of the folder or the UV_ and PIP_ of the caller" {
  unset PINS
  root="$(cd "${BATS_TEST_DIRNAME}/.." && pwd -P)"
  mkdir -p "${TOOLS_DIR}/bin" "${BATS_TEST_TMPDIR}/project"
  printf 'python-install-mirror = "file:///planted"\n' >"${BATS_TEST_TMPDIR}/project/uv.toml"
  # shellcheck disable=SC2016 # the stand-in expands it
  printf '%s\n' '#!/usr/bin/env bash' 'echo "cwd=$(pwd -P) $* $(env | grep -E "^(UV|PIP)_" | sort | tr "\n" " ")" >>"${TOOLS_DIR}/uv.log"' >"${TOOLS_DIR}/bin/uv"
  chmod +x "${TOOLS_DIR}/bin/uv"
  cd "${BATS_TEST_TMPDIR}/project"
  UV_INDEX_URL=https://planted.invalid UV_CONFIG_FILE=uv.toml PIP_INDEX_URL=https://planted.invalid run bash "${script}" checkov
  [ "${status}" -eq 0 ]
  [ "$(wc -l <"${TOOLS_DIR}/uv.log")" -eq 3 ]
  [ "$(grep -c -- "^cwd=${root} .*--no-config" "${TOOLS_DIR}/uv.log")" -eq 3 ]
  run grep -E 'planted|UV_CONFIG_FILE' "${TOOLS_DIR}/uv.log"
  [ "${status}" -eq 1 ]
}
