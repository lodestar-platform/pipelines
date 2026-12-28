#!/usr/bin/env bats
# scan-k8s.sh: when it says that there is nothing to scan, and what Kubescape is given to read. Kubescape is a stand-in
# that lists the files of the folder it is given, and then fails.

bats_require_minimum_version 1.5.0

setup() {
  local n version
  ROOT="$(cd "${BATS_TEST_DIRNAME}/../.." && pwd)"
  P="${BATS_TEST_TMPDIR}/project"
  OUT="${BATS_TEST_TMPDIR}/out"
  BIN="${BATS_TEST_TMPDIR}/bin"
  export TMPDIR="${BATS_TEST_TMPDIR}/tmp" SEEN="${BATS_TEST_TMPDIR}/seen"
  export TOOLS_DIR="${BATS_TEST_TMPDIR}/tools" PINS="${BATS_TEST_TMPDIR}/pins.tsv" PROJECT_ROOT="${P}"
  mkdir -p "${P}/.github" "${P}/k" "${BIN}" "${TMPDIR}"
  git init -q "${P}"
  printf 'chart:\n  patterns: [charts/**]\nkind:\n  patterns: [charts/**]\n' >"${P}/.github/changes.yml"
  for n in nsa mitre inputs; do
    mkdir -p "${TOOLS_DIR}/opt/kubescape-${n}-v1"
    echo '{"settings": {"postureControlInputs": {}}}' >"${TOOLS_DIR}/opt/kubescape-${n}-v1/kubescape-${n}"
    printf 'kubescape-%s\tv1\t-\t-\t%s\n' "${n}" "$(sha256sum "${TOOLS_DIR}/opt/kubescape-${n}-v1/kubescape-${n}" | cut -d' ' -f1)" >>"${PINS}"
  done
  version="$(yq -r .tools.kubescape "${ROOT}/infra/security/config.yaml")"
  # shellcheck disable=SC2016 # the stand-in expands it
  printf '%s\n' '#!/usr/bin/env bash' "[[ \"\$1\" != version ]] || { echo 'Your current version is: v${version#v}'; exit 0; }" \
    'for a in "$@"; do [[ ! -d "${a}" || "${a}" != /* ]] || (cd "${a}" && find . -type f -not -path "./.git/*" | sort) >>"${SEEN}"; done' \
    'exit 9' >"${BIN}/kubescape"
  chmod +x "${BIN}/kubescape"
  export PATH="${BIN}:${PATH}"
  unset CONFIG_FILE SEC_OUTPUT_DIR DRY_RUN GITHUB_ACTIONS
}

scan() { run --separate-stderr bash "${ROOT}/infra/security/run.sh" scan-k8s.sh "${OUT}"; }
report() { jq -r "$1" "${OUT}/k8s/report.json"; }
manifest() { printf 'apiVersion: v1\nkind: ConfigMap\nmetadata: {name: a}\n'; }

@test "the shared CI's list of parts is no manifest: there is nothing to scan" {
  scan
  [ "${status}" -eq 3 ]
  [ "$(report '"\(.status) \(.nothing)"')" = "SKIPPED true" ]
  [ ! -e "${SEEN}" ]
}

@test "without a chart, Kubescape reads the manifests and not the list of parts" {
  manifest >"${P}/k/a.yaml"
  scan
  [ "${status}" -eq 1 ] # the stand-in fails
  grep -qxF ./k/a.yaml "${SEEN}"
  run ! grep -F changes.yml "${SEEN}"
}

@test "a manifest in the list of parts, or a list with the same name elsewhere, is read" {
  manifest >"${P}/.github/changes.yml"
  scan
  grep -qxF ./.github/changes.yml "${SEEN}"
  rm "${SEEN}"
  printf 'kind: x\n' >"${P}/.github/changes.yml"
  mkdir -p "${P}/sub/.github"
  manifest >"${P}/sub/.github/changes.yml"
  scan
  grep -qxF ./sub/.github/changes.yml "${SEEN}"
}

@test "a manifest with its ending in capitals is not nothing" {
  local end
  for end in YAML Yml JSON; do
    rm -rf "${P}/k" "${OUT}" "${SEEN}"
    mkdir "${P}/k"
    manifest >"${P}/k/a.${end}"
    scan
    [ "$(report '.nothing // false')" = false ] || { echo "${end}"; return 1; }
    [ -e "${SEEN}" ] || { echo "${end}: not scanned"; return 1; }
  done
}

@test "tracked files in node_modules are named, and never mean that there is nothing" {
  mkdir -p "${P}/node_modules/x"
  manifest >"${P}/node_modules/x/a.yaml"
  scan # not tracked: an installed package
  [ "$(report .nothing)" = true ]
  git -C "${P}" add -f node_modules
  scan
  [ "${status}" -eq 3 ]
  [ "$(report '"\(.status) \(.nothing)"')" = "SKIPPED null" ]
  [[ "$(report .reason)" == *"node_modules/x/a.yaml"* ]]
}
