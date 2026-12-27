#!/usr/bin/env bats
# run.sh: the one way to call the frozen scanner scripts for a project. It runs here from a copy whose scripts are
# probes that print what they were given: their folder, arguments, environment and merged configuration.

# shellcheck disable=SC2016 # probe bodies are single-quoted on purpose
bats_require_minimum_version 1.5.0

CALLABLE="sbom-generate.sh scan-vulnerabilities.sh scan-licenses.sh generate-vex.sh check-ci-hardening.sh tools-install.sh verify-image-digest.sh"
SCANNERS="scan-osv.sh scan-iac.sh scan-k8s.sh scan-malware-heuristic.sh scan-dast.sh" # in local/

setup() {
  local s
  REPO_ROOT="$(cd "${BATS_TEST_DIRNAME}/../.." && pwd)"
  COPY="${BATS_TEST_TMPDIR}/pipelines"
  SEC="${COPY}/infra/security"
  P="${BATS_TEST_TMPDIR}/my project"
  export TMPDIR="${BATS_TEST_TMPDIR}/tmp"
  mkdir -p "${COPY}/scripts" "${COPY}/.tools/bin" "${P}/infra/security/local" "${TMPDIR}" "${BATS_TEST_TMPDIR}/elsewhere"
  cp -R "${REPO_ROOT}/scripts/lib" "${COPY}/scripts/"
  cp -R "${REPO_ROOT}/infra" "${COPY}/"
  ln -s "$(command -v yq)" "${COPY}/.tools/bin/yq"
  ln -s "$(command -v jq)" "${COPY}/.tools/bin/jq"
  for s in syft grype grant; do scanner "${s}" "$(yq -r ".tools.${s}" "${SEC}/config.yaml")"; done
  for s in osv-scanner checkov kubescape guarddog; do scanner "${s}" "$(yq -r "(.tools + .tools_pip).\"${s}\"" "${SEC}/config.yaml")"; done
  for s in ${CALLABLE} ${SCANNERS// / local/}; do
    [[ "${s}" != scan-osv.sh ]] || s="local/${s}"
    printf '%s\n' '#!/usr/bin/env bash' \
      'echo "script=${0##*/}"' 'echo "cwd=${PWD}"' 'printf "arg=%s\n" "$@"' \
      'for v in CONFIG_FILE GRANT_CONFIG GRYPE_CONFIG VEX_NOT_AFFECTED_LIST SYFT_CONFIG GRYPE_DB_CACHE_DIR OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY KS_CACHE_DIR; do echo "${v}=${!v-unset}"; done' \
      'echo "path=${PATH}"' \
      '[[ -z "${PROBE_YQ:-}" ]] || echo "value=$(yq -r "${PROBE_YQ}" "${CONFIG_FILE}")"' \
      'exit "${PROBE_RC:-0}"' >"${SEC}/${s}"
  done
  export PROJECT_ROOT="${P}"
  unset CONFIG_FILE GRANT_CONFIG GRYPE_CONFIG VEX_NOT_AFFECTED_LIST PROBE_YQ PROBE_RC
  unset OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY KS_CACHE_DIR SEC_OUTPUT_DIR
  unset SYFT_CONFIG GRYPE_DB_CACHE_DIR SCAN_ENV_PATH DIGEST_ENV DRY_RUN
  unset GITHUB_ACTIONS # a runner sets it, and run.sh is stricter there; a test that means it sets it
  cd "${BATS_TEST_TMPDIR}/elsewhere" || return 1
}

# scanner NAME VERSION: a stand-in that reports VERSION as the real one does.
scanner() {
  local says="Application: $1\\nVersion:     ${2#v}\\n" ask=version
  case "$1" in
    osv-scanner) says="osv-scanner version: ${2#v}\\nosv-scalibr version: 9.9.9\\n" ask=--version ;;
    checkov) says="${2#v}\\n" ask=--version ;;
    guarddog) says="WARNING: 429\\n${2#v}\\n" ask=--version ;;
    kubescape) says="Your current version is: v${2#v}\\n" ;;
  esac
  printf '%s\n' '#!/usr/bin/env bash' "[[ \"\$*\" == ${ask} ]] || exit 9" "printf '${says}'" >"${COPY}/.tools/bin/$1"
  chmod +x "${COPY}/.tools/bin/$1"
}

run_sh() { run --separate-stderr bash "${SEC}/run.sh" "$@"; }

# value EXPR: what the script reads from its configuration.
value() {
  PROBE_YQ="$1" run_sh sbom-generate.sh
  [ "${status}" -eq 0 ] || { echo "${stderr}"; return 1; }
  VALUE="$(sed -n '/^value=/,$p' <<<"${output}")"
  VALUE="${VALUE#value=}"
}

project_config() { cat >"${P}/infra/security/config.yaml"; }

no_temp_left() { [ -z "$(ls -A "${TMPDIR}")" ]; }

@test "it takes one of the twelve script names and nothing else" {
  for bad in _helpers.sh ./sbom-generate.sh "${SEC}/sbom-generate.sh" ../security/sbom-generate.sh sbom-generate run.sh local/scan-osv.sh scan-common.sh verify-base-images.sh ""; do
    run_sh "${bad}"
    [ "${status}" -eq 2 ]
    [[ "${stderr}" == *"unknown script"* ]]
    [ -z "${output}" ]
  done
  run_sh
  [ "${status}" -eq 2 ]
  for s in ${CALLABLE} ${SCANNERS}; do
    run_sh "${s}"
    [ "${status}" -eq 0 ]
    [[ "${output}" == *"script=${s}"* ]]
  done
}

@test "-h prints the usage and runs nothing" {
  run_sh --help
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"Usage: run.sh SCRIPT"* ]]
  [[ "${output}" != *script=* ]]
}

@test "the script runs in PROJECT_ROOT with the arguments unchanged; the default is the current folder" {
  run_sh scan-licenses.sh -q "a b" -h
  [[ "${output}" == *"cwd=${P}"*"arg=-q"*"arg=a b"*"arg=-h"* ]]
  cd "${P}"
  unset PROJECT_ROOT
  run_sh sbom-generate.sh
  [[ "${output}" == *"cwd=${P}"* ]]
}

@test "a PROJECT_ROOT that is no folder is exit 2" {
  PROJECT_ROOT="${P}/nope" run_sh sbom-generate.sh
  [ "${status}" -eq 2 ]
  [[ "${stderr}" == *"PROJECT_ROOT is not a folder: $(printf %q "${P}/nope")"* ]]
}

@test "the pinned tools come first on PATH" {
  run_sh sbom-generate.sh
  [[ "${output}" == *"path=${COPY}/.tools/bin:"* ]]
}

@test "the lint gets this repository's Python packages, and only it" {
  mkdir -p "${COPY}/.tools/venv/bin"
  run_sh check-ci-hardening.sh
  [[ "${output}" == *"path=${COPY}/.tools/venv/bin:${COPY}/.tools/bin:"* ]]
  run_sh sbom-generate.sh
  [[ "${output}" == *"path=${COPY}/.tools/bin:"* ]]
}

@test "a missing yq is exit 127 and no script runs" {
  rm "${COPY}/.tools/bin/yq"
  local d="${BATS_TEST_TMPDIR}/path" t
  mkdir -p "${d}"
  for t in bash env dirname mktemp rm cat sed; do ln -s "$(command -v "${t}")" "${d}/${t}"; done
  PATH="${d}" run -127 --separate-stderr "${d}/bash" "${SEC}/run.sh" sbom-generate.sh
  [ "${status}" -eq 127 ]
  [[ "${stderr}" == *"missing tool(s): yq"* ]]
  [ -z "${output}" ]
}

@test "without a project file the script gets the defaults" {
  value '.policy.fail_level + " " + .output.base'
  [ "${VALUE}" = "high output/security" ]
  [[ "${stderr}" == *"run.sh: config.yaml: the default"* ]]
  value '.image.services | length'
  [ "${VALUE}" = 0 ]
  value '.paths.projects | length'
  [ "${VALUE}" = 0 ]
}

@test "the project wins over the defaults, key by key; a list is replaced" {
  project_config <<'YAML'
policy:
  fail_level: critical
image:
  services:
    - {name: api, env_var: API_IMAGE}
grouping:
  rules: []
YAML
  value '[.policy.fail_level, .policy.only_fixed, .image.services[0].name, .image.env_file, (.grouping.rules | length)] | join(" ")'
  [ "${VALUE}" = "critical true api scan.env 0" ]
  [[ "${stderr}" == *"config.yaml: the default, with infra/security/config.yaml over it"* ]]
}

@test "tool versions and download sources always come from here, and a different value is named" {
  project_config <<'YAML'
tools:
  grype: v0.0.1
  cosign: v3.1.6
  evil: v1
tools_pip:
  checkov: 0.0.1
dast:
  zap_image: example.test/zap:latest
  health_path: /up
YAML
  want="$(yq -r '[.tools.grype, .tools.cosign, .tools_pip.checkov, .dast.zap_image] | join(" ")' "${SEC}/config.yaml")"
  value '[.tools.grype, .tools.cosign, .tools_pip.checkov, .dast.zap_image] | join(" ")'
  [ "${VALUE}" = "${want}" ]
  for k in tools.grype tools.evil tools_pip.checkov dast.zap_image; do
    [[ "${stderr}" == *"the project's ${k} "*"is ignored"* ]]
  done
  [[ "${stderr}" != *"tools.cosign"* ]]
  value '[.tools.evil, .dast.health_path] | join(" ")'
  [ "${VALUE}" = " /up" ]
}

@test "a YAML merge key or an alias cannot bring its own tool versions" {
  project_config <<'YAML'
x: &x
  tools: {grype: v0.0.1}
<<: *x
YAML
  want="$(yq -r '.tools.grype' "${SEC}/config.yaml")"
  value '.tools.grype'
  [ "${VALUE}" = "${want}" ]
}

@test "an empty project file or one of comments changes nothing" {
  : >"${P}/infra/security/config.yaml"
  value '.policy.fail_level'
  [ "${VALUE}" = high ]
  echo '# nothing' >"${P}/infra/security/config.yaml"
  value '.policy.fail_level'
  [ "${VALUE}" = high ]
}

@test "an unreadable or invalid project file is exit 2, and no script runs" {
  local f="${P}/infra/security/config.yaml" body
  for body in 'a: [' '- a list' 'just text' $'a: 1\n---\nb: 2' $'policy: 1\npolicy: 2' $'p:\n  a: 1\n  a: 2' 'tools: none'; do
    printf '%s\n' "${body}" >"${f}"
    run_sh sbom-generate.sh
    [ "${status}" -eq 2 ] || { echo "accepted: ${body}"; return 1; }
    [[ "${stderr}" == *"infra/security/config.yaml"* ]]
    [ -z "${output}" ]
  done
  rm "${f}" && mkdir "${f}"
  run_sh sbom-generate.sh
  [ "${status}" -eq 2 ]
  rmdir "${f}" && ln -s nowhere "${f}"
  run_sh sbom-generate.sh
  [ "${status}" -eq 2 ]
  no_temp_left
}

@test "a project file without read permission is exit 2" {
  [ "$(id -u)" -ne 0 ] || skip "root reads everything"
  echo 'a: 1' >"${P}/infra/security/config.yaml"
  chmod 000 "${P}/infra/security/config.yaml"
  run_sh sbom-generate.sh
  [ "${status}" -eq 2 ]
}

@test "grant.yaml, grype.yaml and the not-affected list: the default without a project file, and each is named" {
  run_sh sbom-generate.sh
  [[ "${output}" == *"GRANT_CONFIG=${SEC}/grant.yaml"* ]]
  [[ "${output}" == *"GRYPE_CONFIG=${SEC}/grype.yaml"* ]]
  [[ "${output}" == *"VEX_NOT_AFFECTED_LIST=${SEC}/local/vex-not-affected.json"* ]]
  [[ "${stderr}" == *"grant.yaml: the default"*"grype.yaml: the default"*"vex-not-affected.json: the default"* ]]
}

@test "a project's policy file replaces the default, and is named" {
  echo 'allow: [MIT]' >"${P}/infra/security/grant.yaml"
  echo 'fail-on: low' >"${P}/infra/security/grype.yaml"
  echo '[]' >"${P}/infra/security/local/vex-not-affected.json"
  run_sh sbom-generate.sh
  [[ "${output}" == *"GRANT_CONFIG=infra/security/grant.yaml"* ]]
  [[ "${output}" == *"GRYPE_CONFIG=infra/security/grype.yaml"* ]]
  [[ "${output}" == *"VEX_NOT_AFFECTED_LIST=infra/security/local/vex-not-affected.json"* ]]
  [[ "${stderr}" == *"grype.yaml: the project's infra/security/grype.yaml"* ]]
}

@test "an invalid project policy file is exit 2" {
  for f in grant.yaml grype.yaml local/vex-not-affected.json; do
    echo 'a: [' >"${P}/infra/security/${f}"
    run_sh sbom-generate.sh
    [ "${status}" -eq 2 ]
    [[ "${stderr}" == *"infra/security/${f}"* ]]
    rm "${P}/infra/security/${f}"
    mkdir "${P}/infra/security/${f}"
    run_sh sbom-generate.sh
    [ "${status}" -eq 2 ]
    rmdir "${P}/infra/security/${f}"
  done
}

@test "license.policy_file is resolved here and GRANT_CONFIG is always set" {
  echo 'allow: [MIT]' >"${P}/legal.yaml"
  project_config <<<'license: {policy_file: legal.yaml}'
  run_sh scan-licenses.sh
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"GRANT_CONFIG=legal.yaml"* ]]
  project_config <<<'license: {policy_file: null}'
  run_sh scan-licenses.sh
  [[ "${output}" == *"GRANT_CONFIG=${SEC}/grant.yaml"* ]]
  echo 'allow: [ISC]' >"${P}/mine.yaml"
  project_config <<<'license: {policy_file: legal.yaml}'
  GRANT_CONFIG=mine.yaml run_sh scan-licenses.sh
  [[ "${output}" == *"GRANT_CONFIG=mine.yaml"* ]]
}

@test "a license.policy_file that is no readable, valid file of the project is exit 2" {
  echo 'allow: [MIT]' >"${P}/legal.yaml"
  echo 'allow: [MIT]' >"${BATS_TEST_TMPDIR}/outside.yaml"
  echo 'a: [' >"${P}/broken.yaml"
  echo '- a' >"${P}/list.yaml"
  : >"${P}/empty.yaml"
  : >"${P}/null"
  ln -s "${BATS_TEST_TMPDIR}/outside.yaml" "${P}/link.yaml"
  local v
  for v in '"null"' '[legal.yaml]' '"legal.yaml\nlegal.yaml"' '{a: b}' 'true' 'nope.yaml' 'infra' 'broken.yaml' \
    'list.yaml' 'empty.yaml' 'link.yaml' "${BATS_TEST_TMPDIR}/outside.yaml" '../outside.yaml'; do
    project_config <<<"license: {policy_file: ${v}}"
    run_sh scan-licenses.sh
    [ "${status}" -eq 2 ] || { echo "accepted: ${v}"; return 1; }
    [ -z "${output}" ]
  done
  project_config <<<'license: legal.yaml'
  run_sh scan-licenses.sh
  [ "${status}" -eq 2 ]
  GRANT_CONFIG=null run_sh scan-licenses.sh
  [ "${status}" -eq 2 ]
}

@test "a project file that is a link out of the project is exit 2" {
  echo 'ignore: []' >"${BATS_TEST_TMPDIR}/outside.yaml"
  local f
  for f in config.yaml grant.yaml grype.yaml local/vex-not-affected.json; do
    ln -s "${BATS_TEST_TMPDIR}/outside.yaml" "${P}/infra/security/${f}"
    run_sh sbom-generate.sh
    [ "${status}" -eq 2 ] || { echo "${f}"; return 1; }
    rm "${P:?}/infra/security/${f:?}"
  done
}

@test "a changed policy of the project is named" {
  project_config <<<'policy: {fail_level: critical, only_fixed: true}'
  run_sh scan-vulnerabilities.sh
  [[ "${stderr}" == *"the project's policy.fail_level "*"critical"*" applies"* ]]
  [[ "${stderr}" != *"policy.only_fixed"* ]]
}

@test "syft reads no configuration of the project, and a project file is named as ignored" {
  run_sh sbom-generate.sh
  [[ "${output}" == *"SYFT_CONFIG=${SEC}/syft.yaml"* ]]
  [ -f "${SEC}/syft.yaml" ]
  [[ "${stderr}" != *"is ignored"* ]]
  mkdir -p "${P}/.syft" "${P}/.grype"
  local f
  for f in .syft.yaml .syft.yml syft.yaml .syft/config.yaml .grype.yaml .grype/config.yaml .grant.yaml grant.yaml; do
    : >"${P}/${f}"
    run_sh sbom-generate.sh
    [[ "${stderr}" == *"run.sh: ${f} is ignored"* ]] || { echo "${f}"; return 1; }
    rm "${P:?}/${f:?}"
  done
  : >"${P}/mine.yaml"
  SYFT_CONFIG=mine.yaml run_sh sbom-generate.sh
  [[ "${output}" == *"SYFT_CONFIG=mine.yaml"* ]]
  for f in nope.yaml ""; do
    SYFT_CONFIG="${f}" run_sh sbom-generate.sh
    [ "${status}" -eq 2 ]
  done
}

DIGEST="sha256:$(printf 'a%.0s' {1..64})"

# refused SCRIPT [ARG...]: exit 2, and the script does not run.
refused() {
  run_sh "$@"
  [ "${status}" -eq 2 ] && [ -z "${output}" ]
}

@test "the files the scripts source may hold image references and digests, nothing else" {
  printf '# built by CI\n\n  \nBACKEND_IMAGE=ghcr.io/o/r/backend:v1.0+2\nBACKEND_IMAGE_DOCKER=docker:o/r:v1\nCS_IMAGE=\n' >"${P}/scan.env"
  printf 'BACKEND_IMAGE_DIGEST=%s' "${DIGEST}" >"${P}/image-digests.env"
  run_sh sbom-generate.sh
  [ "${status}" -eq 0 ] || { echo "${stderr}"; return 1; }
  local line
  # shellcheck disable=SC1003 # a trailing backslash is one of the refused lines
  for line in 'BACKEND_IMAGE=$(id)' 'BACKEND_IMAGE=`id`' 'BACKEND_IMAGE=a b' 'BACKEND_IMAGE=a;id' 'BACKEND_IMAGE="a"' \
    'BACKEND_IMAGE=~' 'BACKEND_IMAGE=a\' 'BACKEND_IMAGE=-q' 'export BACKEND_IMAGE=a' ' BACKEND_IMAGE=a' 'BACKEND_IMAGE+=a' \
    'PATH=/tmp' 'IFS=a' 'BASH_ENV=x' 'LD_PRELOAD=x' 'SYFT_X_IMAGE=a' 'GIT_X_IMAGE=a' 'SEC_OUTPUT_DIR=a' 'DRY_RUN=true' \
    'GRYPE_CONFIG=a' 'backend_image=a' 'id' 'BACKEND_IMAGE_DIGEST=latest' 'BACKEND_IMAGE_DOCKER=dir:/etc' $'BACKEND_IMAGE=a\r'; do
    printf '# ok\n%s\n' "${line}" >"${P}/scan.env"
    refused sbom-generate.sh || { echo "accepted: ${line}"; return 1; }
    [[ "${stderr}" == *"scan.env"*"line 2"* ]]
  done
  echo 'BACKEND_IMAGE=quartz secret' >"${P}/scan.env"
  refused sbom-generate.sh
  [[ "${stderr}" != *quartz* ]]
  printf 'BACKEND_IMAGE=a\0b\n' >"${P}/scan.env"
  refused sbom-generate.sh
}

@test "every way to name a sourced file is checked" {
  echo 'id' >"${P}/bad.env"
  refused sbom-generate.sh -s bad.env
  refused sbom-generate.sh -q -dbad.env
  SCAN_ENV_PATH=bad.env refused sbom-generate.sh
  DIGEST_ENV=bad.env refused sbom-generate.sh
  refused generate-vex.sh out bad.env
  refused generate-vex.sh out nope.env bad.env
  SCAN_ENV_PATH=bad.env refused generate-vex.sh
  cp "${P}/bad.env" "${P}/image-digests.env"
  refused generate-vex.sh
  refused sbom-generate.sh
  rm "${P:?}/image-digests.env"
  project_config <<<'image: {env_file: bad.env}'
  refused sbom-generate.sh
  project_config <<<'image: {digest_file: bad.env}'
  refused sbom-generate.sh
  cp "${P}/bad.env" "${P}/null"
  project_config <<<'image: {env_file: null}'
  refused sbom-generate.sh
  # the scripts that source nothing do not read these files
  run_sh scan-licenses.sh
  [ "${status}" -eq 0 ]
}

@test "a sourced file outside the project, or one that PATH would find first, is exit 2" {
  echo 'X_IMAGE=a' >"${BATS_TEST_TMPDIR}/outside.env"
  ln -s "${BATS_TEST_TMPDIR}/outside.env" "${P}/scan.env"
  refused sbom-generate.sh
  rm "${P:?}/scan.env"
  project_config <<<"image: {env_file: ${BATS_TEST_TMPDIR}/outside.env}"
  refused sbom-generate.sh
  rm "${P:?}/infra/security/config.yaml"
  echo 'X_IMAGE=a' >"${P}/jq"
  refused sbom-generate.sh -s jq
}

@test "service names and their variables must be image names" {
  local s
  for s in '{name: "a[$(id)]", env_var: A_IMAGE}' '{name: "a\n", env_var: A_IMAGE}' '{name: a-b, env_var: A_IMAGE}' \
    '{name: a, env_var: PATH}' '{name: a, env_var: "a[$(id)]"}' '{name: a, env_var: "A_IMAGE\n"}' '{name: a}' \
    '{name: a, env_var: LD_IMAGE}' '{name: a, env_var: A_IMAGE, docker_env_var: BASH_ENV}' \
    '{name: a, env_var: A_IMAGE}, {name: a, env_var: B_IMAGE}' 'a'; do
    project_config <<<"image: {services: [${s}]}"
    refused sbom-generate.sh || { echo "accepted: ${s}"; return 1; }
  done
  project_config <<<'image: {services: [{name: frontend_astro, env_var: FRONTEND_ASTRO_IMAGE, docker_env_var: FRONTEND_ASTRO_IMAGE_DOCKER, match: x}]}'
  run_sh sbom-generate.sh
  [ "${status}" -eq 0 ]
}

@test "grype's database is in a folder of this repository unless the caller names one" {
  run_sh scan-vulnerabilities.sh
  [[ "${output}" == *"GRYPE_DB_CACHE_DIR=${COPY}/.tools/cache/grype/db"* ]]
  GRYPE_DB_CACHE_DIR=/srv/db run_sh scan-vulnerabilities.sh
  [[ "${output}" == *"GRYPE_DB_CACHE_DIR=/srv/db"* ]]
  GRYPE_DB_CACHE_DIR="" refused scan-vulnerabilities.sh
}

@test "a grype configuration of the project holds only allowed keys" {
  local f="${P}/infra/security/grype.yaml" body
  printf '%s\n' 'fail-on: high' 'only-fixed: true' 'add-cpes-if-none: false' 'ignore: [{vulnerability: X}]' >"${f}"
  run_sh scan-vulnerabilities.sh
  [ "${status}" -eq 0 ]
  for body in 'db: {auto-update: false}' 'DB: {}' 'registry: {}' 'external-sources: {}' 'exclude: []' \
    $'x: &x {db: {}}\n<<: *x'; do
    printf '%s\n' "${body}" >"${f}"
    refused scan-vulnerabilities.sh || { echo "accepted: ${body}"; return 1; }
    [[ "${stderr}" == *"not allowed"* ]]
  done
  rm "${f:?}"
  printf 'db: {}\n' >"${P}/mine.yaml"
  refused scan-vulnerabilities.sh -c mine.yaml
  refused scan-vulnerabilities.sh -q -cmine.yaml
  GRYPE_CONFIG=mine.yaml refused scan-vulnerabilities.sh
  GRYPE_CONFIG="${P}/mine.yaml" refused scan-vulnerabilities.sh
  [[ "${stderr}" == *"keys not allowed"*db* ]]
  # a file of the caller, outside the project, is the caller's business
  cp "${P}/mine.yaml" "${BATS_TEST_TMPDIR}/callers.yaml"
  GRYPE_CONFIG="${BATS_TEST_TMPDIR}/callers.yaml" run_sh scan-vulnerabilities.sh
  [ "${status}" -eq 0 ]
}

@test "the scanner on PATH has the pinned version, else exit 127 with both" {
  local pair s tool want dry
  for pair in sbom-generate.sh:syft scan-vulnerabilities.sh:grype scan-licenses.sh:grant \
    scan-osv.sh:osv-scanner scan-iac.sh:checkov scan-k8s.sh:kubescape scan-malware-heuristic.sh:guarddog; do
    s="${pair%:*}" tool="${pair#*:}"
    want="$(yq -r "(.tools + .tools_pip).\"${tool}\"" "${SEC}/config.yaml")"
    scanner "${tool}" v0.0.1
    for dry in false true; do
      DRY_RUN="${dry}" run -127 --separate-stderr bash "${SEC}/run.sh" "${s}"
      [[ "${stderr}" == *"0.0.1"* && "${stderr}" == *"${want#v}"* ]]
      [ -z "${output}" ]
    done
    run_sh "${s}" -h
    [ "${status}" -eq 0 ]
    printf '#!/usr/bin/env bash\nexit 1\n' >"${COPY}/.tools/bin/${tool}"
    run -127 --separate-stderr bash "${SEC}/run.sh" "${s}"
    scanner "${tool}" "${want}"
    run_sh "${s}"
    [ "${status}" -eq 0 ]
  done
}

@test "the five scanners take one output folder, and refuse a committed one" {
  local s
  mkdir -p "${P}/output/security" "${P}/res"
  touch "${P}/output/security/a" "${P}/res/a"
  commit output res
  for s in ${SCANNERS}; do
    refused_for "is committed" "${s}"
    refused_for "is committed" "${s}" res
    SEC_OUTPUT_DIR=res refused_for "is committed" "${s}"
    run_sh "${s}" new
    [ "${status}" -eq 0 ]
    [[ "${output}" == *"arg=new"* ]]
    run_sh "${s}" -h
    [ "${status}" -eq 0 ]
  done
  project_config <<<'output: {base: ../x}'
  refused_for "output.base" scan-dast.sh
}

@test "the scanners' databases are in folders of this repository unless the caller names them" {
  run_sh scan-osv.sh
  [[ "${output}" == *"OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY=${COPY}/.tools/cache/osv"* ]]
  [[ "${output}" == *"KS_CACHE_DIR=${COPY}/.tools/cache/kubescape"* ]]
  KS_CACHE_DIR=/x run_sh scan-k8s.sh
  [[ "${output}" == *"KS_CACHE_DIR=/x"* ]]
  KS_CACHE_DIR="" refused_for "KS_CACHE_DIR is set but empty" scan-k8s.sh
  OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY="" refused_for "is set but empty" scan-osv.sh
}

@test "a version check does not run in the project, where Checkov reads a configuration" {
  printf '%s\n' '#!/usr/bin/env bash' 'pwd >"'"${BATS_TEST_TMPDIR}"'/where"' >"${COPY}/.tools/bin/checkov"
  run -127 --separate-stderr bash "${SEC}/run.sh" scan-iac.sh
  [ "$(cat "${BATS_TEST_TMPDIR}/where")" != "${P}" ]
}

@test "the exceptions are named with their count and reason, those of the scan only" {
  mkdir -p "${P}/deploy/a b"
  project_config <<'YAML'
exceptions:
  osv: [{id: GHSA-aaaa-1, reason: no fix}, {id: CVE-2026-1, reason: "x\u2028y"}]
  checkov: [{id: CKV2_K8S_1, reason: r}, {id: CKV_AWS_10, reason: r}]
  checkov_paths: [{path: deploy/a b, reason: r}]
  kubescape: [{id: C-0270, reason: r}]
YAML
  run_sh scan-osv.sh
  [ "${status}" -eq 0 ]
  [[ "${stderr}" == *"exceptions.osv: 2 left out of the scan"*"GHSA-aaaa-1, reason: no\ fix"*"CVE-2026-1"* ]]
  [[ "${stderr}" != *"C-0270"* && "${stderr}" != *"CKV"* ]]
  run_sh scan-iac.sh
  [[ "${stderr}" == *"CKV2_K8S_1"*"CKV_AWS_10"*"deploy/a"* && "${stderr}" != *"GHSA"* ]]
  run_sh scan-k8s.sh
  [[ "${stderr}" == *"C-0270"* ]]
  run_sh scan-malware-heuristic.sh
  [ "${status}" -eq 0 ]
  [[ "${stderr}" != *"exceptions."* ]]
}

@test "an exception that is no exact id, no path of the project or has no reason is refused" {
  local bad
  mkdir "${P}/deploy"
  for bad in 'osv: x' 'osv: [GHSA-1]' 'osv: [{id: GHSA-1}]' 'osv: [{id: GHSA-1, reason: " "}]' 'osv: [{id: "*", reason: r}]' \
    'osv: [{id: "GHSA-1\n[[PackageOverrides]]", reason: r}]' 'osv: [{id: GHSA-1, reason: "a\n::error::b"}]' \
    'osv: [{id: GHSA-1, reason: r, ignoreUntil: 1}]' 'checkov: [{id: CKV_K8S_*, reason: r}]' 'checkov: [{id: "CKV_K8S_1,CKV_K8S_2", reason: r}]' \
    'checkov: [{id: HIGH, reason: r}]' 'kubescape: [{id: ".*", reason: r}]' 'kubescape: [{id: C-00161, reason: r}]' \
    'checkov_paths: [{path: ., reason: r}]' 'checkov_paths: [{path: ../x, reason: r}]' 'checkov_paths: [{path: /etc, reason: r}]' \
    'checkov_paths: [{path: deploy/, reason: r}]' 'checkov_paths: [{path: ./deploy, reason: r}]' 'checkov_paths: [{path: "", reason: r}]' \
    'checkov_paths: [{path: nope, reason: r}]' 'checkov_paths: [{path: "a\nb", reason: r}]' 'other: []'; do
    project_config <<<"exceptions: {${bad}}"
    refused_for "exceptions" scan-osv.sh || { echo "${bad}"; return 1; }
    run ! grep -E '^::error::b' <<<"${stderr}"
  done
  project_config <<<'exceptions: [1]'
  refused_for "exceptions" scan-osv.sh
  project_config <<<'exceptions: {osv: null}'
  run_sh scan-osv.sh
  [ "${status}" -eq 0 ]
}

@test "an exception can name resources, and the log names them" {
  project_config <<'YAML'
exceptions:
  kubescape:
    - {id: C-0015, reason: r, resources: [{kind: Role, name: bootstrap-deployer, namespace: my-app}, {kind: Role, name: "system:a.b"}, {kind: ClusterRole, name: "a*b (c)|d"}, {kind: Deployment, name: web.v1}]}
YAML
  run_sh scan-k8s.sh
  [ "${status}" -eq 0 ]
  [[ "${stderr}" == *"exceptions.kubescape: C-0015 only for kind Role, namespace my-app, name bootstrap-deployer"* ]]
  [[ "${stderr}" == *"exceptions.kubescape: C-0015 only for kind Role, every namespace, name system:a.b"* ]]
  [[ "${stderr}" == *'only for kind ClusterRole, every namespace, name a\*b\ \(c\)\|d'* ]]
}

@test "a resource of an exception that is a binding or a subject is refused, in any letter case" {
  local kind
  for kind in RoleBinding ClusterRoleBinding ServiceAccount User Group rolebinding CLUSTERROLEBINDING serviceAccount user gRoUp; do
    project_config <<<"exceptions: {kubescape: [{id: C-0015, reason: r, resources: [{kind: Role, name: a}, {kind: ${kind}, name: a}]}]}"
    refused_for "name the Role or ClusterRole" scan-k8s.sh || { echo "${kind}"; return 1; }
    [[ "${stderr}" == *"would also cover a role bound later"* ]]
  done
}

@test "a resource of an exception that could mean more than one object is refused" {
  local bad
  for bad in '[]' 'null' 'x' '[x]' '[{}]' '[{kind: Role}]' '[{name: a}]' '[{kind: Role, name: ""}]' '[{kind: Role, name: .}]' \
    '[{kind: Role, name: ..}]' '[{kind: Role, name: a/b}]' '[{kind: Role, name: "a%b"}]' '[{kind: Role, name: "a\nb"}]' \
    '[{kind: Role, name: 1}]' '[{kind: Deployment, name: ".*"}]' '[{kind: Deployment, name: "a|b"}]' '[{kind: Deployment, name: A}]' \
    '[{kind: Deployment, name: "a:b"}]' '[{kind: Deployment, name: -a}]' '[{kind: Deployment, name: a..b}]' '[{kind: ".*", name: a}]' \
    '[{kind: "Role|ClusterRole", name: a}]' '[{kind: [Role], name: a}]' '[{kind: Role, name: a, namespace: ""}]' \
    '[{kind: Role, name: a, namespace: null}]' '[{kind: Role, name: a, namespace: "a.*"}]' '[{kind: Role, name: a, namespace: -dev}]' \
    '[{kind: Role, name: a, namespace: a.b}]' '[{kind: Role, name: a, labels: x}]' '[{kind: Role, name: a, Namespace: b}]' \
    '[{kind: Role, name: a}, {kind: Role}]'; do
    project_config <<<"exceptions: {kubescape: [{id: C-0015, reason: r, resources: ${bad}}]}"
    refused_for "exceptions.kubescape: resources is a list" scan-k8s.sh || { echo "${bad}"; return 1; }
  done
  # only Kubescape's entries take resources
  project_config <<<'exceptions: {osv: [{id: GHSA-1, reason: r, resources: [{kind: Role, name: a}]}]}'
  refused_for "exceptions" scan-osv.sh
}

@test "no text of the project starts a line of the log with ::" {
  project_config <<'YAML'
tools: {"a\n::error::x": "b\n::add-mask::y"}
policy: {"c\n::stop-commands::z": 1}
YAML
  git init -q "${P}"
  GITHUB_ACTIONS=true run_sh sbom-generate.sh
  [ "${status}" -eq 0 ]
  run ! grep -E '^::' <<<"${stderr}"
  local body
  for body in 'license: {policy_file: "x\n::error::y"}' 'image: {env_file: "x\n::error::y"}' \
    'image: {services: [{name: "x\n::error::y", env_var: A_IMAGE}]}' $'a: [\n::error::y'; do
    printf '%s\n' "${body}" >"${P}/infra/security/config.yaml"
    GITHUB_ACTIONS=true run_sh sbom-generate.sh
    [ "${status}" -eq 2 ] || { echo "${body}"; return 1; }
    [ "$(grep -c '^::' <<<"${stderr}")" -eq 1 ]
    grep -q '^::error::run.sh: ' <<<"${stderr}"
  done
  rm "${P:?}/infra/security/config.yaml"
  printf '"x\\n::error::y": 1\n' >"${P}/infra/security/grype.yaml"
  GITHUB_ACTIONS=true run_sh scan-vulnerabilities.sh
  [ "${status}" -eq 2 ]
  [ "$(grep -c '^::' <<<"${stderr}")" -eq 1 ]
  rm "${P:?}/infra/security/grype.yaml"
  # a file name is text of the project too
  local name=$'x\n::error::y.env'
  echo 'id' >"${P}/${name}"
  GITHUB_ACTIONS=true run_sh sbom-generate.sh -s "${name}"
  [ "${status}" -eq 2 ]
  [ "$(grep -c '^::' <<<"${stderr}")" -eq 1 ]
}

# commit PATH...: the project is a repository, and these files are committed in it.
commit() {
  local g=(git -C "${P}" -c user.name=t -c user.email=t@example.invalid)
  [[ -d "${P}/.git" ]] || git init -q "${P}"
  "${g[@]}" add -f -- "$@"
  "${g[@]}" commit -qm x
}

refused_for() { # refused_for TEXT SCRIPT [ARG...]
  local text="$1"
  shift
  run_sh "$@"
  [ "${status}" -eq 2 ] || { echo "not refused_for: $*"; return 1; }
  [[ "${stderr}" == *"${text}"* ]] || { echo "${stderr}"; return 1; }
  [ -z "${output}" ]
}

@test "a committed file where a run writes its results is refused, the same file untracked is not" {
  local f
  for f in scan.env image-digests.env image-ref.txt output/security/sbom/backend.image.sbom.cdx.json; do
    mkdir -p "$(dirname "${P}/${f}")"
    printf '# x\n' >"${P}/${f}"
    git init -q "${P}"
    run_sh sbom-generate.sh
    [ "${status}" -eq 0 ] || { echo "${f}: ${stderr}"; return 1; }
    commit "${f}"
    refused_for "is committed" sbom-generate.sh
    rm -rf "${P:?}/.git" "${P:?}/${f}"
  done
}

@test "every script that reads results refuses committed ones, wherever the caller points it" {
  mkdir -p "${P}/output/security/sbom" "${P}/res"
  touch "${P}/output/security/sbom/a.json"
  commit output
  for s in scan-vulnerabilities.sh scan-licenses.sh generate-vex.sh; do refused_for "is committed" "${s}"; done
  rm -rf "${P:?}/.git" "${P:?}/output"
  touch "${P}/res/a.json"
  commit res
  refused_for "is committed" scan-vulnerabilities.sh -s res
  refused_for "is committed" scan-licenses.sh -s res
  refused_for "is committed" sbom-generate.sh -O res
  refused_for "is committed" generate-vex.sh res
  SEC_OUTPUT_DIR=res refused_for "is committed" scan-licenses.sh
  # a committed link that leads there
  ln -s res "${P}/output"
  commit output
  refused_for "output" scan-licenses.sh
}

@test "a committed link is refused in a project that is a folder of its repository, also when it leads out" {
  local g=(git -C "${P}" -c user.name=t -c user.email=t@example.invalid) link
  mkdir "${P}/service" "${P}/evil"
  echo x >"${P}/evil.txt"
  export PROJECT_ROOT="${P}/service"
  git init -q "${P}"
  run_sh sbom-generate.sh
  [ "${status}" -eq 0 ] || { echo "${stderr}"; return 1; }
  ln -s ../evil.txt "${P}/service/image-ref.txt"
  "${g[@]}" add service/image-ref.txt
  refused_for "is committed" sbom-generate.sh
  "${g[@]}" rm -qf service/image-ref.txt
  printf 'output: {base: reports}\n' >"${P}/config.yaml"
  for link in ../evil /nowhere; do
    mkdir -p "${P}/service"
    ln -s "${link}" "${P}/service/output"
    "${g[@]}" add service/output
    CONFIG_FILE="${P}/config.yaml" refused_for "is committed" generate-vex.sh
    CONFIG_FILE="${P}/config.yaml" SEC_OUTPUT_DIR=output/security refused_for "is committed" scan-licenses.sh
    "${g[@]}" rm -qf service/output
  done
  # a link of the caller to a committed link
  mkdir -p "${P}/service"
  ln -s ../evil "${P}/service/second"
  "${g[@]}" add service/second
  ln -s second "${P}/service/output"
  CONFIG_FILE="${P}/config.yaml" refused_for "second is committed" generate-vex.sh
}

@test "results inside a submodule are refused" {
  local sub="${BATS_TEST_TMPDIR}/sub" g=(git -c user.name=t -c user.email=t@example.invalid -c protocol.file.allow=always)
  mkdir -p "${sub}/security/sbom"
  touch "${sub}/security/sbom/a.json"
  git init -q "${sub}"
  "${g[@]}" -C "${sub}" add .
  "${g[@]}" -C "${sub}" commit -qm x
  git init -q "${P}"
  "${g[@]}" -C "${P}" submodule --quiet add "${sub}" output
  refused_for "output is committed" scan-licenses.sh
}

@test "a checkout of another owner is read, and one that git refuses shows the reason" {
  touch "${P}/image-ref.txt"
  git init -q "${P}"
  GIT_TEST_ASSUME_DIFFERENT_OWNER=1 run_sh sbom-generate.sh
  [ "${status}" -eq 0 ] || { echo "${stderr}"; return 1; }
  commit image-ref.txt
  GIT_TEST_ASSUME_DIFFERENT_OWNER=1 refused_for "is committed" sbom-generate.sh
  printf 'broken' >"${P}/.git/HEAD"
  refused_for "repository" sbom-generate.sh
}

@test "a results path through a linked checkout folder is the project's" {
  ln -s "${P}" "${BATS_TEST_TMPDIR}/work"
  export PROJECT_ROOT="${BATS_TEST_TMPDIR}/work"
  git init -q "${P}"
  mkdir "${P}/res"
  run_sh scan-licenses.sh -s "${PROJECT_ROOT}/res"
  [ "${status}" -eq 0 ] || { echo "${stderr}"; return 1; }
  touch "${P}/res/a.json"
  commit res
  refused_for "res is committed" scan-licenses.sh -s "${PROJECT_ROOT}/res"
}

@test "verify-image-digest.sh takes no committed digest file" {
  touch "${P}/image-digests.env" "${P}/other.env"
  git init -q "${P}"
  run_sh verify-image-digest.sh --digest A --actual x
  [ "${status}" -eq 0 ] || { echo "${stderr}"; return 1; }
  commit image-digests.env
  refused_for "is committed" verify-image-digest.sh --digest A --actual x
  run_sh verify-image-digest.sh --digest A --env other.env --actual x
  [ "${status}" -eq 0 ]
  commit other.env
  refused_for "is committed" verify-image-digest.sh --digest A --env other.env --actual x
  DIGEST_ENV=other.env refused_for "is committed" verify-image-digest.sh --digest A --actual x
}

@test "a repository that git cannot read is refused; a project outside git is named, and refused on GitHub" {
  mkdir "${P}/.git"
  refused_for "git cannot read" sbom-generate.sh
  rmdir "${P}/.git"
  run_sh sbom-generate.sh
  [ "${status}" -eq 0 ]
  [[ "${stderr}" == *"no git checkout"* ]]
  GITHUB_ACTIONS=true refused_for "no git checkout" sbom-generate.sh
}

@test "output.base and paths.projects stay in the project and are named" {
  local v
  for v in /tmp/x ../x a/../../x; do
    project_config <<<"output: {base: \"${v}\"}"
    refused_for "output.base" scan-licenses.sh
    project_config <<<"paths: {projects: [\"${v}\"]}"
    refused_for "paths.projects" sbom-generate.sh
  done
  ln -s "${BATS_TEST_TMPDIR}/elsewhere" "${P}/out"
  project_config <<<'output: {base: out/x}'
  refused_for "output.base" scan-licenses.sh
  project_config <<<'{output: {base: reports}, paths: {projects: [src/a, .]}}'
  run_sh sbom-generate.sh
  [ "${status}" -eq 0 ]
  [[ "${stderr}" == *"output.base: reports"* ]]
  [[ "${stderr}" == *"paths.projects: src/a ."* ]]
}

@test "the services are named, and switching every SBOM off is refused" {
  run_sh sbom-generate.sh
  [[ "${stderr}" == *"image.services: none"* ]]
  [[ "${stderr}" != *"sbom.enable"* ]]
  project_config <<<'{image: {services: [{name: backend, env_var: FRONTEND_IMAGE}]}, sbom: {enable: {image: false, project: true}}}'
  run_sh sbom-generate.sh
  [ "${status}" -eq 0 ]
  [[ "${stderr}" == *"image.services: backend=FRONTEND_IMAGE"* ]]
  [[ "${stderr}" == *"sbom.enable"*"image=false"* ]]
  project_config <<<'sbom: {enable: {image: false, project: false, root: false}}'
  refused_for "every kind of SBOM is off" sbom-generate.sh
  SBOM_ENABLE_ROOT=TRUE run_sh sbom-generate.sh
  [ "${status}" -eq 0 ]
  run_sh sbom-generate.sh -p src
  [ "${status}" -eq 0 ]
  run_sh scan-licenses.sh
  [ "${status}" -eq 0 ]
}

@test "a caller's explicit file must exist and be a file; set but empty fails too" {
  for v in CONFIG_FILE GRANT_CONFIG GRYPE_CONFIG VEX_NOT_AFFECTED_LIST; do
    for bad in nope.yaml infra "" ; do
      run --separate-stderr env "${v}=${bad}" bash "${SEC}/run.sh" sbom-generate.sh
      [ "${status}" -eq 2 ] || { echo "${v}=${bad}"; return 1; }
      [[ "${stderr}" == *"${v}"* ]]
      [ -z "${output}" ]
    done
  done
}

@test "a caller's explicit files are used; relative ones count from the project" {
  echo 'fail-on: low' >"${P}/mine.yaml"
  GRYPE_CONFIG=mine.yaml GRANT_CONFIG="${P}/mine.yaml" VEX_NOT_AFFECTED_LIST=mine.yaml run_sh sbom-generate.sh
  [[ "${output}" == *"GRANT_CONFIG=${P}/mine.yaml"*"GRYPE_CONFIG=mine.yaml"*"VEX_NOT_AFFECTED_LIST=mine.yaml"* ]]
}

@test "a caller's CONFIG_FILE takes the project file's place; tool versions still come from here" {
  project_config <<<'policy: {fail_level: low}'
  printf '%s\n' 'output: {base: out}' 'tools: {grype: v0.0.1}' >"${P}/mine.yaml"
  want="$(yq -r '.tools.grype' "${SEC}/config.yaml")"
  CONFIG_FILE=mine.yaml value '[.output.base, .policy.fail_level, .tools.grype] | join(" ")'
  [ "${VALUE}" = "out high ${want}" ]
}

@test "check-ci-hardening.sh gets the project's root when the caller names none" {
  cd "${P}" && unset PROJECT_ROOT
  run_sh check-ci-hardening.sh
  [[ "${output}" == *"arg=${P}"$'\n'* ]]
  run_sh check-ci-hardening.sh "" out
  [[ "${output}" == *"arg=${P}"$'\n'"arg=out"* ]]
  run_sh check-ci-hardening.sh sub out
  [[ "${output}" == *"arg=sub"$'\n'"arg=out"* ]]
}

@test "the script's exit code comes back and the temp file goes" {
  for rc in 0 1 2 42 127; do
    PROBE_RC="${rc}" run "-${rc}" bash "${SEC}/run.sh" scan-vulnerabilities.sh
    [ "${status}" -eq "${rc}" ]
    no_temp_left
  done
}

# signal_case SIG: the probe and a child of it note the signal; run.sh ends with the probe's status.
signal_case() {
  printf '%s\n' '#!/usr/bin/env bash' \
    'note() { echo "$1" >>"${NOTES}"; }' \
    "trap 'note script-$1; exit 7' $1" \
    "bash -c 'trap \"echo child-$1 >>\\\"\${NOTES}\\\"; exit 0\" $1; : >\"\${NOTES}.ready\"; for ((i = 0; i < 100; i++)); do sleep 0.1; done'" >"${SEC}/sbom-generate.sh"
  export NOTES="${BATS_TEST_TMPDIR}/notes-$1"
  # set -m: an asynchronous command of a script would ignore INT and QUIT, and run.sh could not trap them.
  run bash -c 'set -m
    bash "$1" sbom-generate.sh >/dev/null 2>&1 & p=$!
    for ((i = 0; i < 100; i++)); do [[ -e "${NOTES}.ready" ]] && break; sleep 0.1; done
    kill -s "$2" "${p}"
    wait "${p}"' _ "${SEC}/run.sh" "$1"
  [ "${status}" -eq 7 ]
  [[ "$(<"${NOTES}")" == *"script-$1"* ]]
  [[ "$(<"${NOTES}")" == *"child-$1"* ]]
  no_temp_left
}

@test "TERM reaches the script and what it started" { signal_case TERM; }
@test "INT reaches the script and what it started" { signal_case INT; }
@test "HUP reaches the script and what it started" { signal_case HUP; }
@test "QUIT reaches the script and what it started" { signal_case QUIT; }
