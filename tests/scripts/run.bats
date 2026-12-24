#!/usr/bin/env bats
# run.sh: the one way to call the frozen scanner scripts for a project. It runs here from a copy whose scripts are
# probes that print what they were given: their folder, arguments, environment and merged configuration.

# shellcheck disable=SC2016 # probe bodies are single-quoted on purpose
bats_require_minimum_version 1.5.0

CALLABLE="sbom-generate.sh scan-vulnerabilities.sh scan-licenses.sh generate-vex.sh check-ci-hardening.sh tools-install.sh verify-image-digest.sh"

setup() {
  REPO_ROOT="$(cd "${BATS_TEST_DIRNAME}/../.." && pwd)"
  COPY="${BATS_TEST_TMPDIR}/pipelines"
  SEC="${COPY}/infra/security"
  P="${BATS_TEST_TMPDIR}/my project"
  export TMPDIR="${BATS_TEST_TMPDIR}/tmp"
  mkdir -p "${COPY}/scripts" "${COPY}/.tools/bin" "${P}/infra/security/local" "${TMPDIR}" "${BATS_TEST_TMPDIR}/elsewhere"
  cp -R "${REPO_ROOT}/scripts/lib" "${COPY}/scripts/"
  cp -R "${REPO_ROOT}/infra" "${COPY}/"
  ln -s "$(command -v yq)" "${COPY}/.tools/bin/yq"
  local s
  for s in ${CALLABLE}; do
    printf '%s\n' '#!/usr/bin/env bash' \
      'echo "script=${0##*/}"' 'echo "cwd=${PWD}"' 'printf "arg=%s\n" "$@"' \
      'for v in CONFIG_FILE GRANT_CONFIG GRYPE_CONFIG VEX_NOT_AFFECTED_LIST; do echo "${v}=${!v-unset}"; done' \
      'echo "path=${PATH}"' \
      '[[ -z "${PROBE_YQ:-}" ]] || echo "value=$(yq -r "${PROBE_YQ}" "${CONFIG_FILE}")"' \
      'exit "${PROBE_RC:-0}"' >"${SEC}/${s}"
  done
  export PROJECT_ROOT="${P}"
  unset CONFIG_FILE GRANT_CONFIG GRYPE_CONFIG VEX_NOT_AFFECTED_LIST PROBE_YQ PROBE_RC
  cd "${BATS_TEST_TMPDIR}/elsewhere" || return 1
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

@test "it takes one of the seven script names and nothing else" {
  for bad in _helpers.sh ./sbom-generate.sh "${SEC}/sbom-generate.sh" ../security/sbom-generate.sh sbom-generate run.sh ""; do
    run_sh "${bad}"
    [ "${status}" -eq 2 ]
    [[ "${stderr}" == *"unknown script"* ]]
    [ -z "${output}" ]
  done
  run_sh
  [ "${status}" -eq 2 ]
  for s in ${CALLABLE}; do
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
  [[ "${stderr}" == *"PROJECT_ROOT is not a folder: ${P}/nope"* ]]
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

@test "a project's license.policy_file is left to the script, over both grant.yaml files" {
  echo 'allow: [MIT]' >"${P}/infra/security/grant.yaml"
  project_config <<<'license: {policy_file: legal.yaml}'
  run_sh scan-licenses.sh
  [[ "${output}" == *"GRANT_CONFIG=unset"* ]]
  [[ "${stderr}" == *"grant.yaml: license.policy_file of the configuration: legal.yaml"* ]]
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
