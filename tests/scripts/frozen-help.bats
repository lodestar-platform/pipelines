#!/usr/bin/env bats
# -----------------------------------------------------------------------------
# frozen-help.bats -- -h and --help of infra/security/tools-install.sh and
# verify-image-digest.sh: usage on stdout, exit 0, nothing on stderr, no file written, and
# no command needed (the PATH is empty). The second half pins what must not change: the
# exit code and the message for no argument, an unknown option, -h behind another
# argument and a missing value.
# -----------------------------------------------------------------------------

bats_require_minimum_version 1.5.0

setup() {
  SEC="$(cd "${BATS_TEST_DIRNAME}/../../infra/security" && pwd)"
  export LIB_TS=0 NO_COLOR=1
  WORK="${BATS_TEST_TMPDIR}/work"
  mkdir -p "${WORK}" "${BATS_TEST_TMPDIR}/tmp"
  export TMPDIR="${BATS_TEST_TMPDIR}/tmp"
  cd "${WORK}" || return 1
}

# help_run SCRIPT ARG: run the script with an empty PATH, a private TMPDIR and an empty folder.
help_run() {
  run --separate-stderr env PATH=/nonexistent TMPDIR="${BATS_TEST_TMPDIR}/tmp" "${BASH}" "${SEC}/$1" "$2"
}

no_files() {
  [ -z "$(ls -A "${WORK}")" ] && [ -z "$(ls -A "${BATS_TEST_TMPDIR}/tmp")" ]
}

@test "tools-install.sh -h prints the usage on stdout and exits 0" {
  help_run tools-install.sh -h
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"Usage: tools-install.sh <tool> <version> [dest]"* ]]
  [[ "${output}" == *"DRY_RUN"* ]]
  [[ "${output}" == *"Exit codes:"* ]]
  [ -z "${stderr}" ]
  no_files
}

@test "tools-install.sh --help prints the same usage" {
  help_run tools-install.sh -h
  want="${output}"
  help_run tools-install.sh --help
  [ "${status}" -eq 0 ]
  [ "${output}" = "${want}" ]
  [ -z "${stderr}" ]
  no_files
}

@test "verify-image-digest.sh -h prints the usage on stdout and exits 0" {
  help_run verify-image-digest.sh -h
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"Usage: verify-image-digest.sh --digest <KEY> --actual"* ]]
  [[ "${output}" == *"DIGEST_ENV"* ]]
  [[ "${output}" == *"Exit codes:"* ]]
  [ -z "${stderr}" ]
  no_files
}

@test "verify-image-digest.sh --help prints the same usage" {
  help_run verify-image-digest.sh -h
  want="${output}"
  help_run verify-image-digest.sh --help
  [ "${status}" -eq 0 ]
  [ "${output}" = "${want}" ]
  [ -z "${stderr}" ]
  no_files
}

# ---------- what must not move ----------

tools_usage="usage: tools-install.sh <tool> <version> [dest]"
verify_usage="usage: verify-image-digest.sh --digest <KEY> --actual <repository@sha256:...> [--env <file>]"

@test "tools-install.sh with no argument or one argument exits 2 with the usage line" {
  run --separate-stderr bash "${SEC}/tools-install.sh"
  [ "${status}" -eq 2 ]
  [ -z "${output}" ]
  [ "${stderr}" = "${tools_usage}" ]
  run --separate-stderr bash "${SEC}/tools-install.sh" --bogus
  [ "${status}" -eq 2 ]
  [ "${stderr}" = "${tools_usage}" ]
}

@test "tools-install.sh takes -h behind another argument as a tool name" {
  run --separate-stderr bash "${SEC}/tools-install.sh" -h syft
  [ "${status}" -eq 1 ]
  [ -z "${output}" ]
  [ "${stderr}" = "tools-install: unsupported tool '-h' (want syft|grype|grant|cosign|trivy|osv-scanner|sbomqs|sbom-utility|kubescape)" ]
  run --separate-stderr bash "${SEC}/tools-install.sh" nosuchtool -h
  [ "${status}" -eq 1 ]
  [[ "${stderr}" == "tools-install: unsupported tool 'nosuchtool' "* ]]
}

@test "verify-image-digest.sh with no argument exits 2 with the usage line" {
  run --separate-stderr bash "${SEC}/verify-image-digest.sh"
  [ "${status}" -eq 2 ]
  [ "${stderr}" = "${verify_usage}" ]
}

@test "verify-image-digest.sh: an unknown option exits 2, also -h behind another argument" {
  run --separate-stderr bash "${SEC}/verify-image-digest.sh" --bogus
  [ "${status}" -eq 2 ]
  [ "${stderr}" = "verify-image-digest: unknown argument: --bogus" ]
  run --separate-stderr bash "${SEC}/verify-image-digest.sh" x -h
  [ "${status}" -eq 2 ]
  [ "${stderr}" = "verify-image-digest: unknown argument: x" ]
  run --separate-stderr bash "${SEC}/verify-image-digest.sh" -h x
  [ "${status}" -eq 2 ]
  [ "${stderr}" = "verify-image-digest: unknown argument: -h" ]
}

@test "verify-image-digest.sh: a flag without a value exits 2, and -h as its value is a value" {
  run --separate-stderr bash "${SEC}/verify-image-digest.sh" --digest
  [ "${status}" -eq 2 ]
  [ "${stderr}" = "verify-image-digest: --digest needs a value; ${verify_usage}" ]
  run --separate-stderr bash "${SEC}/verify-image-digest.sh" --digest -h
  [ "${status}" -eq 2 ]
  [ "${stderr}" = "${verify_usage}" ]
}

@test "the tools-install.sh usage keeps the facts the code and its tests pin" {
  help_run tools-install.sh -h
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"curl: 22 for an HTTP error"* ]]
  [[ "${output}" == *"fewer than two arguments"* ]]
  [[ "${output}" != *"optional"* ]]
  [[ "${output}" == *"a failed checksum"* ]]
  [[ "${output}" != *"failed download"* ]]
  # shellcheck disable=SC2016 # the fixture text has a literal $SCRIPT
  grep -qE 'CURL_RC=22 run bash "\$\{?SCRIPT\}?" syft v1.0.0' "${BATS_TEST_DIRNAME}/tools-install-paths.bats"
}
