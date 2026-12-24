#!/usr/bin/env bats
# -----------------------------------------------------------------------------
# tools-install-paths.bats -- characterization tests (T1c, "tests" tag) for the
# exit and verdict paths of infra/security/tools-install.sh (release.yml,
# rescan.yml, reusable-build.yml and security.yml run it; a non-zero exit fails the
# install step). A stub curl serves a fixture tarball and its checksum file, so the
# checksum check, tar, install and the version probe all run for real against a
# temp dir. No network. test_tools_install.py pins the source text (flags, tool
# list); this file pins what the script does. Bugs: "# bug: fixed in T2x".
# -----------------------------------------------------------------------------

# shellcheck disable=SC2016 # stub bodies and fixtures are single-quoted on purpose
bats_require_minimum_version 1.5.0

load lib/stubs

setup() {
  SCRIPT="$(cd "${BATS_TEST_DIRNAME}/../../infra/security" && pwd)/tools-install.sh"
  stubs_init
  export LIB_TS=0 NO_COLOR=1
  cd "${BATS_TEST_TMPDIR}" || return 1
  export TMPDIR="${BATS_TEST_TMPDIR}/tmp"
  DEST="${BATS_TEST_TMPDIR}/dest"
  mkdir -p "${TMPDIR}"
  # The fixture release: syft_1.0.0_linux_amd64.tar.gz holding a "syft" that prints a line.
  ASSET=syft_1.0.0_linux_amd64.tar.gz
  FIX="${BATS_TEST_TMPDIR}/release"
  mkdir -p "${FIX}/pkg"
  printf '#!/bin/sh\necho "syft fixture $*"\n' >"${FIX}/pkg/syft"
  chmod +x "${FIX}/pkg/syft"
  tar -czf "${FIX}/${ASSET}" -C "${FIX}/pkg" syft
  (cd "${FIX}" && sha256sum "${ASSET}" >syft_1.0.0_checksums.txt)
  export FIX
  stub uname 'echo "${STUB_ARCH:-x86_64}"'
  # curl serves $FIX/<file name of the URL> to the -o path; CURL_RC makes it fail.
  stub curl '
[[ "${CURL_RC:-0}" -eq 0 ]] || exit "$CURL_RC"
while [[ $# -gt 0 ]]; do case "$1" in -o) out="$2"; shift ;; http*) url="$1" ;; esac; shift; done
cp "$FIX/${url##*/}" "$out"'
}

@test "fewer than two arguments is a usage error: exit 2" {
  run bash "${SCRIPT}" syft
  [ "${status}" -eq 2 ]
  [[ "${output}" == *"usage: tools-install.sh <tool> <version> [dest]"* ]]
}

@test "--help alone prints the usage and exits 0" {
  run bash "${SCRIPT}" --help
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"Usage: tools-install.sh"* ]]
}

@test "--help followed by a word is taken as the tool name: exit 1, unsupported" { # bug: fixed in T2i (S10, no -h)
  run bash "${SCRIPT}" --help v1
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"unsupported tool '--help'"* ]]
}

@test "an unsupported architecture exits 1 on stderr" {
  STUB_ARCH=riscv64 run bash "${SCRIPT}" syft v1.0.0 "${DEST}"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"tools-install: unsupported architecture: riscv64"* ]]
  run ! stub_called "curl"
}

@test "arm64 and aarch64 pick the arm64 asset" {
  STUB_ARCH=aarch64 DRY_RUN=true run bash "${SCRIPT}" syft v1.0.0 "${DEST}"
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"syft_1.0.0_linux_arm64.tar.gz"* ]]
}

@test "a clean install downloads, verifies, installs, probes and removes its temp dir" {
  run bash "${SCRIPT}" syft v1.0.0 "${DEST}"
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"installed syft v1.0.0 -> ${DEST}/syft"* ]]
  [ -x "${DEST}/syft" ]
  [[ "${output}" == *"syft fixture version"* ]]
  stub_called "releases/download/v1.0.0/syft_1.0.0_linux_amd64.tar.gz"
  [ -z "$(ls -A "${TMPDIR}")" ]
}

@test "a leading v is optional for the asset name but the tag is kept in the URL" {
  run bash "${SCRIPT}" syft 1.0.0 "${DEST}"
  [ "${status}" -eq 0 ]
  stub_called "releases/download/1.0.0/syft_1.0.0_linux_amd64.tar.gz"
}

@test "DRY_RUN=true prints the argv with the arrow and executes nothing" {
  DRY_RUN=true run bash "${SCRIPT}" syft v1.0.0 "${DEST}"
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"⇢ curl -fsSL --retry 3"* ]]
  [[ "${output}" == *"⇢ install -m 755"* ]]
  run ! stub_called "curl"
  [ ! -e "${DEST}" ]
}

@test "a checksum mismatch exits 1 and installs nothing" {
  printf '%s  %s\n' "$(printf '0%.0s' {1..64})" "${ASSET}" >"${FIX}/syft_1.0.0_checksums.txt"
  run bash "${SCRIPT}" syft v1.0.0 "${DEST}"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"FAILED"* ]]
  [ ! -e "${DEST}/syft" ]
}

@test "an asset missing from the checksum file exits 1 and installs nothing" {
  printf '%s  other.tar.gz\n' "$(printf '0%.0s' {1..64})" >"${FIX}/syft_1.0.0_checksums.txt"
  run bash "${SCRIPT}" syft v1.0.0 "${DEST}"
  [ "${status}" -eq 1 ]
  [ ! -e "${DEST}/syft" ]
}

@test "a failed download stops with curl's exit code and an ERROR line" {
  CURL_RC=22 run bash "${SCRIPT}" syft v1.0.0 "${DEST}"
  [ "${status}" -eq 22 ]
  [[ "${output}" == *"(exit 22)"* ]]
  [ ! -e "${DEST}/syft" ]
}

@test "a tarball without the binary exits 1" {
  mkdir -p "${FIX}/empty" && : >"${FIX}/empty/readme"
  tar -czf "${FIX}/${ASSET}" -C "${FIX}/empty" readme
  (cd "${FIX}" && sha256sum "${ASSET}" >syft_1.0.0_checksums.txt)
  run bash "${SCRIPT}" syft v1.0.0 "${DEST}"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"binary 'syft' not found in artifact"* ]]
}

@test "a bare-binary tool (cosign) needs no tar step" {
  printf '#!/bin/sh\necho "cosign fixture $*"\n' >"${FIX}/cosign-linux-amd64"
  (cd "${FIX}" && sha256sum cosign-linux-amd64 >cosign_checksums.txt)
  run bash "${SCRIPT}" cosign v2.0.0 "${DEST}"
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"cosign fixture version"* ]]
}

@test "a regex look-alike line before the real one is ignored: the asset name is matched as a fixed string" { # fixed in T2i (infra B10)
  # the dots of the asset name would match any character; the decoy comes first
  {
    printf '%s  %s\n' "$(printf '0%.0s' {1..64})" "syft_1x0x0_linux_amd64.tar.gz"
    cat "${FIX}/syft_1.0.0_checksums.txt"
  } >"${FIX}/sums"
  mv "${FIX}/sums" "${FIX}/syft_1.0.0_checksums.txt"
  run bash "${SCRIPT}" syft v1.0.0 "${DEST}"
  [ "${status}" -eq 0 ]
  [ -x "${DEST}/syft" ]
}

@test "a binary-mode checksum line (hash, space, star, name) is accepted" {
  (cd "${FIX}" && printf '%s *%s\n' "$(sha256sum "${ASSET}" | cut -d' ' -f1)" "${ASSET}" >syft_1.0.0_checksums.txt)
  run bash "${SCRIPT}" syft v1.0.0 "${DEST}"
  [ "${status}" -eq 0 ]
}

@test "control: a path registered with the library is removed on a normal exit" {
  MARK="${BATS_TEST_TMPDIR}/marker"
  : >"${MARK}"
  run bash -c 'source "$1/_helpers.sh"; lib_cleanup_register "$2"' _ "$(dirname "${SCRIPT}")$([[ "${SCRIPT}" == */local/* ]] && echo /..)" "${MARK}"
  [ "${status}" -eq 0 ]
  [ ! -e "${MARK}" ]
}

@test "a path registered with the library before the install's temp dir is still removed at exit" { # fixed in T2i (infra B9)
  # Register a marker with the library the way a caller sourcing it first would (a copy of the
  # script, with one line added after the library is sourced; the original stays untouched).
  mkdir -p "${BATS_TEST_TMPDIR}/copy"
  ln -s "$(dirname "${SCRIPT}")/_helpers.sh" "${BATS_TEST_TMPDIR}/copy/_helpers.sh"
  MARK="${BATS_TEST_TMPDIR}/marker"
  : >"${MARK}"
  sed "s#^trap 'trap_err' ERR\$#&\nlib_cleanup_register \"${MARK}\"#" "${SCRIPT}" >"${BATS_TEST_TMPDIR}/copy/tools-install.sh"
  grep -q "lib_cleanup_register" "${BATS_TEST_TMPDIR}/copy/tools-install.sh"
  run bash "${BATS_TEST_TMPDIR}/copy/tools-install.sh" syft v1.0.0 "${DEST}"
  [ "${status}" -eq 0 ]
  [ ! -e "${MARK}" ]
}
