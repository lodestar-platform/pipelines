#!/usr/bin/env bats
# -----------------------------------------------------------------------------
# verify-base-images-errors.bats -- characterization tests (T1c, "tests" tag) for what
# infra/security/local/verify-base-images.sh does when it cannot read or check something
# (infra B8): exit 1 is a policy failure, 3 is "could not check", 2 is misuse, 127 is a
# missing cosign. tests/scripts/verify-base-images.bats pins the parser and the
# signature checks. A fake cosign logs its calls; offline, no registry.
# -----------------------------------------------------------------------------

# shellcheck disable=SC2016,SC2030,SC2031 # stub bodies and fixtures are single-quoted on purpose; exports are per test
bats_require_minimum_version 1.5.0

load ../../../../tests/scripts/lib/stubs

setup() {
  SCRIPT="$(cd "${BATS_TEST_DIRNAME}/.." && pwd)/verify-base-images.sh"
  stubs_init
  stub_nosleep
  export COSIGN="${STUB_BIN}/cosign"
  stub cosign
  cd "${BATS_TEST_TMPDIR}" || return 1
  D="sha256:$(printf 'a%.0s' {1..64})"
}

@test "a Dockerfile that parses is verified and the run exits 0" {
  echo "FROM gcr.io/distroless/static-debian13@${D}" >Dockerfile.ok
  run bash "${SCRIPT}" Dockerfile.ok
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"verified: gcr.io/distroless/static-debian13@${D}"* ]]
}

@test "a missing Dockerfile could not be checked: exit 3" {
  run bash "${SCRIPT}" Dockerfile.none
  [ "${status}" -eq 3 ]
  [[ "${output}" == *"Dockerfile.none: no such Dockerfile"* ]]
}

@test "a Dockerfile that exists but cannot be read is an error naming it: exit 3, nothing verified" {
  [ "$(id -u)" -ne 0 ] || skip "root reads any file"
  echo "FROM gcr.io/distroless/static-debian13@${D}" >Dockerfile.locked
  chmod 000 Dockerfile.locked
  run bash "${SCRIPT}" Dockerfile.locked
  [ "${status}" -eq 3 ]
  [[ "${output}" == *"::error::Dockerfile.locked: could not parse the Dockerfile"* ]]
  [[ "${output}" != *"verified:"* ]]
  run ! stub_called "cosign verify"
}

@test "a Dockerfile without any FROM could not be checked: exit 3, also with --list" {
  printf '# only a comment\nARG X=1\n' >Dockerfile.nofrom
  run bash "${SCRIPT}" Dockerfile.nofrom
  [ "${status}" -eq 3 ]
  [[ "${output}" == *"::error::Dockerfile.nofrom: no FROM found"* ]]
  run --separate-stderr bash "${SCRIPT}" --list Dockerfile.nofrom
  [ "${status}" -eq 3 ]
  [ -z "${output}" ]
}

@test "FROM scratch is a FROM: exit 0, and a summary line says nothing was verified" {
  echo "FROM scratch" >Dockerfile.scratch
  run bash "${SCRIPT}" Dockerfile.scratch
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"base images: 0 verified, 0 skipped"* ]]
  run ! stub_called "cosign verify"
}

@test "no tracked Dockerfile could not be checked: exit 3" {
  git init -q "${BATS_TEST_TMPDIR}/empty"
  mkdir -p "${BATS_TEST_TMPDIR}/empty/infra/security/local"
  cp "${SCRIPT}" "${BATS_TEST_TMPDIR}/empty/infra/security/local/"
  PROJECT_ROOT="${BATS_TEST_TMPDIR}/empty" run bash "${SCRIPT}"
  [ "${status}" -eq 3 ]
  [[ "${output}" == *"no tracked Dockerfile found"* ]]
}

@test "a registry that cannot be reached after every attempt could not be checked: exit 3, once per attempt" {
  stub cosign 'echo "dial tcp: lookup registry: no such host" >&2; exit 1'
  echo "FROM gcr.io/distroless/static-debian13@${D}" >Dockerfile.net
  run bash "${SCRIPT}" Dockerfile.net
  [ "${status}" -eq 3 ]
  [ "$(grep -c '^cosign verify' "${STUB_LOG}")" -eq 3 ]
  [[ "${output}" == *"could not be reached"* ]]
  [[ "${output}" == *"base image verification failed (could not be checked: 1)"* ]]
}

@test "a signature that does not verify is a policy failure: exit 1" {
  stub cosign 'echo "no signatures found" >&2; exit 1'
  echo "FROM gcr.io/distroless/static-debian13@${D}" >Dockerfile.sig
  run bash "${SCRIPT}" Dockerfile.sig
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"did not verify"* ]]
  [[ "${output}" == *"base image verification failed (policy failures: 1)"* ]]
}

@test "an unpinned base, an unclassified base, an ARG for TARGETARCH and an unparsable FROM are each exit 1" {
  : >unsigned.tsv
  export BASE_IMAGES_UNSIGNED="${PWD}/unsigned.tsv"
  echo "FROM debian:13-slim" >Dockerfile.a
  echo "FROM example.com/o/i@${D}" >Dockerfile.b
  printf 'ARG TARGETARCH=x\nFROM scratch\n' >Dockerfile.c
  # shellcheck disable=SC2016 # Dockerfile text
  echo 'FROM debian:${TAG}' >Dockerfile.d
  run bash "${SCRIPT}" Dockerfile.a
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"Dockerfile.a:1: debian:13-slim is not pinned by digest"* ]]
  run bash "${SCRIPT}" Dockerfile.b
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"Dockerfile.b:1: example.com/o/i@${D} is neither distroless nor listed"*"classify it"* ]]
  run bash "${SCRIPT}" Dockerfile.c
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"Dockerfile.c:1: an ARG may not set TARGETARCH: ARG TARGETARCH=x"* ]]
  run bash "${SCRIPT}" Dockerfile.d
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"Dockerfile.d:1: unparsable FROM: FROM debian:"* ]]
}

@test "an unreadable list of unsigned bases could not be checked: exit 3, not 'classify it'" {
  export BASE_IMAGES_UNSIGNED="${PWD}/no-such-list.tsv"
  echo "FROM debian:13-slim@${D}" >Dockerfile.deb
  run bash "${SCRIPT}" Dockerfile.deb
  [ "${status}" -eq 3 ]
  [[ "${output}" == *"is missing or unreadable"* ]]
  [[ "${output}" != *"classify it"* ]]
}

@test "a policy failure and an unchecked image in one run: exit 1, both numbers named" {
  : >unsigned.tsv
  export BASE_IMAGES_UNSIGNED="${PWD}/unsigned.tsv"
  echo "FROM debian:13-slim" >Dockerfile.pol
  run bash "${SCRIPT}" Dockerfile.pol Dockerfile.none
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"Dockerfile.pol:1: debian:13-slim is not pinned"* ]]
  [[ "${output}" == *"Dockerfile.none: no such Dockerfile"* ]]
  [[ "${output}" == *"base image verification failed (policy failures: 1, could not be checked: 1)"* ]]
}

@test "an unknown option is misuse: exit 2, before anything is read, and the text is not printed back" {
  run bash "${SCRIPT}" --lst Dockerfile.none
  [ "${status}" -eq 2 ]
  [[ "${output}" == *"unknown option"* ]]
  [[ "${output}" != *"--lst"* && "${output}" != *"no such Dockerfile"* ]]
}

@test "BASE_IMAGES_ATTEMPTS and BASE_IMAGES_BACKOFF that are not numbers are misuse: exit 2, value not printed" {
  echo "FROM scratch" >Dockerfile.scratch
  for v in 0 abc -1 1.5 "3 4" 01 1234567890; do
    BASE_IMAGES_ATTEMPTS="${v}" run bash "${SCRIPT}" Dockerfile.scratch
    [ "${status}" -eq 2 ]
    [[ "${output}" == *"BASE_IMAGES_ATTEMPTS"* ]]
  done
  for v in abc -1 1.5 "3 4" 08 00 007 1234567890; do
    BASE_IMAGES_BACKOFF="${v}" run bash "${SCRIPT}" Dockerfile.scratch
    [ "${status}" -eq 2 ]
    [[ "${output}" == *"BASE_IMAGES_BACKOFF"* ]]
  done
  BASE_IMAGES_ATTEMPTS="1" BASE_IMAGES_BACKOFF="0" run bash "${SCRIPT}" Dockerfile.scratch
  [ "${status}" -eq 0 ]
  BASE_IMAGES_BACKOFF="secret-looking-text" run bash "${SCRIPT}" Dockerfile.scratch
  [[ "${output}" != *"secret-looking-text"* ]]
}

@test "--help prints the usage and the exit codes on stdout: exit 0" {
  run --separate-stderr bash "${SCRIPT}" --help
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"Usage: verify-base-images.sh"* ]]
  [[ "${output}" == *"Exit codes:"* && "${output}" == *"127  cosign is missing"* ]]
  run bash "${SCRIPT}" -h
  [ "${status}" -eq 0 ]
}

@test "a missing cosign is found once, before the first attempt, with no waiting: exit 127" {
  export COSIGN="${BATS_TEST_TMPDIR}/no-such-cosign" BASE_IMAGES_ATTEMPTS=5 BASE_IMAGES_BACKOFF=5
  printf 'FROM gcr.io/distroless/static-debian13@%s\nCOPY --from=gcr.io/distroless/base-debian13@%s /a /b\n' "${D}" "${D}" >Dockerfile.two
  run -127 bash "${SCRIPT}" Dockerfile.two
  [ "${status}" -eq 127 ]
  [ "$(grep -c 'cosign is not installed' <<<"${output}")" -eq 1 ]
  [[ "${output}" == *"make tools"* ]]
  run ! stub_called "sleep"
  run ! stub_called "cosign"
}

@test "--list needs no cosign and no list of unsigned bases, and prints only the refs" {
  export COSIGN="${BATS_TEST_TMPDIR}/no-such-cosign" BASE_IMAGES_UNSIGNED="${BATS_TEST_TMPDIR}/none.tsv"
  printf 'FROM gcr.io/distroless/static-debian13@%s\nFROM debian:13-slim@%s\n' "${D}" "${D}" >Dockerfile.l
  run --separate-stderr bash "${SCRIPT}" --list Dockerfile.l
  [ "${status}" -eq 0 ]
  [ "${output}" == "Dockerfile.l"$'\t'"gcr.io/distroless/static-debian13@${D}"$'\n'"Dockerfile.l"$'\t'"debian:13-slim@${D}" ]
}

@test "an image that needs no cosign (only unsigned bases) does not need cosign installed" {
  printf 'debian\tno signature\n' >unsigned.tsv
  export BASE_IMAGES_UNSIGNED="${PWD}/unsigned.tsv" COSIGN="${BATS_TEST_TMPDIR}/no-such-cosign"
  echo "FROM debian:13-slim@${D}" >Dockerfile.deb
  run bash "${SCRIPT}" Dockerfile.deb
  [ "${status}" -eq 0 ]
}

@test "an empty BASE_IMAGES_ATTEMPTS or BASE_IMAGES_BACKOFF means the default" {
  echo "FROM scratch" >Dockerfile.scratch
  BASE_IMAGES_ATTEMPTS="" BASE_IMAGES_BACKOFF="" run bash "${SCRIPT}" Dockerfile.scratch
  [ "${status}" -eq 0 ]
  stub cosign 'echo "no signatures found" >&2; exit 1'
  echo "FROM gcr.io/distroless/static-debian13@${D}" >Dockerfile.d
  BASE_IMAGES_ATTEMPTS="" run bash "${SCRIPT}" Dockerfile.d
  [ "${status}" -eq 1 ]
}

@test "a backoff of 08 is refused, so no failed signature can end in exit 0" {
  stub cosign 'echo "error: something unknown" >&2; exit 1'
  echo "FROM gcr.io/distroless/static-debian13@${D}" >Dockerfile.d
  BASE_IMAGES_BACKOFF=08 run bash "${SCRIPT}" Dockerfile.d
  [ "${status}" -eq 2 ]
}

@test "when the loop is dropped by an unforeseen error the run fails with 'did not finish', not 0" {
  # A copy without the backoff check, so the octal error of 08 happens inside the loop.
  # The pattern of the check is replaced by one that accepts any word, so the test does not depend on how the check is laid out.
  local text check
  text="$(cat "${SCRIPT}")"
  check='^(0|[1-9][0-9]{0,8})$'
  [[ "${text}" == *"${check}"* ]] # fails when the check is not found, instead of testing the unchanged script
  printf '%s\n' "${text/"${check}"/.}" >"${BATS_TEST_TMPDIR}/v.sh"
  cp "$(dirname "${SCRIPT}")/unsigned-base-images.tsv" "${BATS_TEST_TMPDIR}/"
  stub cosign 'echo "error: something unknown" >&2; exit 1'
  echo "FROM gcr.io/distroless/static-debian13@${D}" >Dockerfile.d
  BASE_IMAGES_BACKOFF=08 run bash "${BATS_TEST_TMPDIR}/v.sh" Dockerfile.d
  [ "${status}" -eq 3 ]
  [[ "${output}" == *"the check did not finish"* ]]
}

@test "a wrong signature is never read as unreachable, even when its text names tuf or a 503 follows" {
  stub cosign 'echo "Error: no matching attestations: failed to verify certificate identity: no matching CertificateIdentity found, last error: expected SAN value \"a\", got \"https://github.com/x/tuf-demo/a\"" >&2; exit 12'
  echo "FROM gcr.io/distroless/static-debian13@${D}" >Dockerfile.d
  run bash "${SCRIPT}" Dockerfile.d
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"did not verify"* ]]
  [ "$(grep -c '^cosign verify' "${STUB_LOG}")" -eq 1 ]
  : >"${STUB_LOG}"
  stub cosign 'if [ "$(grep -c "^cosign verify" "$STUB_LOG")" -eq 1 ]; then echo "none of the expected identities matched" >&2; else echo "503 service unavailable" >&2; fi; exit 1'
  run bash "${SCRIPT}" Dockerfile.d
  [ "${status}" -eq 1 ]
  [ "$(grep -c '^cosign verify' "${STUB_LOG}")" -eq 1 ]
  : >"${STUB_LOG}"
  stub cosign 'if [ "$(grep -c "^cosign verify" "$STUB_LOG")" -eq 1 ]; then echo "503 service unavailable" >&2; else echo "cert verification failed: Check your TUF root" >&2; fi; exit 1'
  run bash "${SCRIPT}" Dockerfile.d
  [ "${status}" -eq 1 ]
  [ "$(grep -c '^cosign verify' "${STUB_LOG}")" -eq 2 ]
}

@test "no signature text that a network error can cause is tried again; a later success counts, otherwise it is a policy failure" {
  echo "FROM gcr.io/distroless/static-debian13@${D}" >Dockerfile.d
  local t='Error: no matching signatures: Get "https://registry.example/v2/": dial tcp: i/o timeout'
  stub cosign "if [ \"\$(grep -c '^cosign verify' \"\$STUB_LOG\")\" -eq 1 ]; then echo '${t}' >&2; exit 1; fi"
  run bash "${SCRIPT}" Dockerfile.d
  [ "${status}" -eq 0 ]
  [ "$(grep -c '^cosign verify' "${STUB_LOG}")" -eq 2 ]
  : >"${STUB_LOG}"
  stub cosign "echo '${t}' >&2; exit 1"
  run bash "${SCRIPT}" Dockerfile.d
  [ "${status}" -eq 1 ]
  [ "$(grep -c '^cosign verify' "${STUB_LOG}")" -eq 3 ]
  [[ "${output}" == *"3 of 3 attempts"* ]]
  : >"${STUB_LOG}"
  stub cosign "if [ \"\$(grep -c '^cosign verify' \"\$STUB_LOG\")\" -eq 1 ]; then echo 'Error: no signatures found' >&2; exit 10; else echo '503 service unavailable' >&2; exit 1; fi"
  run bash "${SCRIPT}" Dockerfile.d
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"did not verify"* && "${output}" == *"cosign exit 10"* ]]
  [[ "${output}" == *"no signatures found"* && "${output}" != *"503"* ]]
}

@test "an image name with a character outside the allowed set is a policy failure" {
  : >unsigned.tsv
  export BASE_IMAGES_UNSIGNED="${PWD}/unsigned.tsv"
  printf 'FROM ex\\ample.com/i@%s\n' "${D}" >Dockerfile.d
  run bash "${SCRIPT}" Dockerfile.d
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"a character an image name may not hold"* ]]
}

@test "a tag is the colon in the last path component only: debian:5000/x:1 is not debian" {
  printf 'debian\tno signature\n' >unsigned.tsv
  export BASE_IMAGES_UNSIGNED="${PWD}/unsigned.tsv"
  echo "FROM debian:5000/x:1@${D}" >Dockerfile.d
  run bash "${SCRIPT}" Dockerfile.d
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"classify it"* ]]
  echo "FROM debian:13-slim@${D}" >Dockerfile.e
  run bash "${SCRIPT}" Dockerfile.e
  [ "${status}" -eq 0 ]
}

@test "a tracked Dockerfile with a letter outside ASCII in its path is read, not dropped" {
  local r="${BATS_TEST_TMPDIR}/repo"
  git init -q "${r}"
  mkdir -p "${r}"
  echo "FROM scratch" >"${r}/Dockerfile.é"
  git -C "${r}" add Dockerfile.é
  PROJECT_ROOT="${r}" run bash "${SCRIPT}"
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"1 files read"* ]]
}

@test "tracked Containerfile, Containerfile.*, a lower-case .dockerfile and Dockerfile are all read; a doc name is not" {
  local r="${BATS_TEST_TMPDIR}/repo"
  git init -q "${r}"
  mkdir -p "${r}"
  for f in Dockerfile Containerfile Containerfile.prod api.dockerfile notes-Containerfile.md; do
    echo "FROM scratch" >"${r}/${f}"
    git -C "${r}" add "${f}"
  done
  PROJECT_ROOT="${r}" run bash "${SCRIPT}"
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"4 files read"* ]]
}

@test "cosign gets no input, so a wrapper that reads it cannot eat the rest of the images" {
  stub cosign 'cat >/dev/null'
  printf 'FROM gcr.io/distroless/static-debian13@%s\nCOPY --from=gcr.io/distroless/base-debian13@%s /a /b\n' "${D}" "${D}" >Dockerfile.two
  run bash "${SCRIPT}" Dockerfile.two
  [ "${status}" -eq 0 ]
  [ "$(grep -c '^cosign verify' "${STUB_LOG}")" -eq 2 ]
}

@test "the did-not-verify message names cosign's exit code" {
  stub cosign 'echo "no signatures found" >&2; exit 7'
  echo "FROM gcr.io/distroless/static-debian13@${D}" >Dockerfile.d
  run bash "${SCRIPT}" Dockerfile.d
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"cosign exit 7"* ]]
}

@test "an unexpected failure names the script and the line, and keeps the exit code" {
  stub sed 'exit 7'
  run --separate-stderr bash "${SCRIPT}" --help
  [ "${status}" -eq 7 ]
  [ -z "${output}" ]
  [[ "${stderr}" =~ ERROR\ @\ .*/verify-base-images\.sh:[0-9]+:\ sed.*\(exit\ 7\) ]]
}

@test "every base on the shipped unsigned list has a reason" {
  run awk -F'\t' '!/^#/ && NF && (NF < 2 || $2 !~ /[^ ]/)' "$(dirname "${SCRIPT}")/unsigned-base-images.tsv"
  [ "${status}" -eq 0 ]
  [ -z "${output}" ]
}

@test "a control character in a reference never reaches the log, on a failure or in --list" {
  printf 'FROM evil\r::set-output::x\n' >Dockerfile.cr
  run bash "${SCRIPT}" Dockerfile.cr
  [ "${status}" -eq 1 ]
  [[ "${output}" != *$'\r'* ]]
  run bash "${SCRIPT}" --list Dockerfile.cr
  [[ "${output}" != *$'\r'* ]]
  printf 'FROM $X\r::set-output::y\n' >Dockerfile.arg
  run bash "${SCRIPT}" Dockerfile.arg
  [ "${status}" -eq 1 ]
  [[ "${output}" != *$'\r'* && "${output}" == *"unparsable FROM"* ]]
}

@test "the shipped unsigned list does not name the CI replay runner image: a project that uses it names it" {
  echo "FROM ghcr.io/catthehacker/ubuntu:act-24.04@${D}" >Dockerfile.act
  run bash "${SCRIPT}" Dockerfile.act
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"classify it"* ]]
}
