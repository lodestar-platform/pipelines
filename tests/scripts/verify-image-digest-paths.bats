#!/usr/bin/env bats
# -----------------------------------------------------------------------------
# verify-image-digest-paths.bats -- characterization tests (T1c, "tests" tag) for the
# exit codes of infra/security/verify-image-digest.sh: 0 match, 1 mismatch or missing
# key, 2 usage. test_verify_digest.py pins the main match/mismatch paths and the
# docs; this file pins the argument and env-file edges and the known bugs
# ("# bug: fixed in T2x"). Pure string work: no registry, no docker, no network.
# -----------------------------------------------------------------------------

# shellcheck disable=SC2016 # stub bodies and fixtures are single-quoted on purpose
bats_require_minimum_version 1.5.0

setup() {
  SCRIPT="$(cd "${BATS_TEST_DIRNAME}/../../infra/security" && pwd)/verify-image-digest.sh"
  export LIB_TS=0 NO_COLOR=1
  cd "${BATS_TEST_TMPDIR}" || return 1
  A="sha256:$(printf 'a%.0s' {1..64})"
  B="sha256:$(printf 'b%.0s' {1..64})"
  printf 'DEMO_IMAGE_DIGEST=%s\n' "${A}" >image-digests.env
}

@test "a digest in a canonical ref that matches exits 0" {
  run bash "${SCRIPT}" --digest DEMO_IMAGE_DIGEST --actual "registry.example.test/demo@${A}"
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"OK: DEMO_IMAGE_DIGEST digest matches registry.example.test/demo@${A}"* ]]
}

@test "a bare sha256 as --actual is accepted" {
  run bash "${SCRIPT}" --digest DEMO_IMAGE_DIGEST --actual "${A}"
  [ "${status}" -eq 0 ]
}

@test "--env names the digest file; the default is image-digests.env in the current directory" {
  mkdir sub && printf 'DEMO_IMAGE_DIGEST=%s\n' "${B}" >sub/d.env
  run bash "${SCRIPT}" --digest DEMO_IMAGE_DIGEST --actual "${B}" --env sub/d.env
  [ "${status}" -eq 0 ]
  DIGEST_ENV=sub/d.env run bash "${SCRIPT}" --digest DEMO_IMAGE_DIGEST --actual "${B}"
  [ "${status}" -eq 0 ]
}

@test "a mismatch exits 1 and prints both digests" {
  run bash "${SCRIPT}" --digest DEMO_IMAGE_DIGEST --actual "demo@${B}"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"MISMATCH: DEMO_IMAGE_DIGEST captured ${A} but --actual is ${B}"* ]]
}

@test "a key that is absent from the env file exits 1" {
  run bash "${SCRIPT}" --digest OTHER_IMAGE_DIGEST --actual "${A}"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"no captured digest for OTHER_IMAGE_DIGEST in image-digests.env"* ]]
}

@test "a captured value that holds no sha256 digest exits 1" {
  printf 'DEMO_IMAGE_DIGEST=not-a-digest\n' >image-digests.env
  run bash "${SCRIPT}" --digest DEMO_IMAGE_DIGEST --actual "${A}"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"no captured digest for DEMO_IMAGE_DIGEST"* ]]
}

@test "an --actual without a digest exits 2" {
  run bash "${SCRIPT}" --digest DEMO_IMAGE_DIGEST --actual "registry.example.test/demo:1.0"
  [ "${status}" -eq 2 ]
  [[ "${output}" == *"--actual has no sha256 digest: registry.example.test/demo:1.0"* ]]
}

@test "no arguments exits 2 with the usage line" {
  run bash "${SCRIPT}"
  [ "${status}" -eq 2 ]
  [[ "${output}" == *"usage: verify-image-digest.sh --digest <KEY> --actual <repository@sha256:...> [--env <file>]"* ]]
}

@test "an unknown argument exits 2" {
  run bash "${SCRIPT}" --bogus
  [ "${status}" -eq 2 ]
  [[ "${output}" == *"verify-image-digest: unknown argument: --bogus"* ]]
}

@test "a missing env file exits 2" {
  run bash "${SCRIPT}" --digest DEMO_IMAGE_DIGEST --actual "${A}" --env nope.env
  [ "${status}" -eq 2 ]
  [[ "${output}" == *"digest env not found: nope.env"* ]]
}

@test "-h alone prints the usage and exits 0" {
  run bash "${SCRIPT}" -h
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"Usage: verify-image-digest.sh"* ]]
}

@test "a flag with no value is a usage error naming the flag: exit 2" {
  for flag in --digest --actual --env; do
    run bash "${SCRIPT}" --actual "${A}" --digest DEMO_IMAGE_DIGEST "${flag}"
    [ "${status}" -eq 2 ]
    [[ "${output}" == *"${flag} needs a value"* ]]
    [[ "${output}" != *"ERROR @"* ]]
  done
}

@test "the env file is read as data: a line that is not KEY=VALUE exits 2 naming its line, and nothing in it runs" {
  MARK="${BATS_TEST_TMPDIR}/ran"
  printf '# captured digests\n\nDEMO_IMAGE_DIGEST=%s\ntouch %q\n' "${A}" "${MARK}" >image-digests.env
  run bash "${SCRIPT}" --digest DEMO_IMAGE_DIGEST --actual "${A}"
  [ "${status}" -eq 2 ]
  [[ "${output}" == *"image-digests.env:4: not a KEY=VALUE line"* ]]
  [[ "${output}" != *"touch"* ]]
  [ ! -e "${MARK}" ]
}

@test "a value outside the allowed characters (quotes, \$, spaces) exits 2 naming its line" {
  for bad in 'DEMO_IMAGE_DIGEST="x"' 'DEMO_IMAGE_DIGEST=$(id)' 'DEMO_IMAGE_DIGEST=a b' 'export DEMO_IMAGE_DIGEST=x' 'DEMO_IMAGE_DIGEST='; do
    printf '%s\n' "${bad}" >image-digests.env
    run bash "${SCRIPT}" --digest DEMO_IMAGE_DIGEST --actual "${A}"
    [ "${status}" -eq 2 ]
    [[ "${output}" == *"image-digests.env:1: not a KEY=VALUE line"* ]]
  done
}

@test "comments, blank lines and other keys are accepted; the last line for the key wins" {
  printf '  # comment\n\t\nOTHER_IMAGE_DIGEST=%s\nDEMO_IMAGE_DIGEST=%s\nDEMO_IMAGE_DIGEST=ghcr.io/o/r@%s\n' "${B}" "${B}" "${A}" >image-digests.env
  run bash "${SCRIPT}" --digest DEMO_IMAGE_DIGEST --actual "${A}"
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"OK: DEMO_IMAGE_DIGEST digest matches"* ]]
}

@test "a KEY that is not a variable name is refused before the file is read: exit 2" {
  MARK="${BATS_TEST_TMPDIR}/pwned"
  for key in 'BAD-KEY' '1KEY' 'x[$(touch '"${MARK}"')]' ''; do
    run bash "${SCRIPT}" --digest "${key}" --actual "${A}"
    [ "${status}" -eq 2 ]
  done
  run bash "${SCRIPT}" --digest 'BAD-KEY' --actual "${A}"
  [[ "${output}" == *"--digest must be a variable name"* ]]
  [ ! -e "${MARK}" ]
}

@test "a last line with no trailing newline is still read" {
  printf 'DEMO_IMAGE_DIGEST=%s' "${A}" >image-digests.env
  run bash "${SCRIPT}" --digest DEMO_IMAGE_DIGEST --actual "${A}"
  [ "${status}" -eq 0 ]
}

@test "a CRLF file is refused at its first line, naming the line ending as the fix" {
  printf 'DEMO_IMAGE_DIGEST=%s\r\n' "${A}" >image-digests.env
  run bash "${SCRIPT}" --digest DEMO_IMAGE_DIGEST --actual "${A}"
  [ "${status}" -eq 2 ]
  [[ "${output}" == *"image-digests.env:1: not a KEY=VALUE line"*"(CRLF): convert the file to LF line endings"* ]]
}
