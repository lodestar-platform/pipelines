#!/usr/bin/env bats
# -----------------------------------------------------------------------------
# release-image.bats — scripts/ci/release-image.sh (the registry steps) and scripts/ci/gate-run.sh (a check by its
# gate's mode). `docker` is a stub, `sleep` returns at once.
# -----------------------------------------------------------------------------

# shellcheck disable=SC2016 # stub bodies are single-quoted on purpose
bats_require_minimum_version 1.5.0

ONE="sha256:1111111111111111111111111111111111111111111111111111111111111111"
TWO="sha256:2222222222222222222222222222222222222222222222222222222222222222"
INDEX="sha256:3333333333333333333333333333333333333333333333333333333333333333"
REPO=ghcr.io/acme/shop/backend

setup() {
  load lib/stubs
  stubs_init
  stub_nosleep
  REPO_ROOT="$(cd "${BATS_TEST_DIRNAME}/../.." && pwd)"
  SCRIPT="${REPO_ROOT}/scripts/ci/release-image.sh"
  GATE="${REPO_ROOT}/scripts/ci/gate-run.sh"
  export GITHUB_OUTPUT="${BATS_TEST_TMPDIR}/output"
  : >"${GITHUB_OUTPUT}"
  export STUB_ANSWER="${INDEX}"
  stub docker 'case "$3" in inspect) echo "${STUB_ANSWER}" ;; create) exit "${STUB_CREATE:-0}" ;; esac'
}

release() { run --separate-stderr bash "${SCRIPT}" "$@"; }

@test "pushed: the registry answers with the pushed digest" {
  release pushed "${REPO}" "${INDEX}"
  [ "${status}" -eq 0 ]
  stub_called "docker buildx imagetools inspect ${REPO}@${INDEX}"
}

@test "pushed: another digest in the registry is refused" {
  release pushed "${REPO}" "${ONE}"
  [ "${status}" -eq 1 ]
  [[ "${stderr}" == *"digest mismatch"* ]]
}

@test "index: the platforms under the immutable tag, never latest, and the index digest is printed" {
  release index "${REPO}" 1.0.0-main-abc1234 "${ONE}" "${TWO}"
  [ "${status}" -eq 0 ]
  [ "${output}" = "${INDEX}" ]
  stub_called "imagetools create --tag ${REPO}:1.0.0-main-abc1234 ${REPO}@${ONE} ${REPO}@${TWO}"
  run ! grep -q ':latest' "${STUB_LOG}"
}

@test "index: latest is no immutable tag, and a short digest is refused before docker is called" {
  release index "${REPO}" latest "${ONE}"
  [ "${status}" -eq 2 ]
  release index "${REPO}" 1.0.0 sha256:12
  [ "${status}" -eq 2 ]
  run ! grep -q imagetools "${STUB_LOG}"
}

@test "index: a create that keeps failing is tried three times and fails" {
  export STUB_CREATE=1
  release index "${REPO}" 1.0.0 "${ONE}"
  [ "${status}" -eq 1 ]
  [ "$(grep -c 'imagetools create' "${STUB_LOG}")" -eq 3 ]
}

@test "latest: moves to the digest and reads it back" {
  release latest "${REPO}" "${INDEX}"
  [ "${status}" -eq 0 ]
  stub_called "imagetools create --tag ${REPO}:latest ${REPO}@${INDEX}"
  stub_called "imagetools inspect ${REPO}:latest"
}

@test "latest: a tag that stays elsewhere is an error" {
  release latest "${REPO}" "${ONE}"
  [ "${status}" -eq 1 ]
}

@test "a repository outside ghcr.io or an unknown command is misuse" {
  release latest docker.io/acme/x "${ONE}"
  [ "${status}" -eq 2 ]
  release delete "${REPO}" "${ONE}"
  [ "${status}" -eq 2 ]
}

@test "gate-run: a passing check writes nothing" {
  run bash "${GATE}" required true
  [ "${status}" -eq 0 ]
  [ ! -s "${GITHUB_OUTPUT}" ]
}

@test "gate-run: a required failure keeps its status and is noted" {
  run bash "${GATE}" required bash -c 'exit 3'
  [ "${status}" -eq 3 ]
  [ "$(cat "${GITHUB_OUTPUT}")" = "failed=true" ]
}

@test "gate-run: an advisory failure goes on, is noted, and leaves the command's output alone" {
  run --separate-stderr bash "${GATE}" advisory bash -c 'echo report; exit 1'
  [ "${status}" -eq 0 ]
  [ "${output}" = report ]
  [ "$(cat "${GITHUB_OUTPUT}")" = "failed=true" ]
}

@test "gate-run: an unknown mode is misuse and runs nothing" {
  run bash "${GATE}" off bash -c 'echo ran'
  [ "${status}" -eq 2 ]
  [[ "${output}" != *ran* ]]
}
