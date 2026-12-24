#!/usr/bin/env bats
# The image chain (build, base images, image checks, findings, chart push) run from any folder: the project is
# PROJECT_ROOT (default: the current folder), and what its pull request controls never leads outside it.

# shellcheck disable=SC2016 # stub bodies are single-quoted on purpose
bats_require_minimum_version 1.5.0

load lib/stubs

setup() {
  REPO_ROOT="$(cd "${BATS_TEST_DIRNAME}/../.." && pwd)"
  stubs_init
  P="${BATS_TEST_TMPDIR}/my project"
  mkdir -p "${P}/.github" "${BATS_TEST_TMPDIR}/elsewhere"
  cd "${BATS_TEST_TMPDIR}/elsewhere" || return 1
  export PROJECT_ROOT="${P}" GIT_CEILING_DIRECTORIES="${BATS_TEST_TMPDIR}"
  unset HEALTHCHECK_EXEMPT_IDS IMAGE_CHECKS_MANIFEST PLATFORM
  D="sha256:$(printf 'a%.0s' {1..64})"
}

verify() { run bash "${REPO_ROOT}/infra/security/local/verify-base-images.sh"; }

build() { run bash "${REPO_ROOT}/scripts/ci/build-image.sh" "$@"; }

build_env() {
  export SOURCE_URL=https://example.org/o/r VCS_BRANCH=main
  git -C "${P}" init -q
  GIT_AUTHOR_NAME=t GIT_AUTHOR_EMAIL=t@example.org GIT_COMMITTER_NAME=t GIT_COMMITTER_EMAIL=t@example.org \
    git -C "${P}" commit -q --allow-empty -m init
  VCS_REF="$(git -C "${P}" rev-parse HEAD)"
  export VCS_REF
  echo "FROM scratch" >"${P}/Dockerfile"
  git -C "${P}" add Dockerfile
  stub docker 'pwd >>"$STUB_LOG"'
}

@test "a PROJECT_ROOT that is no folder is exit 2 and says so, for every script" {
  export PROJECT_ROOT="${BATS_TEST_TMPDIR}/none"
  for s in "infra/security/local/verify-base-images.sh" "scripts/ci/build-image.sh {} t" \
    "scripts/ci/image-checks.sh a ref:t" "scripts/ci/grype-findings.sh r c t" \
    "scripts/release/push-chart.sh p.tgz oci://example.org/charts"; do
    read -r -a words <<<"${s}"
    run bash "${REPO_ROOT}/${words[0]}" "${words[@]:1}"
    [ "${status}" -eq 2 ]
    [[ "${output}" == *"PROJECT_ROOT is not a folder"* ]]
  done
  [ ! -s "${STUB_LOG}" ]
}

@test "verify-base-images reads the tracked Dockerfiles of the project: a pinned one passes, a tag fails" {
  git -C "${P}" init -q
  printf 'FROM gcr.io/distroless/static-debian13@%s\n' "${D}" >"${P}/Dockerfile"
  git -C "${P}" add Dockerfile
  stub cosign
  COSIGN="${STUB_BIN}/cosign" verify
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"1 verified"* ]]
  echo "FROM debian:13" >"${P}/Dockerfile"
  COSIGN="${STUB_BIN}/cosign" verify
  [ "${status}" -eq 1 ]
}

@test "verify-base-images fails a tracked Dockerfile that is a link leading out of the project" {
  git -C "${P}" init -q
  echo "FROM scratch" >"${BATS_TEST_TMPDIR}/outside"
  ln -s ../outside "${P}/Dockerfile"
  git -C "${P}" add Dockerfile
  verify
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"leads out of the project"* ]]
}

@test "verify-base-images fails a file name with a control character, and keeps it off the log's line starts" {
  git -C "${P}" init -q
  echo "FROM scratch" >"${P}/Dockerfile."$'x\n::error::forged'
  git -C "${P}" add .
  verify
  [ "${status}" -eq 1 ]
  [[ "${output}" != *$'\n::error::forged'* ]]
}

@test "build-image builds in the project folder" {
  build_env
  build '{"dockerfile":"Dockerfile","context":"."}' img:t
  [ "${status}" -eq 0 ]
  grep -qx "${P}" "${STUB_LOG}"
}

@test "build-image refuses a path out of the project, a frontend argument and a tag that is no reference" {
  build_env
  ln -s .. "${P}/out"
  for entry in '{"dockerfile":"../Dockerfile","context":"."}' '{"dockerfile":"Dockerfile","context":"out"}' \
    '{"dockerfile":"out/Dockerfile","context":"."}' '{"dockerfile":"Dockerfile","context":"https://example.org/x.git"}' \
    '{"dockerfile":"Dockerfile","context":".","build_args":{"BUILDKIT_SYNTAX":"evil/x"}}' \
    '{"dockerfile":"Dockerfile","context":".","build_args":{"A":"1\nB=2"}}'; do
    build "${entry}" img:t
    [ "${status}" -ne 0 ] || {
      echo "accepted: ${entry}"; return 1
    }
  done
  build '{"dockerfile":"Dockerfile","context":"."}' '--push'
  [ "${status}" -eq 2 ]
  run ! stub_called "docker buildx"
}

# manifest EXTRA: the project's manifest with one image and EXTRA lines of it.
manifest() {
  git -C "${P}" init -q
  echo "FROM scratch" >"${P}/Dockerfile"
  git -C "${P}" add Dockerfile
  printf '%s\n' 'runners: {linux/amd64: ubuntu-24.04}' 'images:' '  - id: a' '    repository: r' \
    '    dockerfile: Dockerfile' "$@" >"${P}/.github/container-images.yml"
}

checks() { run bash "${REPO_ROOT}/scripts/ci/image-checks.sh" a ref:t; }

@test "image-checks reads the project's manifest, and a run argument outside the allowed ones runs nothing" {
  stub docker 'exit 1'
  manifest '    distroless: false'
  checks
  [[ "${output}" == *"image-checks: a (ref:t)"* ]]
  : >"${STUB_LOG}"
  for bad in '["evil/image"]' '["-dv/:/host"]' '["--read-only\n--privileged"]'; do
    manifest "    run_args: ${bad}"
    checks
    [ "${status}" -eq 1 ]
    [[ "${output}" == *"run_args"* ]]
  done
  [ ! -s "${STUB_LOG}" ]
}

@test "image-checks fails a missing, empty or linked-out manifest" {
  checks
  [ "${status}" -eq 1 ]
  : >"${P}/.github/container-images.yml"
  checks
  [ "${status}" -eq 1 ]
  manifest
  mv "${P}/.github/container-images.yml" "${BATS_TEST_TMPDIR}/outside.yml"
  ln -s "${BATS_TEST_TMPDIR}/outside.yml" "${P}/.github/container-images.yml"
  checks
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"leads out"* ]]
  [ ! -s "${STUB_LOG}" ]
}

@test "grype-findings reads its report and config from the project" {
  echo '{"matches": []}' >"${P}/r.json"
  echo 'fail-on: high' >"${P}/grype.yaml"
  run bash "${REPO_ROOT}/scripts/ci/grype-findings.sh" r.json grype.yaml a
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"- total: 0"* ]]
}

@test "push-chart takes no credentials and no option as an argument, and does not print a refused one" {
  stub helm
  run bash "${REPO_ROOT}/scripts/release/push-chart.sh" c.tgz 'oci://user:pw-xyzzy@example.org/charts'
  [ "${status}" -eq 2 ]
  [[ "${output}" != *"pw-xyzzy"* ]]
  run bash "${REPO_ROOT}/scripts/release/push-chart.sh" --plain-http oci://example.org/charts
  [ "${status}" -eq 2 ]
  [ ! -s "${STUB_LOG}" ]
}
