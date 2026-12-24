#!/usr/bin/env bats
# -----------------------------------------------------------------------------
# hadolint-script.bats — scripts/ci/hadolint.sh in a throwaway git repo against a stub hadolint: which tracked
# files it lints, their order, the empty case and the verdict.
# -----------------------------------------------------------------------------

# shellcheck disable=SC2016 # stub bodies are single-quoted on purpose
bats_require_minimum_version 1.5.0

load lib/stubs

setup() {
  REPO_ROOT="$(cd "${BATS_TEST_DIRNAME}/../.." && pwd)"
  # A copy without .tools: the pinned hadolint would win over the stand-in.
  mkdir -p "${BATS_TEST_TMPDIR}/root/scripts/ci" "${BATS_TEST_TMPDIR}/root/scripts/lib"
  cp "${REPO_ROOT}/scripts/ci/hadolint.sh" "${BATS_TEST_TMPDIR}/root/scripts/ci/"
  cp "${REPO_ROOT}/scripts/lib/common.sh" "${BATS_TEST_TMPDIR}/root/scripts/lib/"
  SCRIPT="${BATS_TEST_TMPDIR}/root/scripts/ci/hadolint.sh"
  stubs_init
  stub hadolint 'exit "${STUB_HADOLINT_RC:-0}"'
  export GIT_CEILING_DIRECTORIES="${BATS_TEST_TMPDIR}"
  R="${BATS_TEST_TMPDIR}/repo"
  mkdir -p "${R}"
  git -C "${R}" init -q
  cd "${R}" || return 1
}

track() {
  mkdir -p "$(dirname "$1")"
  echo "FROM scratch" >"$1"
  git add "$1"
}

@test "no tracked Dockerfile fails with exit 1 and no hadolint call" {
  run bash "${SCRIPT}"
  [ "${status}" -eq 1 ]
  [ "${output}" = "hadolint: no tracked Dockerfiles" ]
  [ ! -s "${STUB_LOG}" ]
}

@test "every tracked Dockerfile form is linted once, in C order" {
  track Dockerfile.frontend
  track Dockerfile
  track sub/dir/Dockerfile.dev
  track tools/app.Dockerfile
  track Aardvark/Dockerfile
  run bash "${SCRIPT}"
  [ "${status}" -eq 0 ]
  [ "${lines[0]}" = "hadolint: 5 Dockerfile(s)" ]
  [ "$(stub_calls)" = "hadolint Aardvark/Dockerfile Dockerfile Dockerfile.frontend sub/dir/Dockerfile.dev tools/app.Dockerfile" ]
}

@test "an untracked Dockerfile is not linted, and neither is a tracked docs file named Dockerfile-*.md or Dockerfile.md" {
  track Dockerfile
  echo "FROM scratch" >Dockerfile.untracked
  track docs/Dockerfile-notes.md
  track Dockerfile.md
  run bash "${SCRIPT}"
  [ "${status}" -eq 0 ]
  [ "$(stub_calls)" = "hadolint Dockerfile" ]
}

@test "the exit status of hadolint is the gate's verdict" {
  track Dockerfile
  STUB_HADOLINT_RC=3 run bash "${SCRIPT}"
  [ "${status}" -eq 3 ]
}

@test "a name with a non-ASCII letter or a blank reaches hadolint as it is" {
  track "Dockerfile.é"
  track "my dir/Dockerfile"
  run bash "${SCRIPT}"
  [ "${status}" -eq 0 ]
  [ "${lines[0]}" = "hadolint: 2 Dockerfile(s)" ]
  [ "$(stub_calls)" = "hadolint Dockerfile.é my dir/Dockerfile" ]
}

@test "a name with a newline is one argument" {
  track $'odd\nname/Dockerfile'
  stub hadolint 'printf "<%s>" "$@" > "$STUB_LOG.args"'
  run bash "${SCRIPT}"
  [ "${status}" -eq 0 ]
  [ "$(cat "${STUB_LOG}.args")" = $'<odd\nname/Dockerfile>' ]
}

@test "a failing git is its own message, not 'no tracked Dockerfiles'" {
  mkdir "${BATS_TEST_TMPDIR}/plain"
  cd "${BATS_TEST_TMPDIR}/plain"
  run --separate-stderr bash "${SCRIPT}"
  [ "${status}" -eq 1 ]
  [[ "${stderr}" == *"git ls-files failed"* ]]
  [[ "${stderr}" != *"no tracked Dockerfiles"* ]]
  [ ! -s "${STUB_LOG}" ]
}

@test "a missing hadolint is exit 127 and names the tool" {
  track Dockerfile
  mkdir -p "${BATS_TEST_TMPDIR}/tools"
  for t in bash env git sed dirname cat awk grep mktemp rm id date sort head tail tr; do
    [ ! -e "/usr/bin/${t}" ] || ln -sf "/usr/bin/${t}" "${BATS_TEST_TMPDIR}/tools/${t}"
  done
  PATH="${BATS_TEST_TMPDIR}/tools" run -127 bash "${SCRIPT}"
  [[ "${output}" == *"missing tool"*"hadolint"* ]]
}

@test "Containerfile, Containerfile.* and a lower-case .dockerfile are read; a name that only contains Dockerfile is not" {
  track Dockerfile
  track Containerfile
  track sub/Containerfile.prod
  track api.dockerfile
  track docker/backend.Dockerfile.j2
  track docs/my-Dockerfile
  track Containerfile-notes.md
  run bash "${SCRIPT}"
  [ "${status}" -eq 0 ]
  [ "$(stub_calls)" = "hadolint Containerfile Dockerfile api.dockerfile sub/Containerfile.prod" ]
}

@test "the header says which names count and which do not" {
  head -12 "${SCRIPT}" | grep -q 'Dockerfile\*'
  head -12 "${SCRIPT}" | grep -q '\*\.Dockerfile'
  head -12 "${SCRIPT}" | grep -q 'Containerfile\*'
  head -12 "${SCRIPT}" | grep -q '\*\.dockerfile'
}

@test "an argument is a usage error (2) with the usage; --help prints the usage and exits 0" {
  track Dockerfile
  run --separate-stderr bash "${SCRIPT}" --bogus
  [ "${status}" -eq 2 ]
  [[ "${stderr}" == *"Usage:"* ]]
  [ ! -s "${STUB_LOG}" ]
  run bash "${SCRIPT}" --help
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"Usage:"* ]]
}

@test "the script uses the library: no trap of its own and no process substitution feeding mapfile" {
  grep -q 'lib/common.sh' "${SCRIPT}"
  grep -q 'need_tool' "${SCRIPT}"
  [ "$(grep -E '^[[:space:]]*trap ' "${SCRIPT}" | grep -vc ' ERR$')" -eq 0 ]
  run grep -E 'mapfile .*< <\(' "${SCRIPT}"
  [ "${status}" -eq 1 ]
}

@test "documents next to a real Containerfile are not linted, and a folder name with a space is" {
  track "my app/Containerfile"
  track docs/Containerfile.md
  track docs/Dockerfile.txt
  run bash "${SCRIPT}"
  [ "${status}" -eq 0 ]
  [ "$(stub_calls)" = "hadolint my app/Containerfile" ]
}
