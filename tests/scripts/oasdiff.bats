#!/usr/bin/env bats
# -----------------------------------------------------------------------------
# oasdiff.bats — scripts/ci/oasdiff.sh: a breaking change fails without the label and passes with it, a
# compatible change passes, a push skips, a spec that does not load fails whatever the label says, and the
# pull-request path reads the base snapshot from the first parent of the merge commit. A check that checked nothing
# fails: a snapshot path found nowhere, a base tree that cannot be read, an empty or wrong spec, a wrong argument count.
# Needs the pinned oasdiff (make tools).
# -----------------------------------------------------------------------------

bats_require_minimum_version 1.5.0

setup() {
  REPO_ROOT="$(cd "${BATS_TEST_DIRNAME}/../.." && pwd)"
  SCRIPT="${REPO_ROOT}/scripts/ci/oasdiff.sh"
  FIX="${BATS_TEST_DIRNAME}/fixtures"
  unset BREAKING_CHANGE_LABEL EVENT_NAME GITHUB_STEP_SUMMARY
}

@test "a removed endpoint fails without the label" {
  run bash "${SCRIPT}" "${FIX}/openapi-base.json" "${FIX}/openapi-breaking.json"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"api-path-removed-without-deprecation"* ]]
  [[ "${output}" == *"breaking-change label"* ]]
}

@test "a removed endpoint passes with the breaking-change label" {
  BREAKING_CHANGE_LABEL=true run bash "${SCRIPT}" "${FIX}/openapi-base.json" "${FIX}/openapi-breaking.json"
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"api-path-removed-without-deprecation"* ]]
}

@test "any other label value does not allow the change" {
  BREAKING_CHANGE_LABEL=false run bash "${SCRIPT}" "${FIX}/openapi-base.json" "${FIX}/openapi-breaking.json"
  [ "${status}" -eq 1 ]
}

@test "an added endpoint passes" {
  run bash "${SCRIPT}" "${FIX}/openapi-base.json" "${FIX}/openapi-compatible.json"
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"no breaking change"* ]]
}

@test "a push skips with a summary line" {
  EVENT_NAME=push run bash "${SCRIPT}"
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"skipped"* ]]
}

@test "a spec that does not load fails, label or not" {
  echo '{bad' >"${BATS_TEST_TMPDIR}/bad.json"
  run bash "${SCRIPT}" "${FIX}/openapi-base.json" "${BATS_TEST_TMPDIR}/bad.json"
  [ "${status}" -ne 0 ]
  BREAKING_CHANGE_LABEL=true run bash "${SCRIPT}" "${FIX}/openapi-base.json" "${BATS_TEST_TMPDIR}/bad.json"
  [ "${status}" -ne 0 ]
  [[ "${output}" == *"label does not apply"* ]]
}

# The pull-request path: HEAD is a merge commit whose first parent is the base (what actions/checkout tests).
# merge_with SNAPSHOT: branch `base` holds the base snapshot, branch `pr` holds SNAPSHOT, HEAD merges pr into base.
merge_with() {
  R="${BATS_TEST_TMPDIR}/repo"
  mkdir -p "${R}/frontend-nextjs/lib/api"
  git -C "${R}" init -q -b base
  git -C "${R}" config user.email t@example.invalid
  git -C "${R}" config user.name t
  if [ -z "${NO_BASE_SNAPSHOT:-}" ]; then cp "${FIX}/openapi-base.json" "${R}/frontend-nextjs/lib/api/openapi.json"; fi
  git -C "${R}" add -A
  git -C "${R}" commit -q -m base --allow-empty
  git -C "${R}" checkout -q -b pr
  cp "$1" "${R}/frontend-nextjs/lib/api/openapi.json"
  git -C "${R}" add -A
  git -C "${R}" commit -q -m change --allow-empty
  git -C "${R}" checkout -q base
  echo other >"${R}/other.txt" # the base moves on, so the merge is a real merge commit
  git -C "${R}" add other.txt
  git -C "${R}" commit -q -m "base moves"
  git -C "${R}" merge -q --no-ff -m merge pr
}

@test "pull request: a breaking change against the first parent fails, and passes with the label" {
  merge_with "${FIX}/openapi-breaking.json"
  PROJECT_ROOT="${R}" PATH="${REPO_ROOT}/.tools/bin:${PATH}" run bash "${SCRIPT}"
  [ "${status}" -eq 1 ]
  PROJECT_ROOT="${R}" PATH="${REPO_ROOT}/.tools/bin:${PATH}" BREAKING_CHANGE_LABEL=true run bash "${SCRIPT}"
  [ "${status}" -eq 0 ]
}

@test "pull request: a compatible change passes" {
  merge_with "${FIX}/openapi-compatible.json"
  PROJECT_ROOT="${R}" PATH="${REPO_ROOT}/.tools/bin:${PATH}" run bash "${SCRIPT}"
  [ "${status}" -eq 0 ]
}

@test "pull request: a base that moved on is not read as a removal (the base is the first parent)" {
  merge_with "${FIX}/openapi-base.json" # the pull request changes nothing in the snapshot
  PROJECT_ROOT="${R}" PATH="${REPO_ROOT}/.tools/bin:${PATH}" run bash "${SCRIPT}"
  [ "${status}" -eq 0 ]
}

@test "pull request: HEAD that is not a merge commit fails with a clear message" {
  merge_with "${FIX}/openapi-base.json"
  git -C "${R}" checkout -q --detach HEAD^1
  PROJECT_ROOT="${R}" PATH="${REPO_ROOT}/.tools/bin:${PATH}" run bash "${SCRIPT}"
  [ "${status}" -eq 2 ]
  [[ "${output}" == *"not a merge commit"* ]]
}

@test "pull request: no base snapshot yet skips" {
  NO_BASE_SNAPSHOT=1 merge_with "${FIX}/openapi-base.json"
  PROJECT_ROOT="${R}" PATH="${REPO_ROOT}/.tools/bin:${PATH}" run bash "${SCRIPT}"
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"has no frontend-nextjs/lib/api/openapi.json yet"* ]]
}

# ---- a check that checked nothing fails ----

@test "-h and --help print the usage and exit 0" {
  run bash "${SCRIPT}" -h
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"Usage: oasdiff.sh"* ]]
  run bash "${SCRIPT}" --help
  [ "${status}" -eq 0 ]
}

@test "one argument or three arguments is misuse, exit 2" {
  run bash "${SCRIPT}" "${FIX}/openapi-base.json"
  [ "${status}" -eq 2 ]
  [[ "${output}" == *"takes no argument or two"* ]]
  run bash "${SCRIPT}" "${FIX}/openapi-base.json" "${FIX}/openapi-base.json" "${FIX}/openapi-base.json"
  [ "${status}" -eq 2 ]
  [[ "${output}" == *"takes no argument or two"* ]]
}

@test "pull request: a snapshot path that exists in neither commit fails and names the path" {
  merge_with "${FIX}/openapi-base.json"
  OPENAPI_SNAPSHOT=frontend-nextjs/lib/api/typo.json PROJECT_ROOT="${R}" PATH="${REPO_ROOT}/.tools/bin:${PATH}" run bash "${SCRIPT}"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"frontend-nextjs/lib/api/typo.json"* ]]
}

@test "pull request: a base tree that cannot be read fails with git's message" {
  merge_with "${FIX}/openapi-base.json"
  obj="$(git -C "${R}" rev-parse 'HEAD^1^{tree}')"
  [ -f "${R}/.git/objects/${obj:0:2}/${obj:2}" ]
  rm "${R}/.git/objects/${obj:0:2}/${obj:2}"
  PROJECT_ROOT="${R}" PATH="${REPO_ROOT}/.tools/bin:${PATH}" run bash "${SCRIPT}"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"fatal:"* ]]
  [[ "${output}" != *"skipped"* ]]
}

@test "pull request: no temporary file is left behind" {
  merge_with "${FIX}/openapi-compatible.json"
  mkdir "${BATS_TEST_TMPDIR}/tmp"
  TMPDIR="${BATS_TEST_TMPDIR}/tmp" PROJECT_ROOT="${R}" PATH="${REPO_ROOT}/.tools/bin:${PATH}" run bash "${SCRIPT}"
  [ "${status}" -eq 0 ]
  [ -z "$(ls -A "${BATS_TEST_TMPDIR}/tmp")" ]
}

@test "an empty base is exit 1 and names the base, with or without the label" {
  echo '{}' >"${BATS_TEST_TMPDIR}/empty.json"
  run bash "${SCRIPT}" "${BATS_TEST_TMPDIR}/empty.json" "${FIX}/openapi-base.json"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"base"* ]]
  BREAKING_CHANGE_LABEL=true run bash "${SCRIPT}" "${BATS_TEST_TMPDIR}/empty.json" "${FIX}/openapi-base.json"
  [ "${status}" -eq 1 ]
}

@test "an empty revision is exit 1 and names the revision, also with the label" {
  echo '{}' >"${BATS_TEST_TMPDIR}/empty.json"
  BREAKING_CHANGE_LABEL=true run bash "${SCRIPT}" "${FIX}/openapi-base.json" "${BATS_TEST_TMPDIR}/empty.json"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"revision"* ]]
}

@test "a spec without paths, without an openapi string, or that is not an object is exit 1" {
  echo '{"openapi":"3.0.3","info":{"title":"x","version":"1"},"paths":{}}' >"${BATS_TEST_TMPDIR}/nopaths.json"
  echo '{"swagger":"2.0","paths":{"/a":{}}}' >"${BATS_TEST_TMPDIR}/noversion.json"
  echo '[]' >"${BATS_TEST_TMPDIR}/list.json"
  : >"${BATS_TEST_TMPDIR}/blank.json"
  for f in nopaths noversion list blank; do
    BREAKING_CHANGE_LABEL=true run bash "${SCRIPT}" "${FIX}/openapi-base.json" "${BATS_TEST_TMPDIR}/${f}.json"
    [ "${status}" -eq 1 ]
    run bash "${SCRIPT}" "${BATS_TEST_TMPDIR}/${f}.json" "${FIX}/openapi-base.json"
    [ "${status}" -eq 1 ]
  done
}

@test "a spec file that does not exist is exit 1" {
  run bash "${SCRIPT}" "${FIX}/openapi-base.json" "${BATS_TEST_TMPDIR}/none.json"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"none.json"* ]]
}

@test "a missing oasdiff is exit 127" {
  mkdir -p "${BATS_TEST_TMPDIR}/root/scripts/ci" "${BATS_TEST_TMPDIR}/root/scripts/lib" "${BATS_TEST_TMPDIR}/bin"
  cp "${SCRIPT}" "${BATS_TEST_TMPDIR}/root/scripts/ci/oasdiff.sh"
  cp "${REPO_ROOT}/scripts/lib/common.sh" "${BATS_TEST_TMPDIR}/root/scripts/lib/common.sh"
  for t in bash dirname date jq git cat rm mkdir mktemp; do ln -s "$(command -v "${t}")" "${BATS_TEST_TMPDIR}/bin/${t}"; done
  PATH="${BATS_TEST_TMPDIR}/bin" run -127 bash "${BATS_TEST_TMPDIR}/root/scripts/ci/oasdiff.sh" "${FIX}/openapi-base.json" "${FIX}/openapi-base.json"
  [[ "${output}" == *"missing tool(s): oasdiff; run make tools"* ]]
}

@test "pull request: a snapshot path with a leading ./ still finds the breaking change" {
  merge_with "${FIX}/openapi-breaking.json"
  OPENAPI_SNAPSHOT=./frontend-nextjs/lib/api/openapi.json PROJECT_ROOT="${R}" PATH="${REPO_ROOT}/.tools/bin:${PATH}" run bash "${SCRIPT}"
  [ "${status}" -eq 1 ]
  [[ "${output}" != *"skipped"* ]]
}

# ---- the base's file may lie elsewhere (a caller's setting that the pull request changed) ----

run_pr() { PROJECT_ROOT="${R}" PATH="${REPO_ROOT}/.tools/bin:${PATH}" run bash "${SCRIPT}"; }

@test "pull request: a moved snapshot is compared with the file at the base's path" {
  merge_with "${FIX}/openapi-base.json"
  git -C "${R}" mv frontend-nextjs/lib/api/openapi.json api.json
  cp "${FIX}/openapi-breaking.json" "${R}/api.json"
  git -C "${R}" add -A
  git -C "${R}" commit -q --amend --no-edit
  export OPENAPI_SNAPSHOT=api.json OPENAPI_BASE_SNAPSHOT=frontend-nextjs/lib/api/openapi.json
  run_pr
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"api-path-removed-without-deprecation"* ]]
}

@test "pull request: no file at the base's path is a new API, and it is said as a warning" {
  NO_BASE_SNAPSHOT=1 merge_with "${FIX}/openapi-base.json"
  run_pr
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"::warning"*"new API"* ]]
}

@test "pull request: the snapshot deleted while the base holds it fails, label or not" {
  merge_with "${FIX}/openapi-base.json"
  git -C "${R}" rm -q frontend-nextjs/lib/api/openapi.json
  git -C "${R}" commit -q --amend --no-edit
  BREAKING_CHANGE_LABEL=true run_pr
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"does not exist"* ]]
}

@test "a configuration file of the project cannot hide a breaking change" {
  cd "${BATS_TEST_TMPDIR}"
  for name in .oasdiff.yaml oasdiff.yaml; do
    printf 'exclude-elements: [endpoints]\nmatch-path: ^/nothing$\n' >"${name}"
    run bash "${SCRIPT}" "${FIX}/openapi-base.json" "${FIX}/openapi-breaking.json"
    [ "${status}" -eq 1 ]
    rm "${name}"
  done
}
