#!/usr/bin/env bats
# The gates of scripts/ci/ run from any folder: the project is PROJECT_ROOT (default: the current folder), their own
# library and reader are found beside them. Each gate here gets a project outside this repository and is run from a
# third folder, with a passing and a failing input.

# shellcheck disable=SC2016 # stub bodies are single-quoted on purpose
bats_require_minimum_version 1.5.0

load lib/stubs

setup() {
  REPO_ROOT="$(cd "${BATS_TEST_DIRNAME}/../.." && pwd)"
  CI_DIR="${REPO_ROOT}/scripts/ci"
  P="${BATS_TEST_TMPDIR}/my project"
  mkdir -p "${P}" "${BATS_TEST_TMPDIR}/elsewhere"
  cd "${BATS_TEST_TMPDIR}/elsewhere" || return 1
  export PROJECT_ROOT="${P}" GIT_CEILING_DIRECTORIES="${BATS_TEST_TMPDIR}"
  unset EVENT_NAME BREAKING_CHANGE_LABEL OPENAPI_SNAPSHOT GITHUB_STEP_SUMMARY
}

GATES="hadolint squawk oasdiff check-secrets lighthouse-assert lighthouse-collect rules-test kubeconform"

# copied_root: run the gates from a copy that has its own .tools, empty until a test fills it, so a stand-in is not
# hidden by the pinned tool.
copied_root() {
  COPY="${BATS_TEST_TMPDIR}/root"
  mkdir -p "${COPY}/scripts"
  cp -R "${REPO_ROOT}/scripts/ci" "${REPO_ROOT}/scripts/lib" "${COPY}/scripts/"
  CI_DIR="${COPY}/scripts/ci"
}

# tool FILE WORD: a stand-in that prints WORD.
tool() {
  mkdir -p "$(dirname "$1")"
  printf '%s\n' '#!/usr/bin/env bash' "echo $2" >"$1"
  chmod +x "$1"
}

@test "a PROJECT_ROOT that is no folder is exit 2 and says so, for every gate" {
  for g in ${GATES}; do
    PROJECT_ROOT="${BATS_TEST_TMPDIR}/nope" run bash "${CI_DIR}/${g}.sh"
    [ "${status}" -eq 2 ]
    [[ "${output}" == *"PROJECT_ROOT is not a folder: ${BATS_TEST_TMPDIR}/nope"* ]]
  done
}

@test "hadolint: lints the project's Dockerfiles, with its verdict" {
  copied_root
  stubs_init
  stub hadolint 'grep -q latest "$@" && exit 1; exit 0'
  git -C "${P}" init -q
  echo "FROM scratch" >"${P}/Dockerfile"
  git -C "${P}" add Dockerfile
  run bash "${CI_DIR}/hadolint.sh"
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"hadolint: 1 Dockerfile(s)"* ]]
  echo "FROM debian:latest" >"${P}/Dockerfile"
  run bash "${CI_DIR}/hadolint.sh"
  [ "${status}" -eq 1 ]
}

@test "hadolint: a project with no tracked Dockerfile fails" {
  copied_root
  stubs_init
  stub hadolint
  git -C "${P}" init -q
  run bash "${CI_DIR}/hadolint.sh"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"no tracked Dockerfiles"* ]]
}

@test "hadolint: the pinned tool wins over the project's and the PATH's" {
  copied_root
  git -C "${P}" init -q
  echo "FROM scratch" >"${P}/Dockerfile"
  git -C "${P}" add Dockerfile
  tool "${COPY}/.tools/bin/hadolint" pinned-hadolint
  tool "${P}/.venv/bin/hadolint" other-hadolint
  PATH="${P}/.venv/bin:${PATH}" run bash "${CI_DIR}/hadolint.sh"
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"pinned-hadolint"* ]]
  [[ "${output}" != *"other-hadolint"* ]]
}

@test "squawk: the pinned tool wins over the project's venv and the PATH's" {
  copied_root
  echo 'pg_version = "16"' >"${P}/.squawk.toml"
  tool "${COPY}/.tools/bin/squawk" pinned-squawk
  tool "${P}/.venv/bin/squawk" other-squawk
  PATH="${P}/.venv/bin:${PATH}" run bash "${CI_DIR}/squawk.sh" "${BATS_TEST_DIRNAME}/fixtures/squawk-clean.sql"
  [ "${status}" -eq 0 ]
  [ "${output}" = "pinned-squawk" ]
}

@test "check-secrets: reads the secrets of the project, not of the current folder" {
  printf 'kind: Secret\nstringData:\n  PASSWORD: REPLACE_WITH_X\n' >"${P}/secret.yaml"
  printf 'kind: Secret\nstringData:\n  PASSWORD: realvalue1\n' >secret.yaml
  run bash "${CI_DIR}/check-secrets.sh"
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"All secret templates contain only placeholder values."* ]]
  printf 'kind: Secret\nstringData:\n  PASSWORD: realvalue2\n' >"${P}/secret.yaml"
  run bash "${CI_DIR}/check-secrets.sh"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"./secret.yaml:3: (value hidden)"* ]]
}

@test "check-secrets: a missing python3 is exit 127" {
  stubs_init
  stubs_path_without python3
  run -127 bash "${CI_DIR}/check-secrets.sh"
}

@test "squawk: lints a file with the project's .squawk.toml" {
  echo 'pg_version = "16"' >"${P}/.squawk.toml"
  run bash "${CI_DIR}/squawk.sh" "${BATS_TEST_DIRNAME}/fixtures/squawk-clean.sql"
  [ "${status}" -eq 0 ]
  run bash "${CI_DIR}/squawk.sh" "${BATS_TEST_DIRNAME}/fixtures/squawk-violation.sql"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"require-concurrent-index-creation"* ]]
}

# render_stub: the project's .venv/bin/python is a stand-in that writes both ranges and logs what it got.
render_stub() {
  export STUB_RENDER="${BATS_TEST_TMPDIR}/render.log"
  mkdir -p "${P}/.venv/bin"
  echo 'pg_version = "16"' >"${P}/.squawk.toml"
  cat >"${P}/.venv/bin/python" <<'PY'
#!/usr/bin/env bash
cat >/dev/null
printf '%s|%s\n' "${PWD}" "$3" >"${STUB_RENDER}"
printf '%s\n' 'BEGIN;' "INSERT INTO alembic_version (version_num) VALUES ('a1');" 'COMMIT;' >"$2/legacy.sql"
printf '%s\n' 'BEGIN;' "${STUB_SQL:-CREATE TABLE b (id bigint);}" "UPDATE alembic_version SET version_num='b2';" 'COMMIT;' >"$2/current.sql"
PY
  chmod +x "${P}/.venv/bin/python"
}

@test "squawk: renders in the project with its .venv, and the legacy revision can be named" {
  render_stub
  run bash "${CI_DIR}/squawk.sh"
  [ "${status}" -eq 0 ]
  [ "$(cat "${STUB_RENDER}")" = "${P}|0001" ]
  STUB_SQL="CREATE INDEX i ON b (id);" SQUAWK_LEGACY_REVISION=a1 run bash "${CI_DIR}/squawk.sh"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"require-concurrent-index-creation"* ]]
  [ "$(cat "${STUB_RENDER}")" = "${P}|a1" ]
}

@test "squawk: the legacy range's excluded rule is a setting" {
  copied_root
  render_stub
  printf '%s\n' '#!/usr/bin/env bash' 'echo "$*"' >"${P}/.venv/bin/squawk"
  chmod +x "${P}/.venv/bin/squawk"
  run bash "${CI_DIR}/squawk.sh"
  [[ "${output}" == *"--exclude prefer-text-field "*"legacy.sql"* ]]
  SQUAWK_LEGACY_EXCLUDE=ban-drop-table run bash "${CI_DIR}/squawk.sh"
  [[ "${output}" == *"--exclude ban-drop-table "*"legacy.sql"* ]]
}

@test "squawk: a render that writes no SQL does not pass" {
  render_stub
  printf '%s\n' '#!/usr/bin/env bash' 'cat >/dev/null' >"${P}/.venv/bin/python"
  run bash "${CI_DIR}/squawk.sh"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"no statement on alembic_version"* ]]
}

# merge_commit SNAPSHOT [FOLDER]: HEAD merges a branch that replaces the base snapshot with SNAPSHOT.
merge_commit() {
  local fix="${BATS_TEST_DIRNAME}/fixtures" dir="${P}/${2:-}"
  git -C "${P}" init -q -b base
  git -C "${P}" config user.email t@example.invalid
  git -C "${P}" config user.name t
  mkdir -p "${dir}/api"
  cp "${fix}/openapi-base.json" "${dir}/api/openapi.json"
  git -C "${P}" add -A
  git -C "${P}" commit -q -m base
  git -C "${P}" checkout -q -b pr
  cp "${fix}/$1" "${dir}/api/openapi.json"
  git -C "${P}" add -A
  git -C "${P}" commit -q -m change --allow-empty
  git -C "${P}" checkout -q base
  git -C "${P}" merge -q --no-ff -m merge pr
  export OPENAPI_SNAPSHOT=api/openapi.json
}

@test "oasdiff: compares the project's snapshot; the failure names the guide, which is a setting" {
  merge_commit openapi-breaking.json
  run bash "${CI_DIR}/oasdiff.sh"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"see wiki/api-lifecycle.md"* ]]
  OASDIFF_GUIDE=docs/api.md run bash "${CI_DIR}/oasdiff.sh"
  [[ "${output}" == *"see docs/api.md"* ]]
}

@test "oasdiff: a compatible change passes" {
  merge_commit openapi-compatible.json
  run bash "${CI_DIR}/oasdiff.sh"
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"no breaking change"* ]]
}

@test "oasdiff: a PROJECT_ROOT below the repository root reads its own base snapshot" {
  merge_commit openapi-breaking.json service
  PROJECT_ROOT="${P}/service" run bash "${CI_DIR}/oasdiff.sh"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"api-path-removed-without-deprecation"* ]]
}

# lighthouse PASSED: a report in the project and a pnpm that writes one result.
lighthouse() {
  stubs_init
  mkdir -p "${P}/.lighthouseci"
  echo '{}' >"${P}/.lighthouseci/lhr-1.json"
  stub pnpm "printf '%s' '[{\"passed\":$1}]' >.lighthouseci/assertion-results.json"
  export GITHUB_STEP_SUMMARY="${BATS_TEST_TMPDIR}/summary.md"
}

@test "lighthouse-assert: reads the project's reports; the artifact name is a setting" {
  lighthouse true
  run bash "${CI_DIR}/lighthouse-assert.sh"
  [ "${status}" -eq 0 ]
  grep -q 'all budgets met' "${GITHUB_STEP_SUMMARY}"
  lighthouse false
  run bash "${CI_DIR}/lighthouse-assert.sh"
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"::warning title=Lighthouse (advisory)::"* ]]
  grep -q 'see the lighthouse-reports artifact' "${GITHUB_STEP_SUMMARY}"
  LIGHTHOUSE_REPORTS_ARTIFACT=web-reports run bash "${CI_DIR}/lighthouse-assert.sh"
  grep -q 'see the web-reports artifact' "${GITHUB_STEP_SUMMARY}"
}

@test "lighthouse-assert: a project with no report fails" {
  stubs_init
  run bash "${CI_DIR}/lighthouse-assert.sh"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"no .lighthouseci/lhr-*.json report"* ]]
}
