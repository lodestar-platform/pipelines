#!/usr/bin/env bats
# -----------------------------------------------------------------------------
# squawk.bats — scripts/ci/squawk.sh: a violating SQL file fails, a clean one passes, and the
# rendered ranges of a project are linted. Needs the pinned squawk (make tools).
# A check that checked nothing fails: a missing or empty file, a rendered range without an alembic_version
# statement. Both ranges are linted whatever the first says. The render is a stand-in `python` here.
# -----------------------------------------------------------------------------

# shellcheck disable=SC2016 # stub bodies are single-quoted on purpose
bats_require_minimum_version 1.5.0

setup() {
  REPO_ROOT="$(dirname "${BATS_TEST_DIRNAME}")/.."
  SCRIPT="${REPO_ROOT}/scripts/ci/squawk.sh"
  FIX="${BATS_TEST_DIRNAME}/fixtures"
  export PROJECT_ROOT="${BATS_TEST_TMPDIR}/project"
  mkdir -p "${PROJECT_ROOT}"
  echo 'pg_version = "16"' >"${PROJECT_ROOT}/.squawk.toml"
}

@test "a blocking-index migration fails" {
  run bash "${SCRIPT}" "${FIX}/squawk-violation.sql"
  [ "${status}" -ne 0 ]
  [[ "${output}" == *"require-concurrent-index-creation"* ]]
}

@test "a clean migration passes" {
  run bash "${SCRIPT}" "${FIX}/squawk-clean.sql"
  [ "${status}" -eq 0 ]
}

# ---- a check that checked nothing fails ----

# fake_root: a copy of the script without .venv or .tools, so a stand-in python (written by fake_python) is the one used.
fake_root() {
  FR="${BATS_TEST_TMPDIR}/root"
  mkdir -p "${FR}/scripts/ci" "${FR}/scripts/lib" "${BATS_TEST_TMPDIR}/pybin"
  cp "${SCRIPT}" "${FR}/scripts/ci/squawk.sh"
  cp "${REPO_ROOT}/scripts/lib/common.sh" "${FR}/scripts/lib/common.sh"
  echo 'pg_version = "16"' >"${FR}/.squawk.toml"
  PROJECT_ROOT="${FR}"
  printf '%s\n' '#!/usr/bin/env bash' 'cat > /dev/null' \
    '[[ -z "${STUB_LEGACY_SQL:-}" ]] || cp "$STUB_LEGACY_SQL" "$2/legacy.sql"' \
    '[[ -z "${STUB_CURRENT_SQL:-}" ]] || cp "$STUB_CURRENT_SQL" "$2/current.sql"' >"${BATS_TEST_TMPDIR}/pybin/python"
  chmod +x "${BATS_TEST_TMPDIR}/pybin/python"
  PATH="${BATS_TEST_TMPDIR}/pybin:${REPO_ROOT}/.tools/bin:${PATH}"
  VERSION_ROW="INSERT INTO alembic_version (version_num) VALUES ('0001');"
}

# sql FILE BODY...: write a file with BODY, one line each.
sql() {
  local f="${BATS_TEST_TMPDIR}/$1"; shift
  printf '%s\n' "$@" >"${f}"
}

@test "-h and --help print the usage and exit 0" {
  run bash "${SCRIPT}" -h
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"Usage: squawk.sh"* ]]
  run bash "${SCRIPT}" --help
  [ "${status}" -eq 0 ]
}

@test "a file that does not exist is exit 1 and is named, before squawk runs" {
  run bash "${SCRIPT}" "${FIX}/squawk-clean.sql" "${BATS_TEST_TMPDIR}/missing.sql"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"missing.sql"* ]]
  [[ "${output}" == *"does not exist"* ]]
}

@test "an empty file is exit 1 and is named" {
  : >"${BATS_TEST_TMPDIR}/blank.sql"
  run bash "${SCRIPT}" "${BATS_TEST_TMPDIR}/blank.sql"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"blank.sql"* ]]
  [[ "${output}" == *"is empty"* ]]
}

@test "a missing squawk is exit 127" {
  fake_root
  mkdir "${BATS_TEST_TMPDIR}/bin"
  for t in bash dirname date cat rm mkdir mktemp; do ln -s "$(command -v "${t}")" "${BATS_TEST_TMPDIR}/bin/${t}"; done
  PATH="${BATS_TEST_TMPDIR}/bin" run -127 bash "${FR}/scripts/ci/squawk.sh" "${FIX}/squawk-clean.sql"
  [[ "${output}" == *"missing tool(s): squawk; run make tools"* ]]
}

@test "rendered: two clean ranges pass" {
  fake_root
  sql legacy.sql 'BEGIN;' 'CREATE TABLE a (id bigint);' "${VERSION_ROW}" 'COMMIT;'
  sql current.sql 'BEGIN;' 'CREATE TABLE b (id bigint);' "UPDATE alembic_version SET version_num='0002' WHERE alembic_version.version_num = '0001';" 'COMMIT;'
  STUB_LEGACY_SQL="${BATS_TEST_TMPDIR}/legacy.sql" STUB_CURRENT_SQL="${BATS_TEST_TMPDIR}/current.sql" run bash "${FR}/scripts/ci/squawk.sh"
  [ "${status}" -eq 0 ]
}

@test "rendered: a range with no alembic_version statement is exit 1 and names the range" {
  fake_root
  sql legacy.sql 'BEGIN;' 'CREATE TABLE a (id bigint);' "${VERSION_ROW}" 'COMMIT;'
  : >"${BATS_TEST_TMPDIR}/current.sql"
  STUB_LEGACY_SQL="${BATS_TEST_TMPDIR}/legacy.sql" STUB_CURRENT_SQL="${BATS_TEST_TMPDIR}/current.sql" run bash "${FR}/scripts/ci/squawk.sh"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"current"* ]]
  [[ "${output}" == *"alembic_version"* ]]
  sql legacy.sql 'BEGIN;' 'CREATE TABLE a (id bigint);' 'COMMIT;'
  sql current.sql 'BEGIN;' 'CREATE TABLE b (id bigint);' "UPDATE alembic_version SET version_num='0002' WHERE alembic_version.version_num = '0001';" 'COMMIT;'
  STUB_LEGACY_SQL="${BATS_TEST_TMPDIR}/legacy.sql" STUB_CURRENT_SQL="${BATS_TEST_TMPDIR}/current.sql" run bash "${FR}/scripts/ci/squawk.sh"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"legacy"* ]]
}

@test "rendered: no file at all is exit 1" {
  fake_root
  run bash "${FR}/scripts/ci/squawk.sh"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"legacy"* ]]
}

@test "rendered: a head of 0001 is one range, and the script says so" {
  fake_root
  sql legacy.sql 'BEGIN;' 'CREATE TABLE a (id bigint);' "${VERSION_ROW}" 'COMMIT;'
  STUB_LEGACY_SQL="${BATS_TEST_TMPDIR}/legacy.sql" run bash "${FR}/scripts/ci/squawk.sh"
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"one range"* ]]
}

@test "rendered: both ranges are linted when the first has findings, and the first failing code is the exit" {
  fake_root
  sql legacy.sql 'CREATE INDEX idx_a ON a (id);' "${VERSION_ROW}"
  sql current.sql 'CREATE INDEX idx_b ON b (id);' "UPDATE alembic_version SET version_num='0002' WHERE alembic_version.version_num = '0001';"
  STUB_LEGACY_SQL="${BATS_TEST_TMPDIR}/legacy.sql" STUB_CURRENT_SQL="${BATS_TEST_TMPDIR}/current.sql" run bash "${FR}/scripts/ci/squawk.sh"
  [ "${status}" -ne 0 ]
  [[ "${output}" == *"legacy.sql"* ]]
  [[ "${output}" == *"current.sql"* ]]
}

@test "rendered: a clean first range does not hide findings in the second" {
  fake_root
  sql legacy.sql 'BEGIN;' 'CREATE TABLE a (id bigint);' "${VERSION_ROW}" 'COMMIT;'
  sql current.sql 'CREATE INDEX idx_b ON b (id);' "UPDATE alembic_version SET version_num='0002' WHERE alembic_version.version_num = '0001';"
  STUB_LEGACY_SQL="${BATS_TEST_TMPDIR}/legacy.sql" STUB_CURRENT_SQL="${BATS_TEST_TMPDIR}/current.sql" run bash "${FR}/scripts/ci/squawk.sh"
  [ "${status}" -ne 0 ]
  [[ "${output}" == *"current.sql"* ]]
}

@test "an argument that starts with a dash is misuse, exit 2, with the usage" {
  run bash "${SCRIPT}" --nope "${FIX}/squawk-clean.sql"
  [ "${status}" -eq 2 ]
  [[ "${output}" == *"Usage: squawk.sh"* ]]
}

@test "rendered: the exit code is the first one that is not 0 (3 from the first range, 1 from the second)" {
  fake_root
  printf '%s\n' '#!/usr/bin/env bash' 'echo "squawk $*" >> "$STUB_SQUAWK_LOG"' \
    'case "$*" in *legacy.sql*) exit 3 ;; *) exit 1 ;; esac' >"${BATS_TEST_TMPDIR}/pybin/squawk"
  chmod +x "${BATS_TEST_TMPDIR}/pybin/squawk"
  sql legacy.sql 'BEGIN;' 'CREATE TABLE a (id bigint);' "${VERSION_ROW}" 'COMMIT;'
  sql current.sql 'BEGIN;' 'CREATE TABLE b (id bigint);' "UPDATE alembic_version SET version_num='0002' WHERE alembic_version.version_num = '0001';" 'COMMIT;'
  export STUB_SQUAWK_LOG="${BATS_TEST_TMPDIR}/squawk.log"
  STUB_LEGACY_SQL="${BATS_TEST_TMPDIR}/legacy.sql" STUB_CURRENT_SQL="${BATS_TEST_TMPDIR}/current.sql" run -3 bash "${FR}/scripts/ci/squawk.sh"
  [ "$(wc -l <"${STUB_SQUAWK_LOG}")" -eq 2 ]
}
