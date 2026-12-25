#!/usr/bin/env bats
# -----------------------------------------------------------------------------
# shell-lint.bats — scripts/ci/shell-lint.sh in a throwaway git repo against a stub shellcheck: discovery
# through git ls-files, the order, the bats dialect, the verdict and the optional binary argument.
# -----------------------------------------------------------------------------

# shellcheck disable=SC2016 # stub bodies are single-quoted on purpose
bats_require_minimum_version 1.5.0

load lib/stubs

setup() {
  REPO_ROOT="$(cd "${BATS_TEST_DIRNAME}/../.." && pwd)"
  SCRIPT="${REPO_ROOT}/scripts/ci/shell-lint.sh"
  stubs_init
  # exits with STUB_SC_SH_RC for a plain-script run, STUB_SC_BATS_RC for the "-s bash" run
  stub shellcheck 'if [[ "${1:-}" == -s ]]; then exit "${STUB_SC_BATS_RC:-0}"; else exit "${STUB_SC_SH_RC:-0}"; fi'
  export GIT_CEILING_DIRECTORIES="${BATS_TEST_TMPDIR}"
  # every folder the tests track is relaxed, unless a test says otherwise (day one in the real repo)
  printf '%s\n' . dir tests >"${BATS_TEST_TMPDIR}/relaxed.txt"
  export SHELL_LINT_RELAXED="${BATS_TEST_TMPDIR}/relaxed.txt"
  stub shfmt ':'
  R="${BATS_TEST_TMPDIR}/repo"
  mkdir -p "${R}"
  git -C "${R}" init -q
  cd "${R}" || return 1
}

track() {
  mkdir -p "$(dirname "$1")"
  echo "echo hi" >"$1"
  git add "$1"
}

@test "nothing tracked: exit 1 and no shellcheck call" {
  run bash "${SCRIPT}"
  [ "${status}" -eq 1 ]
  [ "${output}" = "no shell scripts tracked by git" ]
  [ ! -s "${STUB_LOG}" ]
}

@test "scripts first in C order, then the bats files parsed as bash, after a count banner" {
  track b.sh
  track B.sh
  track dir/a.sh
  track z.bats
  track tests/a.bats
  echo "echo hi" >untracked.sh
  run bash "${SCRIPT}"
  [ "${status}" -eq 0 ]
  [ "${lines[0]}" = "shellchecking 3 *.sh and 2 *.bats (default level; .bats parsed as bash)" ]
  [ "$(sed -n 1p "${STUB_LOG}")" = "shellcheck B.sh b.sh dir/a.sh" ]
  [ "$(sed -n 2p "${STUB_LOG}")" = "shellcheck -s bash tests/a.bats z.bats" ]
  [ "$(wc -l <"${STUB_LOG}")" -eq 2 ]
}

@test "only bats files: one call, in the bash dialect" {
  track a.bats
  run bash "${SCRIPT}"
  [ "${status}" -eq 0 ]
  [ "$(stub_calls)" = "shellcheck -s bash a.bats" ]
}

@test "only scripts: one call, in the default dialect" {
  track a.sh
  run bash "${SCRIPT}"
  [ "${status}" -eq 0 ]
  [ "$(stub_calls)" = "shellcheck a.sh" ]
}

@test "a finding in the scripts is the verdict, and the bats files are not reached" {
  track a.sh
  track a.bats
  STUB_SC_SH_RC=1 run bash "${SCRIPT}"
  [ "${status}" -eq 1 ]
  [ "$(wc -l <"${STUB_LOG}")" -eq 1 ]
}

@test "a finding in the bats files is the verdict, with shellcheck's own status" {
  track a.sh
  track a.bats
  STUB_SC_BATS_RC=4 run bash "${SCRIPT}"
  [ "${status}" -eq 4 ]
}

@test "the first argument names the shellcheck binary" {
  track a.sh
  printf '#!/usr/bin/env bash\necho "custom $*" >> "$STUB_LOG"\n' >"${BATS_TEST_TMPDIR}/sc2"
  chmod +x "${BATS_TEST_TMPDIR}/sc2"
  run bash "${SCRIPT}" "${BATS_TEST_TMPDIR}/sc2"
  [ "${status}" -eq 0 ]
  [ "$(stub_calls)" = "custom a.sh" ]
}

# --- the strict gate: folders off the relaxed list get the optional checks and shfmt ---------------

@test "a file outside the relaxed list gets the optional checks and shfmt; the rest is unchanged" {
  track a.sh
  track other/b.sh
  track other/c.bats
  run bash "${SCRIPT}"
  [ "${status}" -eq 0 ]
  [ "$(sed -n 1p "${STUB_LOG}")" = "shellcheck a.sh" ]
  [ "$(sed -n 2p "${STUB_LOG}")" = "shellcheck -o require-variable-braces,check-unassigned-uppercase other/b.sh" ]
  [ "$(sed -n 3p "${STUB_LOG}")" = "shellcheck -s bash -o require-variable-braces other/c.bats" ]
  [ "$(sed -n 4p "${STUB_LOG}")" = "shfmt -d -i 2 -ci other/b.sh" ]
  [ "$(wc -l <"${STUB_LOG}")" -eq 4 ]
}

@test "everything relaxed: shfmt is not called and a missing shfmt changes nothing" {
  track a.sh
  SHFMT=/nonexistent/shfmt run bash "${SCRIPT}"
  [ "${status}" -eq 0 ]
  [ "$(stub_calls)" = "shellcheck a.sh" ]
}

@test "a file outside the relaxed list and no shfmt: the hint and exit 127" {
  track other/b.sh
  SHFMT=/nonexistent/shfmt run -127 bash "${SCRIPT}"
  [[ "${output}" == *"shfmt not found: run make tools"* ]]
}

@test "a shfmt diff is the verdict" {
  track other/b.sh
  stub shfmt 'exit 1'
  run bash "${SCRIPT}"
  [ "${status}" -eq 1 ]
}

@test "the local list adds relaxed folders and comments are ignored" {
  track other/b.sh
  printf '# adopter\nother\n' >"${BATS_TEST_TMPDIR}/relaxed.local.txt"
  run bash "${SCRIPT}"
  [ "${status}" -eq 0 ]
  [ "$(stub_calls)" = "shellcheck other/b.sh" ]
}

@test "the relaxed list is the project's own, found from PROJECT_ROOT" {
  unset SHELL_LINT_RELAXED
  track other/b.sh
  mkdir -p scripts/ci
  printf 'other\n' >scripts/ci/shell-lint-relaxed.txt
  cd "${BATS_TEST_TMPDIR}"
  PROJECT_ROOT="${R}" run bash "${SCRIPT}"
  [ "${status}" -eq 0 ]
  [ "$(stub_calls)" = "shellcheck other/b.sh" ]
}

@test "a PROJECT_ROOT that is no folder is exit 2" {
  PROJECT_ROOT="${R}/none" run bash "${SCRIPT}"
  [ "${status}" -eq 2 ]
}

@test "a glob entry relaxes a renamed folder, and * never crosses a slash" {
  track charts/acme-orders/files/x.sh
  track charts/a/b/files/y.sh
  printf 'charts/*/files\n' >"${BATS_TEST_TMPDIR}/relaxed.txt"
  run bash "${SCRIPT}"
  [ "${status}" -eq 0 ]
  [ "$(sed -n 1p "${STUB_LOG}")" = "shellcheck charts/acme-orders/files/x.sh" ]
  [ "$(sed -n 2p "${STUB_LOG}")" = "shellcheck -o require-variable-braces,check-unassigned-uppercase charts/a/b/files/y.sh" ]
}

@test "list lines are trimmed: CR, spaces, a leading ./ and a trailing /" {
  track one/a.sh
  track two/b.sh
  track three/c.sh
  printf 'one/\r\n  ./two  \n\n   \n# note\nthree\r\n' >"${BATS_TEST_TMPDIR}/relaxed.txt"
  run bash "${SCRIPT}"
  [ "${status}" -eq 0 ]
  [ "$(stub_calls)" = "shellcheck one/a.sh three/c.sh two/b.sh" ]
}

@test "no list file at all: every file is strict, no unbound variable" {
  track other/b.sh
  SHELL_LINT_RELAXED="${BATS_TEST_TMPDIR}/missing.txt" run bash "${SCRIPT}"
  [ "${status}" -eq 0 ]
  [ "$(sed -n 2p "${STUB_LOG}")" = "shfmt -d -i 2 -ci other/b.sh" ]
}

@test "the banner has one wording, for make and CI alike" {
  track a.sh
  run bash "${SCRIPT}"
  [ "${lines[0]}" = "shellchecking 1 *.sh and 0 *.bats (default level; .bats parsed as bash)" ]
}

@test "a name with an umlaut or a blank reaches shellcheck whole, not quoted by git" {
  track "grün.sh"
  track "a b.sh"
  stub shellcheck 'for a; do [[ "$a" == -* || -f "$a" ]] || { echo "no such file: $a" >&2; exit 2; }; done'
  run bash "${SCRIPT}"
  [ "${status}" -eq 0 ]
  [ "$(sed -n 1p "${STUB_LOG}")" = "shellcheck a b.sh grün.sh" ]
}

@test "git failing after a part of the list: exit 1, nothing is linted" {
  stub git 'printf "a.sh\0"; exit 128'
  run bash "${SCRIPT}"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"git ls-files failed"* ]]
  run ! stub_called "shellcheck"
}

@test "a shellcheck that is not there: the tool named, the install hint, exit 127" {
  track a.sh
  run -127 bash "${SCRIPT}" nosuch-shellcheck
  [ "${status}" -eq 127 ]
  [[ "${output}" == *"shell-lint: nosuch-shellcheck not found: run make tools"* ]]
}

@test "--help prints the usage on stdout, exits 0 and calls no tool" {
  help_without_tools "${SCRIPT}"
}
