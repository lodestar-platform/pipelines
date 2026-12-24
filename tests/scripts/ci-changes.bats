#!/usr/bin/env bats
# scripts/ci/changes.sh: which jobs a pull request starts. First with the template's filter file
# (fixtures/changes/template.yml) and the answers its own script gave (fixtures/changes/cases.txt), then the rules of the
# filter file itself. Each test builds its own throwaway git repository; no history and no network are needed.

# shellcheck disable=SC2154,SC2030,SC2031 # $output, $stderr and $status are bats's, set by run
bats_require_minimum_version 1.5.0

setup() {
  REPO_ROOT="$(cd "${BATS_TEST_DIRNAME}/../.." && pwd)"
  SCRIPT="${REPO_ROOT}/scripts/ci/changes.sh"
  export GIT_AUTHOR_NAME=t GIT_AUTHOR_EMAIL=t@example.org GIT_COMMITTER_NAME=t GIT_COMMITTER_EMAIL=t@example.org
  export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1
  WORK="${BATS_TEST_TMPDIR}/work"
  mkdir -p "${WORK}"
  git -C "${WORK}" init -q -b main
  git -C "${WORK}" config commit.gpgsign false
  FIXTURES="${REPO_ROOT}/tests/scripts/fixtures/changes"
  filters <"${FIXTURES}/template.yml"
  export PROJECT_ROOT="${WORK}"
}

# filters: the project's filter file, from stdin.
filters() {
  mkdir -p "${WORK}/.github"
  cat >"${WORK}/.github/changes.yml"
}

# put PATH...: write each file with its own content, so no two files look like a rename of each other.
put() {
  local p
  for p in "$@"; do
    mkdir -p "${WORK}/$(dirname "${p}")"
    printf 'content of %s\n' "${p}" >"${WORK}/${p}"
  done
}

# commit_all NAME: commit the tree and set the variable NAME to the commit.
commit_all() {
  git -C "${WORK}" add .
  git -C "${WORK}" commit -q --allow-empty -m "${1}"
  printf -v "${1}" '%s' "$(git -C "${WORK}" rev-parse HEAD)"
}

# changes_for PATH...: a base with README.txt, then a head that adds the paths; runs the script on both (stdout in $output).
changes_for() {
  put README.txt
  commit_all BASE
  [[ $# -eq 0 ]] || put "$@"
  commit_all HEAD
  cd "${WORK}" || return 1
  run --separate-stderr bash "${SCRIPT}" "${BASE}" "${HEAD}"
}

# answer NAME: the value the script printed for NAME.
answer() { grep -E "^$1=" <<<"${output}" | cut -d= -f2; }

# switches OUTPUT PATH NEAR_MISS: PATH sets OUTPUT to true, NEAR_MISS leaves it false.
switches() {
  changes_for "$2"
  [ "${status}" -eq 0 ]
  [ "$(answer "$1")" = true ]
  changes_for "$3"
  [ "${status}" -eq 0 ]
  [ "$(answer "$1")" = false ]
}

@test "backend: src/a.py starts it, srcx/a.py does not" {
  switches backend src/a.py srcx/a.py
}

@test "frontend: frontend-nextjs/app/page.tsx starts it, frontendx/a.tsx does not" {
  switches frontend frontend-nextjs/app/page.tsx frontendx/a.tsx
}

@test "pins: tools/pins.tsv starts it, tools/pinsx.tsv does not" {
  switches pins tools/pins.tsv tools/pinsx.tsv
}

@test "images: Dockerfile.backend starts it, Dockerfile does not" {
  switches images Dockerfile.backend Dockerfile
}

@test "kind: tests/k8s/a.py starts it, tests/k8sx/a.py does not" {
  switches kind tests/k8s/a.py tests/k8sx/a.py
}

@test "docs: wiki/a.md starts it, wiki/a.mdx does not" {
  switches docs wiki/a.md wiki/a.mdx
}

@test "renovate: renovate.json5 starts it, renovate.json does not" {
  switches renovate renovate.json5 renovate.json
}

@test "loop: each listed path starts it, its near miss does not" {
  switches loop scripts/e2e.sh scriptsx/e2e.sh
  switches loop charts/x/values.yaml chartsx/values.yaml
  switches loop Makefile Makefile.old
  switches loop Dockerfile.backend Dockerfile.waf
  switches loop Dockerfile.frontend Dockerfile
  switches loop tools/kind-nodes.tsv tools/pins.tsv
  switches loop wiki/local-development-minikube.md wiki/other.md
  switches loop tests/scripts/local-loop-check.bats tests/scripts/e2e.bats
  switches loop .github/workflows/reusable-local-loop.yml .github/workflows/reusable-kind.yml
  switches loop .github/workflows/local-loop-weekly.yml .github/workflows/pins-drift.yml
}

@test "a change that matches no pattern prints nine lines, all false" {
  changes_for notes.txt
  [ "${status}" -eq 0 ]
  [ "${output}" = "$(printf '%s=false\n' backend frontend frontend_astro pins images kind docs renovate loop)" ]
}

@test "the nine lines come in the order backend frontend frontend_astro pins images kind docs renovate loop" {
  changes_for src/a.py
  [ "$(cut -d= -f1 <<<"${output}" | tr '\n' ' ')" = "backend frontend frontend_astro pins images kind docs renovate loop " ]
}

@test "a deleted file starts the docs job, and only it" {
  put gone.txt
  changes_for
  git -C "${WORK}" rm -q gone.txt
  commit_all HEAD2
  run --separate-stderr bash "${SCRIPT}" "${HEAD}" "${HEAD2}"
  [ "${status}" -eq 0 ]
  [ "$(answer docs)" = true ]
  [ "$(answer backend)" = false ]
}

@test "a file moved out of a folder starts that folder's job" {
  put src/app.py
  changes_for
  mkdir -p "${WORK}/attic"
  git -C "${WORK}" mv src/app.py attic/app.txt
  commit_all HEAD2
  run --separate-stderr bash "${SCRIPT}" "${HEAD}" "${HEAD2}"
  [ "${status}" -eq 0 ]
  [ "$(answer backend)" = true ]
}

@test "a renamed file starts the docs job" {
  put old.txt
  changes_for
  git -C "${WORK}" mv old.txt new.txt
  commit_all HEAD2
  run --separate-stderr bash "${SCRIPT}" "${HEAD}" "${HEAD2}"
  [ "${status}" -eq 0 ]
  [ "$(answer docs)" = true ]
  [ "$(answer backend)" = false ]
}

@test "an empty diff prints nine times false and exits 0" {
  changes_for
  [ "${status}" -eq 0 ]
  [ "${output}" = "$(printf '%s=false\n' backend frontend frontend_astro pins images kind docs renovate loop)" ]
}

@test "--all prints nine times true" {
  commit_all BASE
  cd "${WORK}" || return 1
  run --separate-stderr bash "${SCRIPT}" --all
  [ "${status}" -eq 0 ]
  [ "${output}" = "$(printf '%s=true\n' backend frontend frontend_astro pins images kind docs renovate loop)" ]
  [ -z "${stderr}" ]
}

@test "--help prints the usage on stdout and exits 0" {
  run --separate-stderr bash "${SCRIPT}" --help
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"changes.sh BASE HEAD"* ]]
}

# Each refused call: exit 2, nothing on stdout, a message on stderr.
refused() {
  run --separate-stderr bash "${SCRIPT}" "$@"
  [ "${status}" -eq 2 ]
  [ -z "${output}" ]
  [ -n "${stderr}" ]
}

@test "no argument is refused with exit 2" {
  refused
}

@test "one argument is refused with exit 2" {
  refused HEAD
}

@test "a third argument is refused with exit 2" {
  changes_for src/a.py
  refused "${BASE}" "${HEAD}" extra
}

@test "an unknown option is refused with exit 2" {
  refused --nope
  refused --dry-run HEAD HEAD
}

@test "--all with other arguments is refused with exit 2" {
  refused --all HEAD
  refused HEAD --all
}

@test "a BASE that is no commit is refused with exit 2 and named" {
  changes_for src/a.py
  refused 0000000000000000000000000000000000000000 "${HEAD}"
  [[ "${stderr}" == *"BASE is not a commit here"* ]]
}

@test "a HEAD that is no commit is refused with exit 2 and named" {
  changes_for src/a.py
  refused "${BASE}" no-such-commit
  [[ "${stderr}" == *"HEAD is not a commit here"* ]]
}

@test "a failing git diff exits 1 and prints nothing on stdout" {
  changes_for src/a.py
  mkdir -p "${BATS_TEST_TMPDIR}/bin"
  printf '%s\n' '#!/usr/bin/env bash' \
    "if [[ \"\$1\" == rev-parse ]]; then exec $(command -v git) \"\$@\"; fi" 'exit 128' >"${BATS_TEST_TMPDIR}/bin/git"
  chmod +x "${BATS_TEST_TMPDIR}/bin/git"
  PATH="${BATS_TEST_TMPDIR}/bin:${PATH}" run --separate-stderr bash "${SCRIPT}" "${BASE}" "${HEAD}"
  [ "${status}" -eq 1 ]
  [ -z "${output}" ]
  [ -n "${stderr}" ]
}

@test "a failing grep is exit 1 naming the filter, never a false answer" {
  changes_for src/a.py
  mkdir -p "${BATS_TEST_TMPDIR}/bin"
  local body
  # a broken pattern (exit 2), a grep that is killed (exit 130) and one that says nothing and fails like a lost here-string (exit 1)
  for body in 'exit 2' 'exit 130' 'exit 1'; do
    printf '%s\n' '#!/usr/bin/env bash' "${body}" >"${BATS_TEST_TMPDIR}/bin/grep"
    chmod +x "${BATS_TEST_TMPDIR}/bin/grep"
    PATH="${BATS_TEST_TMPDIR}/bin:${PATH}" run --separate-stderr bash "${SCRIPT}" "${BASE}" "${HEAD}"
    [ "${status}" -eq 1 ] || {
      echo "${body}: exit ${status}"
      false
    }
    [[ "${output}" != *=false* ]]
    [[ "${stderr}" == *"backend"* ]]
  done
}

@test "under GitHub Actions the messages still stay off stdout" {
  GITHUB_ACTIONS=true refused HEAD
}

# --- the answers of the last merged changes ---------------------------------------------------

# check_case ANSWERS PATHLINES...: rebuild one change in a new repository and compare the script's answers.
check_case() {
  local answers="$1" repo line mark path old new
  shift
  repo="$(mktemp -d "${BATS_TEST_TMPDIR}/case.XXXXXX")"
  git -C "${repo}" init -q -b main
  git -C "${repo}" config commit.gpgsign false
  mkdir -p "${repo}/base"
  # The base holds every path that is changed, deleted or renamed; the head applies the change.
  for line in "$@"; do
    mark="${line%% *}" path="${line#? }"
    case "${mark}" in
    M | D) store "${repo}" "${path}" "old ${path}" ;;
    R) store "${repo}" "${path%%$'\t'*}" "moved ${path%%$'\t'*}" ;;
    esac
  done
  printf 'readme\n' >"${repo}/README.txt"
  mkdir -p "${repo}/.github"
  cp "${FIXTURES}/template.yml" "${repo}/.github/changes.yml"
  git -C "${repo}" add .
  git -C "${repo}" commit -q -m base
  for line in "$@"; do
    mark="${line%% *}" path="${line#? }"
    case "${mark}" in
    M | A) store "${repo}" "${path}" "new ${path}" ;;
    D) rm "${repo}/${path}" ;;
    R)
      old="${path%%$'\t'*}" new="${path#*$'\t'}"
      mkdir -p "${repo}/$(dirname "${new}")"
      git -C "${repo}" mv "${old}" "${new}"
      ;;
    esac
  done
  git -C "${repo}" add .
  git -C "${repo}" commit -q --allow-empty -m head
  cd "${repo}" || return 1
  PROJECT_ROOT="${repo}" run --separate-stderr bash "${SCRIPT}" HEAD~1 HEAD
  [ "${status}" -eq 0 ] || return 1
  # The fixtures hold the old step's answers, which had no ninth (loop) line; loop has a test of its own.
  [ "$(head -n 8 <<<"${output}" | cut -d= -f2 | tr '\n' ' ')" = "${answers} " ] || {
    printf 'answers differ: want [%s], got [%s]\n' "${answers}" "$(cut -d= -f2 <<<"${output}" | tr '\n' ' ')" >&3
    printf '%s\n' "$@" >&3
    return 1
  }
}

# store REPO PATH TEXT: write TEXT to PATH inside REPO.
store() {
  mkdir -p "$1/$(dirname "$2")"
  printf '%s\n' "$3" >"$1/$2"
}

@test "the last 30 merged changes and the static site's cases give the recorded answers" {
  local fixtures="${FIXTURES}/cases.txt" line answers="" n=0
  local -a paths=()
  while IFS= read -r line || [[ -n "${line}" ]]; do
    case "${line}" in
    "#"* | "") continue ;;
    "case "*)
      if [[ -n "${answers}" ]]; then
        check_case "${answers}" "${paths[@]+"${paths[@]}"}"
        n=$((n + 1))
      fi
      answers="${line#case }"
      paths=()
      ;;
    *) paths+=("${line}") ;;
    esac
  done <"${fixtures}"
  check_case "${answers}" "${paths[@]+"${paths[@]}"}"
  n=$((n + 1))
  [ "${n}" -eq 33 ]
}

# --- the filter file -------------------------------------------------------------------------

# pair BASE_PATH...: commit BASE with the current tree, add the paths, commit HEAD, run the script.
pair() {
  commit_all BASE
  [[ $# -eq 0 ]] || put "$@"
  commit_all HEAD
  run --separate-stderr bash "${SCRIPT}" "${BASE}" "${HEAD}"
}

small() {
  filters <<'YML'
app:
  patterns: ['^src/', '^lib/']
docs:
  on_delete: true
  patterns: ['\.md$']
YML
}

@test "the names come in the file's order, and any pattern of a list matches" {
  small
  pair lib/a
  [ "${output}" = "$(printf 'app=true\ndocs=false')" ]
}

@test "the filters are BASE's: a HEAD or a working tree that says otherwise changes nothing" {
  small
  commit_all BASE
  put src/a
  commit_all HEAD
  filters <<<'app: {patterns: [nothing]}'
  run --separate-stderr bash "${SCRIPT}" "${BASE}" "${HEAD}"
  [ "${output}" = "$(printf 'app=true\ndocs=false')" ]
}

@test "a diff that touches the filter file answers true for every name of HEAD and BASE" {
  small
  commit_all BASE
  filters <<<'other: {patterns: [nothing]}'
  commit_all HEAD
  run --separate-stderr bash "${SCRIPT}" "${BASE}" "${HEAD}"
  [ "${status}" -eq 0 ]
  [ "${output}" = "$(printf 'other=true\napp=true\ndocs=true')" ]
}

@test "a change of the filter file's mode alone counts as touched" {
  small
  commit_all BASE
  git -C "${WORK}" update-index --chmod=+x .github/changes.yml
  git -C "${WORK}" commit -q -m mode
  run --separate-stderr bash "${SCRIPT}" "${BASE}" HEAD
  [ "${output}" = "$(printf 'app=true\ndocs=true')" ]
}

@test "a BASE without the filter file answers true, with HEAD's names; a broken BASE file too when HEAD replaces it" {
  rm -r "${WORK}/.github"
  put a
  commit_all BASE
  small
  commit_all HEAD
  run --separate-stderr bash "${SCRIPT}" "${BASE}" "${HEAD}"
  [ "${output}" = "$(printf 'app=true\ndocs=true')" ]
  filters <<<'['
  commit_all BROKEN
  small
  commit_all FIXED
  run --separate-stderr bash "${SCRIPT}" "${BROKEN}" "${FIXED}"
  [ "${status}" -eq 0 ]
  [ "${output}" = "$(printf 'app=true\ndocs=true')" ]
}

@test "no filter file in HEAD when it is needed is exit 1: deleted, moved away or a link" {
  small
  commit_all BASE
  git -C "${WORK}" mv .github/changes.yml moved.yml
  commit_all HEAD
  run --separate-stderr bash "${SCRIPT}" "${BASE}" "${HEAD}"
  [ "${status}" -eq 1 ]
  [ -z "${output}" ]
  ln -s ../moved.yml "${WORK}/.github/changes.yml"
  commit_all LINK
  run --separate-stderr bash "${SCRIPT}" "${BASE}" "${LINK}"
  [ "${status}" -eq 1 ]
  [ -z "${output}" ]
}

@test "a filter file that is not as described is exit 1, prints nothing and does not repeat its text" {
  local body
  for body in '' '[' '- a' '{}' 'MARK: {patterns: [a]}' 'a-b: {patterns: [a]}' '1a: {patterns: [a]}' \
    '"a\n::MARK": {patterns: [a]}' $'a: {patterns: [a]}\na: {patterns: [b]}' 'a: [MARK]' 'a: {patterns: []}' \
    'a: {patterns: MARK}' 'a: {patterns: [""]}' 'a: {patterns: [1]}' 'a: {patterns: [MARK], more: 1}' \
    'a: {patterns: [MARK], on_delete: "yes"}' 'a: {patterns: ["MARK("]}' $'a: {patterns: [a]}\n---\nb: {patterns: [a]}'; do
    filters <<<"${body}"
    commit_all BASE
    put "p${#body}${RANDOM}"
    commit_all HEAD
    run --separate-stderr bash "${SCRIPT}" "${BASE}" "${HEAD}"
    [[ "${status}" -eq 1 && -z "${output}" && "${stderr}" != *MARK* ]] || {
      echo "${body}: ${status} ${output} ${stderr}"
      false
    }
  done
}

@test "a pattern that grep refuses is exit 1 also when an earlier one matched, and with no changed path" {
  filters <<<'a: {patterns: [src, "("]}'
  pair src/x
  [ "${status}" -eq 1 ]
  [ -z "${output}" ]
  run --separate-stderr bash "${SCRIPT}" "${HEAD}" "${HEAD}"
  [ "${status}" -eq 1 ]
}

@test "odd paths do not hide a match: newline, tab, quote, non-ASCII, a byte that is no UTF-8" {
  filters <<<'a: {patterns: ["^src/[^/]+$"]}'
  local name
  for name in $'src/x\ny' $'src/x\ty' 'src/x"y' 'src/é' $'src/x\xffy'; do
    commit_all BASE
    put "${name}"
    commit_all HEAD
    LANG=C.UTF-8 run --separate-stderr bash "${SCRIPT}" "${BASE}" "${HEAD}"
    [ "${output}" = "a=true" ] || {
      printf '%q: %s\n' "${name}" "${output}"
      false
    }
  done
}

@test "a newline in a path is not a line start" {
  filters <<<'a: {patterns: ["^src/"]}'
  pair $'other/x\nsrc/y'
  [ "${output}" = "a=false" ]
}

@test "a git setting of relative diffs or ignored submodules does not narrow the diff" {
  small
  commit_all BASE
  git -C "${WORK}" update-index --add --cacheinfo "160000,${BASE},src/mod"
  git -C "${WORK}" config diff.ignoreSubmodules all
  git -C "${WORK}" commit -q -m sub
  run --separate-stderr bash "${SCRIPT}" "${BASE}" HEAD
  [ "${output}" = "$(printf 'app=true\ndocs=false')" ]
}

@test "PROJECT_ROOT must be the top folder of a repository" {
  small
  put sub/a
  commit_all BASE
  PROJECT_ROOT="${WORK}/sub" run --separate-stderr bash "${SCRIPT}" "${BASE}" "${BASE}"
  [ "${status}" -eq 2 ]
  PROJECT_ROOT="${WORK}/none" run --separate-stderr bash "${SCRIPT}" --all
  [ "${status}" -eq 2 ]
}

@test "a filter file that is a link is refused, also when the link's target reads as filters" {
  rm "${WORK}/.github/changes.yml"
  ln -s '{a: {patterns: [nothing]}}' "${WORK}/.github/changes.yml"
  pair src/x
  [ "${status}" -eq 1 ]
  [ -z "${output}" ]
}
