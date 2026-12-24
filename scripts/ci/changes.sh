#!/usr/bin/env bash
# changes.sh — which jobs a pull request starts, decided from the changed paths and the project's filter file.
#
# The filter file is .github/changes.yml of the project in PROJECT_ROOT (default: the current folder), which must be the
# top of its repository. Each name has a list of `grep -E` patterns, matched against each changed path, and may set
# on_delete, which also starts it when any file was deleted or renamed:
#   docs:
#     on_delete: true
#     patterns:
#       - '^docs/|\.md$'
# Prints one `name=true` or `name=false` line for each name, in the file's order. An empty diff gives false for all.
#
# The patterns are read from BASE, never from HEAD or the working tree. A diff that touches the filter file, or a BASE
# without it, answers true for every name of HEAD's file, then of BASE's file (a pull request cannot drop a name).
# Messages go to stderr. The script does not fetch: both commits must be in the repository.
#
# Usage: changes.sh BASE HEAD
#        changes.sh --all        (every name of the checked out commit's file true, for pushes, tags and manual runs)
#        changes.sh -h|--help
# Exit codes: 0 done; 1 git failed, or a filter file or a pattern cannot be used; 2 wrong arguments, a PROJECT_ROOT
# that is no top folder of a repository, or BASE or HEAD is no commit here; 127 a tool is missing.
set -Eeuo pipefail
set -o errtrace

own="$(CDPATH='' cd -- "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck source=/dev/null
source "${own}/scripts/lib/common.sh"
# shellcheck source=/dev/null
source "${own}/scripts/lib/yq.sh"
trap 'lib_err_trap "changes" "${LINENO}" "${BASH_COMMAND}" "$?"' ERR

FILTERS=.github/changes.yml

usage() { sed -n '/^# Usage:/,/^# that is no top/s/^# \{0,1\}//p' "${BASH_SOURCE[0]}"; }
die_with() { # CODE MSG
  fail "$2"
  exit "$1"
}

all=false
case "${1:-}" in
  -h | --help)
    usage
    exit 0
    ;;
  --all)
    (($# == 1)) || die_with 2 "--all takes no other argument (try --help)"
    all=true
    ;;
  *)
    (($# == 2)) || die_with 2 "needs BASE and HEAD, or --all (try --help)"
    [[ "$1" != -* && "$2" != -* ]] || die_with 2 "unknown option (try --help)"
    ;;
esac

PROJECT_ROOT="${PROJECT_ROOT:-.}"
[[ -d "${PROJECT_ROOT}" ]] || die_with 2 "PROJECT_ROOT is not a folder: ${PROJECT_ROOT}"
export PATH="${own}/.tools/bin:${PATH}"
need_tool git grep jq yq mktemp
yq::require_pinned "${own}" || exit 1
CDPATH='' cd -- "${PROJECT_ROOT}"
export GIT_NO_REPLACE_OBJECTS=1
prefix="$(git rev-parse --show-prefix 2>/dev/null)" || die_with 2 "PROJECT_ROOT is not in a git checkout"
[[ -z "${prefix}" ]] || die_with 2 "PROJECT_ROOT is not the top folder of its repository"

if [[ "${all}" == true ]]; then
  set -- HEAD HEAD
fi
base="$1"
head="$2"
for name in base head; do
  git rev-parse --verify --quiet "${!name}^{commit}" >/dev/null || die_with 2 "${name^^} is not a commit here: ${!name}"
done

work="$(mktemp -d)"
exit_hook_add rm -rf "${work}"

# has_filters COMMIT: true when the commit holds the filter file as a regular file.
has_filters() {
  local entry
  entry="$(git ls-tree "$1" -- "${FILTERS}")" || die_with 1 "git ls-tree failed"
  [[ "${entry}" == 100644\ blob\ * || "${entry}" == 100755\ blob\ * ]]
}

# load COMMIT OUT: the checked filter file of COMMIT as NUL-separated records: name, on_delete, count, patterns.
# Nothing of the file's text is printed: a message names the problem only.
load() {
  local commit="$1" out="$2" docs names
  has_filters "${commit}" || {
    fail "no ${FILTERS} (a regular file) in the commit ${commit}"
    return 1
  }
  git cat-file blob "${commit}:${FILTERS}" >"${work}/filters.yml" || return 1
  docs="$(yq 'document_index' "${work}/filters.yml" 2>/dev/null)" && [[ "${docs}" == 0 ]] || {
    fail "${FILTERS} is not one YAML document"
    return 1
  }
  names="$(yq -r 'keys | .[]' "${work}/filters.yml" 2>/dev/null)" && [[ -z "$(sort <<<"${names}" | uniq -d)" ]] || {
    fail "${FILTERS}: it is no mapping, or a name is there twice"
    return 1
  }
  yq -o=json -I=0 'explode(.)' "${work}/filters.yml" 2>/dev/null | jq -j '
    def nul: "\u0000";
    if type != "object" or length == 0 then error("x") else to_entries[] end
    | if (.key | test("[^a-z0-9_]") or (test("^[a-z]") | not)) then error("x") else . end
    | if (.value | type) != "object" or ((.value | keys) - ["on_delete", "patterns"]) != [] then error("x") else . end
    | if (.value.patterns | type) != "array" or (.value.patterns | length) == 0 then error("x") else . end
    | if any(.value.patterns[]; type != "string" or . == "" or (explode | index(0)) != null) then error("x") else . end
    | if (.value | has("on_delete")) and (.value.on_delete | type) != "boolean" then error("x") else . end
    | .key, nul, (.value.on_delete // false | tostring), nul, (.value.patterns | length | tostring), nul,
      (.value.patterns[] | ., nul)' >"${out}" 2>/dev/null || {
    fail "${FILTERS}: each name is [a-z][a-z0-9_]* with a list 'patterns' of texts and, if wanted, 'on_delete: true'"
    return 1
  }
}

# every_name FILE...: NAME=true for each name of the loaded files, once.
every_name() {
  local file i
  local -a rec
  local -A seen=()
  for file in "$@"; do
    mapfile -d '' -t rec <"${file}"
    for ((i = 0; i < ${#rec[@]}; i += 3 + rec[i + 2])); do
      [[ -n "${seen[${rec[i]}]:-}" ]] || echo "${rec[i]}=true"
      seen[${rec[i]}]=1
    done
  done
}

if [[ "${all}" == true ]]; then
  load "${head}" "${work}/head" || exit 1
  every_name "${work}/head"
  exit 0
fi

touched=0
git diff --quiet --no-renames --no-relative --ignore-submodules=none "${base}" "${head}" -- "${FILTERS}" || touched=$?
((touched <= 1)) || die_with 1 "git diff failed"
if ((touched == 1)) || ! has_filters "${base}"; then
  load "${head}" "${work}/head" || exit 1
  files=("${work}/head")
  if has_filters "${base}" && load "${base}" "${work}/base" 2>/dev/null; then files+=("${work}/base"); fi
  every_name "${files[@]}"
  exit 0
fi

load "${base}" "${work}/base" || exit 1
diff=(git diff -z --name-only --find-renames --no-relative --ignore-submodules=none)
"${diff[@]}" "${base}" "${head}" >"${work}/changed" || die_with 1 "git diff failed"
"${diff[@]}" --diff-filter=DR "${base}" "${head}" >"${work}/gone" || die_with 1 "git diff failed"

# A path is one NUL-ended record (-z), so a newline in it neither splits it nor hides it; LC_ALL=C matches any byte.
mapfile -d '' -t rec <"${work}/base"
answers=()
for ((i = 0; i < ${#rec[@]}; i += 3 + count)); do
  name="${rec[i]}" count="${rec[i + 2]}" hit=false
  [[ "${rec[i + 1]}" != true || ! -s "${work}/gone" ]] || hit=true
  for ((j = i + 3; j < i + 3 + count; j++)); do
    # Every pattern is run, also after a hit: one that grep refuses is never "no match".
    rc=0
    n="$(LC_ALL=C grep -zEc -e "${rec[j]}" <"${work}/changed" 2>/dev/null)" || rc=$?
    [[ "${rc}" -le 1 && "${n}" =~ ^[0-9]+$ ]] || die_with 1 "the filter ${name} failed (grep exit ${rc})"
    [[ "${n}" == 0 ]] || hit=true
  done
  answers+=("${name}=${hit}")
done
printf '%s\n' "${answers[@]}"
