#!/usr/bin/env bash
# shell-lint.sh — the shell style gate of the project in PROJECT_ROOT (default: the current folder).
#
# Lints every git-tracked shell script at shellcheck's DEFAULT level
# (error + warning + info + style — the gate is green only when ALL scripts are
# clean): plain *.sh in their default dialect, and *.bats parsed as bash (bats
# files are bash). shellcheck exits non-zero on the first finding, and that
# non-zero IS the gate verdict — so it runs last and its status propagates as
# the job's. There is deliberately no wrapper and no `|| die`: this script is the
# gate itself, not a report-writer around one.
#
# Run as `bash scripts/ci/shell-lint.sh`: the script carries
# `#!/usr/bin/env bash` and is executed under bash explicitly, because it uses
# `mapfile` (bash-only). A script file run as `bash …` also makes the gate
# itself lintable (it is a tracked *.sh) and testable.
#
# Usage: shell-lint.sh [SHELLCHECK]   (env: PROJECT_ROOT, SHFMT = the shfmt binary, SHELL_LINT_RELAXED); -h or --help
# as the first argument prints this text
# Exit codes: 0 every script is clean; 1 git ls-files failed or no shell script is tracked; 127 shellcheck, or shfmt when
# a folder is not relaxed, is missing; 2 a PROJECT_ROOT that is no folder; otherwise the status of the shellcheck or shfmt run that found something.
set -Eeuo pipefail
case "${1:-}" in
  -h | --help)
    sed -n '2,/^set -/p' "${BASH_SOURCE[0]}" | sed -e '/^set -/d' -e 's/^# \{0,1\}//'; exit 0
    ;;
esac

PROJECT_ROOT="${PROJECT_ROOT:-.}"
if [[ ! -d "${PROJECT_ROOT}" ]]; then
  echo "shell-lint: PROJECT_ROOT is not a folder: ${PROJECT_ROOT}" >&2
  exit 2
fi
CDPATH='' cd -- "${PROJECT_ROOT}"

SHELLCHECK_BIN="${1:-shellcheck}"
SHFMT_BIN="${SHFMT:-shfmt}"
OPTIONAL_CHECKS="require-variable-braces,check-unassigned-uppercase"

# Folders still relaxed: they get the default-level shellcheck only. Every other folder also gets the optional
# checks and `shfmt -d -i 2 -ci` (*.sh only). One directory per line; blank lines and `#` comments are skipped; CR,
# surrounding spaces, a leading `./` and a trailing `/` are stripped. An entry is matched against a file's directory
# ("." is the repo root) segment by segment, so a glob such as `charts/*/files` works and `*` never crosses a `/`.
# The list is the project's (scripts/ci/shell-lint-relaxed.txt, with a .local.txt next to it when present).
# SHELL_LINT_RELAXED overrides the path.
RELAXED_FILE="${SHELL_LINT_RELAXED:-scripts/ci/shell-lint-relaxed.txt}"
relaxed=()
for list in "${RELAXED_FILE}" "${RELAXED_FILE%.txt}.local.txt"; do
  [[ -f "${list}" ]] || continue
  while IFS= read -r line || [[ -n "${line}" ]]; do
    line="${line//$'\r'/}"
    line="${line#"${line%%[![:space:]]*}"}"
    line="${line%"${line##*[![:space:]]}"}"
    [[ "${line}" == ./?* ]] && line="${line#./}"
    [[ "${line}" == ?*/ ]] && line="${line%/}"
    [[ -z "${line}" || "${line}" == \#* ]] || relaxed+=("${line}")
  done <"${list}"
done

# 0 when DIR ($1) matches the glob PATTERN ($2) with the same number of segments, each matched on its own.
dir_matches() {
  local -a d p
  local i
  IFS=/ read -ra d <<<"$1"
  IFS=/ read -ra p <<<"$2"
  ((${#d[@]} == ${#p[@]})) || return 1
  for i in "${!d[@]}"; do
    # shellcheck disable=SC2053 # the pattern side is a glob on purpose
    [[ "${d[i]}" == ${p[i]} ]] || return 1
  done
}

is_relaxed() {
  local dir r
  dir="$(dirname "$1")"
  for r in ${relaxed[@]+"${relaxed[@]}"}; do
    dir_matches "${dir}" "${r}" && return 0
  done
  return 1
}

# Lint every tracked shell script in a stable order. *.bats are bats/bash, so
# they are parsed with `-s bash`; plain scripts use the default dialect.
# The list is read first and git's status checked: a half-read list must not pass. -z keeps a name with an umlaut or a blank whole.
tracked="$(mktemp)"
trap 'rm -f "${tracked}"' EXIT
git ls-files -z -- '*.sh' '*.bats' | LC_ALL=C sort -z >"${tracked}" || {
  echo "shell-lint: git ls-files failed" >&2
  exit 1
}
mapfile -d '' -t all_files <"${tracked}"
sh_files=() bats_files=()
for f in ${all_files[@]+"${all_files[@]}"}; do
  case "${f}" in
    *.bats) bats_files+=("${f}") ;;
    *) sh_files+=("${f}") ;;
  esac
done

if ((${#sh_files[@]} + ${#bats_files[@]} == 0)); then
  echo "no shell scripts tracked by git" >&2
  exit 1
fi

sh_relaxed=() sh_strict=() bats_relaxed=() bats_strict=()
for f in "${sh_files[@]}"; do
  if is_relaxed "${f}"; then sh_relaxed+=("${f}"); else sh_strict+=("${f}"); fi
done
for f in "${bats_files[@]}"; do
  if is_relaxed "${f}"; then bats_relaxed+=("${f}"); else bats_strict+=("${f}"); fi
done

if ! command -v "${SHELLCHECK_BIN}" >/dev/null 2>&1; then
  echo "shell-lint: ${SHELLCHECK_BIN} not found: run make tools" >&2
  exit 127
fi

# shfmt is needed only when a file is off the relaxed list, so a missing shfmt changes nothing until a folder leaves it.
if ((${#sh_strict[@]} > 0)) && ! command -v "${SHFMT_BIN}" >/dev/null 2>&1; then
  echo "shell-lint: shfmt not found: run make tools" >&2
  exit 127
fi

echo "shellchecking ${#sh_files[@]} *.sh and ${#bats_files[@]} *.bats (default level; .bats parsed as bash)"
if ((${#sh_strict[@]} + ${#bats_strict[@]} > 0)); then
  echo "strict (optional checks${sh_strict[*]:+ + shfmt}): ${#sh_strict[@]} *.sh and ${#bats_strict[@]} *.bats"
fi

if ((${#sh_relaxed[@]} > 0)); then
  "${SHELLCHECK_BIN}" "${sh_relaxed[@]}"
fi
if ((${#sh_strict[@]} > 0)); then
  "${SHELLCHECK_BIN}" -o "${OPTIONAL_CHECKS}" "${sh_strict[@]}"
fi
if ((${#bats_relaxed[@]} > 0)); then
  "${SHELLCHECK_BIN}" -s bash "${bats_relaxed[@]}"
fi
if ((${#bats_strict[@]} > 0)); then
  # bats sets BATS_* and a test file reads many of them, so an unassigned name is no finding here
  "${SHELLCHECK_BIN}" -s bash -o "require-variable-braces" "${bats_strict[@]}"
fi
if ((${#sh_strict[@]} > 0)); then
  "${SHFMT_BIN}" -d -i 2 -ci "${sh_strict[@]}"
fi
