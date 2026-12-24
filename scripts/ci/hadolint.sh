#!/usr/bin/env bash
# hadolint.sh — lint every tracked Dockerfile of the project in PROJECT_ROOT (default: the current folder).
# Uses .hadolint.yaml in that folder when present.
#
# Which names count: a tracked `Dockerfile*` or `Containerfile*` in any folder, `*.Dockerfile` and `*.dockerfile`
# (the base image check reads the same forms). Docs named like a Dockerfile (Dockerfile-notes.md, .markdown, .txt,
# .rst, .adoc) are not linted.
#
# Usage: hadolint.sh [-h|--help]
# Exit codes: 0 every Dockerfile passed; 1 none is tracked, or git failed; the exit code of hadolint when it
# fails; 2 misuse or a PROJECT_ROOT that is no folder; 127 a tool is missing; 130 on INT; 143 on TERM.
set -Eeuo pipefail
set -o errtrace

own="$(CDPATH='' cd -- "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck source=/dev/null
source "${own}/scripts/lib/common.sh"
trap 'lib_err_trap "hadolint" "${LINENO}" "${BASH_COMMAND}" "$?"' ERR

usage() { sed -n '/^# Usage:/,/^# fails;/s/^# \{0,1\}//p' "${BASH_SOURCE[0]}"; }
case "${1:-}" in
  "") ;;
  -h | --help)
    usage; exit 0
    ;;
  *)
    echo "hadolint: unexpected argument: $1" >&2
    usage >&2; exit 2
    ;;
esac
(($# <= 1)) || {
  echo "hadolint: unexpected argument: $2" >&2
  usage >&2; exit 2
}

PROJECT_ROOT="${PROJECT_ROOT:-.}"
if [[ ! -d "${PROJECT_ROOT}" ]]; then
  echo "hadolint: PROJECT_ROOT is not a folder: ${PROJECT_ROOT}" >&2
  exit 2
fi
export PATH="${own}/.tools/bin:${PATH}"
need_tool hadolint git sort mktemp
CDPATH='' cd -- "${PROJECT_ROOT}"

# The names come NUL-separated (-z): git would quote a name with a non-ASCII letter otherwise.
work="$(mktemp -d)"
exit_hook_add rm -rf "${work}"
git_rc=0
git ls-files -z -- 'Dockerfile*' '*/Dockerfile*' 'Containerfile*' '*/Containerfile*' '*.Dockerfile' '*.dockerfile' >"${work}/raw" || git_rc=$?
if ((git_rc != 0)); then
  echo "hadolint: git ls-files failed (exit ${git_rc}); is this a git checkout?" >&2
  exit 1
fi
LC_ALL=C sort -zu "${work}/raw" >"${work}/sorted"
mapfile -d '' -t listed <"${work}/sorted"
files=()
for f in ${listed[@]+"${listed[@]}"}; do
  [[ "${f}" =~ \.(md|markdown|txt|rst|adoc)$ ]] || files+=("${f}")
done
if ((${#files[@]} == 0)); then
  echo "hadolint: no tracked Dockerfiles" >&2
  exit 1
fi
echo "hadolint: ${#files[@]} Dockerfile(s)"
lint_rc=0
hadolint "${files[@]}" || lint_rc=$? # hadolint's own report and exit code are the verdict
exit "${lint_rc}"
