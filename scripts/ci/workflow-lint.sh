#!/usr/bin/env bash
# actionlint or zizmor, with this repository's configuration, over the files that scan_guard.py listed. Run in the
# project's folder; the actions check-workflow-hardening and check-workflows call it.
#
# Usage: workflow-lint.sh actionlint|zizmor LIST_DIR
# EXPECTED_FILES (optional): how many files the list must hold; 0 is then fine. Without it, no file is an error.
# zizmor needs GH_TOKEN, for its online audits.
# Exit codes: 0 clean, 1 not linted, 2 misuse; else the linter's.
set -Eeuo pipefail

own="$(CDPATH='' cd -- "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
die() {
  echo "::error::workflow-lint: $*" >&2
  exit 1
}

case "$#:${1:-}" in
  2:actionlint) list="$2/workflows" ;;
  2:zizmor) list="$2/zizmor-files" ;;
  *)
    echo "usage: workflow-lint.sh actionlint|zizmor LIST_DIR" >&2
    exit 2
    ;;
esac
# A missing shellcheck would be left out by actionlint without a word.
if [[ "$1" == actionlint ]]; then
  [[ -x "${own}/.tools/bin/shellcheck" ]] || die "no shellcheck"
else
  # Without a token zizmor would leave the online audits out.
  [[ -n "${GH_TOKEN:-}" ]] || die "zizmor: no token for the online audits"
fi
[[ -r "${list}" ]] || die "no list of files: ${list}"
mapfile -d '' -t files <"${list}"
if [[ -n "${EXPECTED_FILES+set}" ]]; then
  [[ "${#files[@]}" == "${EXPECTED_FILES}" ]] || die "$1: ${#files[@]} files listed, expected '${EXPECTED_FILES}'"
  ((${#files[@]} > 0)) || {
    echo "workflow-lint: $1: no file to lint"
    exit 0
  }
fi
((${#files[@]} > 0)) || die "$1: no file to lint"
[[ -x "${own}/.tools/bin/$1" ]] || die "no $1"
if [[ "$1" == actionlint ]]; then
  exec "${own}/.tools/bin/actionlint" -config-file "${own}/.github/actionlint.yaml" \
    -shellcheck="${own}/.tools/bin/shellcheck" -pyflakes= "${files[@]}"
fi
exec "${own}/.tools/bin/zizmor" --no-progress --color never --strict-collection --config "$2/zizmor.yml" -- "${files[@]}"
