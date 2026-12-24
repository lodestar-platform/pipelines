#!/usr/bin/env bash
# =============================================================================
# CI Check: Validate Secret Templates
# =============================================================================
# Ensures that Secret templates contain only placeholder values and not real secrets. Fails the CI job
# if a real value is detected. It scans PROJECT_ROOT (default: the current folder).
#
# This script lists every *.yaml, *.yml and *.tpl file (any letter case) outside VCS, build caches,
# .tools and .worktrees, and prints the summary. scripts/ci/check_secrets.py reads them (python3 -I,
# standard library only; no python3 is exit 127). It reads text by lines and indentation, and renders
# nothing. A file that is not UTF-8 fails the check with its name.
#
# What is read: a file whose name holds "secret", or that names the kind Secret or SecretList. In it, a
# document is checked when a kind: line at its lowest indentation is Secret (another kind beside it in
# an if/else does not take it out) or when it names no kind; in a kind List, an item whose own kind is
# Secret; in a SecretList, every item. A document in flow style or JSON that names such a kind is a
# hit: write it as block YAML. Checked: every value under its stringData: and data: maps, at the
# indentation of kind:. A flow map passes only when empty or only placeholders.
#
# The rule: under a key that names a secret no fixed text may be part of the value. A key names a secret
# by its words (split at _ - . and camel case): a word that holds PASSWORD, PASSWD, PASSPHRASE, TOKEN,
# SECRET or CREDENTIAL, or ends with PASS, PWD, DSN, KEY or KEYS. The value is read with every {{ ... }} masked and
# the outer quotes off; what is left must be empty, null, ~ or a REPLACE_WITH_* word, or only
# expressions. Inside an expression every quoted string is a value, unless it is a message, a lookup
# key or a comparison (required, include, index, eq ...), a printf format with no text, or empty or a
# placeholder; a function this check does not know counts as a value. In a dict or list handed to
# include or template only a value under a password-like key (PASSWORD, PASSWD, PWD, PASS, TOKEN,
# CREDENTIAL, or exactly value, default or defaultValue) counts, and so it is in a dict whose field is
# used ($auth.password), where the key of that field counts too; a .Files path and the new text of a
# replace without letters or digits are harmless, and so is the message of required and fail. A
# variable ($p := ...) used by such a key is judged the same way. A URL is judged under every key: no text between the first colon
# of its user information and the @, none in a parameter (?name= or ;name=) that names a secret; the
# user, host, port and database are free. The one exception: in a web URL (http, https, git+http,
# git+https, or a scheme that may become one, such as `{{ .Values.scheme }}`) with no password (or a
# blank one), the user name is a token and is judged like a password: an expression, or a
# REPLACE_WITH_* placeholder as an argument or default, passes. With a password the user name stays
# free. A literal password such as `https://{{ token }}:x-oauth-basic@host` is refused: write
# `https://x-access-token:{{ token }}@host`. What to write
# instead: {{ .Values.x }}, {{ required "set it" .Values.x }}, a REPLACE_WITH_* placeholder, or one key
# per line.
#
# Not seen: a value in values.yaml (gitleaks reads it), a number without quotes, a value that another
# template file defines, an expression with a default inside a block scalar such as `config.yaml: |`,
# a plain string in a list handed to include, a literal, a default or a variable below a dict key outside
# the list above (`dict "text" $p`, also when a variable holds that dict), a token in the path of a URL
# under a key that names no secret, or beside an expression in a URL (or a printf format) written in
# place under a URL or DSN key that does (`SLACK_TOKEN_URL: https://hooks.example/VALUE/{{ .Values.x }}`), `set $conf.auth "password" "VALUE"`,
# `default "user:VALUE"` in front of the @ of another URL under a key that names no secret, a web
# URL password that is an expression which is always empty (`%s` filled with ""), a token as the user name
# when one branch of the scheme is fixed and no web scheme (`{{ if .Values.ssh }}ssh{{ else }}{{ .Values.scheme }}{{ end }}://VALUE@host`),
# `{{- with .Values.p | default "VALUE" }}` above `{{ . }}`, and a URL password that starts with digits
# followed by /, ?, # or ;name=. A template this check cannot read (an empty command in a pipe, brackets
# nested over 64 levels, a NUL byte) fails the check with its file name; the other files are still read.
# Only a value of a Secret, or a variable set in a file that has one, is read as an expression: anything
# else cannot fail the check that way.
#
# A variable that holds a URL with a password is read like the URL written under the key.
#
# Refused although it is harmless: a variable that holds only the name of a key (`$key := "password"`,
# then `index $secret.data $key` under such a key). Write the entry's name in place:
# `index $secret.data "password"`. Under a key that names a secret, a format in a variable with a fixed
# path or a literal argument (`DB_DSN: {{ printf $fmt ... }}` with the database name in $fmt): write the
# format in place. A text that goes through both printf and tpl in one variable: use one of the two.
# A variable that is wrapped with printf from itself more than once, also in the two branches of an
# if/else (`$auth = printf "default:%s@" $auth`): give the result a name of its own.
#
# A hit is reported by file and line only. The CI log is public to anyone who can read the run, and on
# a line inside a multi-line value even the text before a colon is part of the value. A file that
# cannot be read fails the check with its name.
# =============================================================================

set -Eeuo pipefail
set -o errtrace

usage() {
  printf '%s\n' 'usage: check-secrets.sh [-h]' \
    '  Checks the secret templates under PROJECT_ROOT (default: the current folder) for real values; no argument.' \
    '  Exit codes: 0 all placeholders (or no secret file), 1 a real value, an unreadable file or a failed run,' \
    '  2 wrong use or a PROJECT_ROOT that is no folder, 127 python3 is missing.'
}
if (($# > 0)); then
  case "$1" in
    -h | --help)
      usage; exit 0
      ;;
    *)
      usage >&2; exit 2
      ;;
  esac
fi

PROJECT_ROOT="${PROJECT_ROOT:-.}"
if [[ ! -d "${PROJECT_ROOT}" ]]; then
  echo "check-secrets: PROJECT_ROOT is not a folder: ${PROJECT_ROOT}" >&2
  exit 2
fi

echo "== Checking secret templates for real values =="

# The tool check comes before the library, which needs `dirname`: a PATH without tools still ends with 127.
if ! command -v python3 >/dev/null 2>&1; then
  echo "::error::check-secrets: python3 is missing, so nothing was checked" >&2
  exit 127
fi
here="$(CDPATH='' cd -- "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=/dev/null
source "${here}/../lib/common.sh"
trap 'lib_err_trap "check-secrets" "${LINENO}" "${BASH_COMMAND}" "$?"' ERR
reader="${here}/check_secrets.py"
CDPATH='' cd -- "${PROJECT_ROOT}"

# .local is a scratch folder of the project (git-ignored). Tests make and remove folders in it, and find fails on one
# that vanishes while it walks.
# The file list is written to a temp file first, so a find failure (an unreadable directory) is seen
# and fails the check instead of leaving files unread. NUL-separated names are whitespace-safe (P-L4).
list="$(mktemp)"
exit_hook_add rm -f "${list}"
find_err="$(mktemp)"
exit_hook_add rm -f "${find_err}"
find_rc=0
find . \
  \( \
  -name .git -o \
  -name node_modules -o \
  -name .venv -o \
  -name .ruff_cache -o \
  -name .pytest_cache -o \
  -name .mypy_cache -o \
  -name .local -o \
  -name .tools -o \
  -name .worktrees \
  \) -prune -o \
  -type f \( -iname '*.yaml' -o -iname '*.yml' -o -iname '*.tpl' \) -print0 >"${list}" 2>"${find_err}" || find_rc=$?
if ((find_rc != 0)); then
  msg="$(tr '\n' ' ' <"${find_err}")"
  echo "::error::check-secrets: find failed (exit ${find_rc}), so not every file was checked: ${msg% }" >&2
  exit 1
fi

rc=0
python3 -I "${reader}" <"${list}" || rc=$?

case "${rc}" in
  0)
    echo "✅ All secret templates contain only placeholder values."
    ;;
  12)
    echo "No secret files found. Skipping check."
    ;;
  10)
    echo ""
    echo "❌ Secret validation FAILED. Real values detected in secret templates."
    echo "   Please use placeholder values (REPLACE_WITH_*) or sealed-secrets/ESO."
    exit 1
    ;;
  11)
    echo ""
    echo "❌ Secret validation FAILED. A file could not be read, so it was not checked."
    exit 1
    ;;
  *)
    echo "::error::check-secrets: the reader failed (exit ${rc}), so nothing was checked" >&2
    exit 1
    ;;
esac
exit 0
