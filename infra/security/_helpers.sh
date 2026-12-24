#!/usr/bin/env bash
# -----------------------------------------------------------------------------
# _helpers.sh — Shared runtime for the security pipeline scripts.
#
# Sourced (never executed) by:
#   - sbom-generate.sh
#   - scan-licenses.sh
#   - scan-vulnerabilities.sh
#
# Provides:
#   - Error trap handler (trap_err)
#   - Logging helpers whose ANSI colour degrades gracefully on CI
#     (NO_COLOR / non-TTY / dumb TERM), so piped CI logs stay clean text
#   - Pre-flight guards: need_cmd, need_docker_daemon, require_env_vars,
#     assert_non_root — each names ALL the problems at once
#   - A *safe* .env parser (parse, never `source` — no code in the file runs)
#   - Secret masking (mask / mask_conn)
#   - Dry-run-aware command runners (run / run_ro)
#   - Interactive confirmation, including a break-glass variant that --yes
#     (LIB_ASSUME_YES) does NOT satisfy
#   - Banners / phase dividers, and a pass/fail/summary gate for CI
#   - Temp-file cleanup registered against an EXIT trap (signal-safe)
#
# Design rule: every function is safe to call under `set -euo pipefail`, so all
# expansions of possibly-unset variables use a `${VAR:-default}` form.
#
# Usage:
#   source "$(dirname "$0")/_helpers.sh"
#
# Why not scripts/lib/common.sh: this library is a frozen contract that adopted services carry
# with the scripts in this folder, so it must not depend on anything outside the folder.
# -----------------------------------------------------------------------------

# Guard against double-sourcing so re-sourcing stays idempotent.
if [[ -n "${_SEC_HELPERS_SOURCED:-}" ]]; then
  # shellcheck disable=SC2317  # reachable on re-source (this is the idempotent-sourcing guard)
  return 0 2>/dev/null || true
fi
_SEC_HELPERS_SOURCED=1

# These scripts run under bash (#!/usr/bin/env bash). If sourced from a POSIX
# sh, the namerefs and arrays below are a syntax error — say so plainly instead.
# (printf, not error: the logging helpers are defined further down.)
if [[ -z "${BASH_VERSION:-}" ]]; then
  printf '%s\n' "ERROR: _helpers.sh must be sourced from bash." >&2
  exit 1
fi

# ---------- ANSI colors (degrade to nothing on CI) ---------------------------
# Colour is disabled when NO_COLOR is set, when stdout is not a TTY (the CI /
# "piped to a file" case), or when the terminal is "dumb". When disabled every
# colour variable is the empty string, so the existing log/warn/error/success
# helpers — which interpolate these — print clean text with no stray escapes.
if [[ -n "${NO_COLOR:-}" || ! -t 1 || "${TERM:-dumb}" == "dumb" ]]; then
  RED=""; GREEN=""; YELLOW=""; BLUE=""; DIM=""; RESET=""
else
  RED="$(printf '\033[31m')";  GREEN="$(printf '\033[32m')"
  YELLOW="$(printf '\033[33m')"; BLUE="$(printf '\033[34m')"
  DIM="$(printf '\033[2m')";   RESET="$(printf '\033[0m')"
fi

# Timestamps on log lines, toggleable with LIB_TS=0 (handy for golden-file tests).
LIB_TS="${LIB_TS:-1}"

# _ts — the "[HH:MM:SS] " prefix, or nothing when LIB_TS=0.
_ts() {
  [[ "$LIB_TS" == "0" ]] && return 0
  printf '[%s] ' "$(date -u +%H:%M:%S)"
}

# ---------- Hiding registered secrets ----------------------------------------
# A value registered with helpers_redact_add (or helpers_redact_add_url, or loaded by
# safe_load_env under a secret-looking key) is replaced by *** in what log, warn, error,
# success, die and trap_err print. A literal match, longest value first, with a digit
# boundary at a numeric end (10.0.0.1 leaves 10.0.0.11 alone). With nothing registered
# the text is printed as it is and no extra process starts. The values live only in a
# bash array and are matched with bash string operations, so no helper process sees one
# in its arguments. The same rules are in scripts/lib/common.sh, which an adopted copy of
# this folder does not have, so the code is repeated here on purpose.
_SEC_REDACT_VALUES=()   # registered secrets, longest first

# helpers_redact_add VALUE — register a secret. An empty value is ignored; each line of a
# multi-line value of at least LIB_REDACT_MIN_LEN (default 4) characters is registered; a
# shorter single-line value prints a warning, is not registered and returns 1.
helpers_redact_add() {
  local v="${1:-}" min="${LIB_REDACT_MIN_LEN:-4}" part
  [[ -n "${v}" ]] || return 0
  if [[ "${v}" != *$'\n'* ]]; then
    if [[ ${#v} -lt ${min} ]]; then
      warn "helpers_redact_add: value shorter than ${min} characters not registered; it cannot be masked safely"
      return 1
    fi
    _sec_redact_insert "${v}"
    return 0
  fi
  while IFS= read -r part || [[ -n "${part}" ]]; do
    [[ ${#part} -ge ${min} ]] && _sec_redact_insert "${part}"
  done <<<"${v}"
  return 0
}

# _sec_redact_insert V — add V to the array, keeping it longest first and without doubles.
_sec_redact_insert() {
  local v="$1" i
  for ((i = 0; i < ${#_SEC_REDACT_VALUES[@]}; i++)); do
    [[ "${_SEC_REDACT_VALUES[i]}" == "${v}" ]] && return 0
    [[ ${#_SEC_REDACT_VALUES[i]} -lt ${#v} ]] && break
  done
  _SEC_REDACT_VALUES=("${_SEC_REDACT_VALUES[@]:0:i}" "${v}" "${_SEC_REDACT_VALUES[@]:i}")
}

# helpers_redact_add_url URL — register the passwords a URL carries; prints nothing, returns 0, and does nothing
# for a text without ://. The user information ends at the first / ? or # for http and https; for any other
# scheme it is not cut, because SQLAlchemy takes a raw / in a password. The password runs from the first : to the
# first @ and to the last @ (both are registered when they differ). An http(s) user name with no password and 16
# or more characters is a token. The values of the query parameters password, passwd, pwd and sslpassword are
# registered too. Each value is registered as written and URL-decoded; one shorter than the minimum is skipped.
helpers_redact_add_url() {
  local url="${1:-}" scheme rest auth ui q pair k
  [[ "${url}" == *://* ]] || return 0
  scheme="${url%%://*}"; scheme="${scheme,,}"
  rest="${url#*://}"
  q=""; [[ "${rest}" != *\?* ]] || q="${rest#*\?}"
  auth="${rest}"
  if [[ "${scheme}" == http || "${scheme}" == https ]]; then
    auth="${auth%%[/?#]*}"
    q="${q%%#*}"
  fi
  if [[ "${auth}" == *@* ]]; then
    for ui in "${auth%%@*}" "${auth%@*}"; do
      if [[ "${ui}" == *: && "${scheme}" == @(http|https|git+http|git+https) && ${#ui} -gt 16 ]]; then
        _sec_redact_url_value "${ui%:}"
      elif [[ "${ui}" == *:* ]]; then
        _sec_redact_url_value "${ui#*:}"
      elif [[ "${scheme}" == @(http|https|git+http|git+https) && ${#ui} -ge 16 ]]; then
        _sec_redact_url_value "${ui}"
      fi
    done
  fi
  while [[ -n "${q}" ]]; do
    pair="${q%%&*}"
    if [[ "${q}" == *\&* ]]; then q="${q#*&}"; else q=""; fi
    k="${pair%%=*}"; k="${k,,}"
    if [[ "${pair}" == *=* && ( "${k}" == password || "${k}" == passwd || "${k}" == pwd || "${k}" == sslpassword ) ]]; then
      _sec_redact_url_value "${pair#*=}"
    fi
  done
  return 0
}

# _sec_redact_url_value V — register V as written and URL-decoded (a % and two hex digits), each only when long enough.
_sec_redact_url_value() {
  local v="$1" d min="${LIB_REDACT_MIN_LEN:-4}"
  [[ ${#v} -lt ${min} ]] || helpers_redact_add "${v}"
  [[ "${v}" == *%* ]] || return 0
  d="${v//\\/\\\\}"
  d="$(printf '%s' "${d}" | sed -E 's/%([0-9A-Fa-f]{2})/\\x\1/g')"
  d="$(printf '%b' "${d}")"
  [[ ${#d} -lt ${min} ]] || helpers_redact_add "${d}"
  return 0
}

# _sec_redact_line LINE — set REPLY to LINE with every registered value replaced. It finds each
# value's valid places as (start,end) pairs, merges the pairs that overlap or touch, and builds
# the output from slices.
_sec_redact_line() {
  local line="$1" v rest base pre s e first last n i j ts te
  local -a st=() en=()
  for v in "${_SEC_REDACT_VALUES[@]}"; do
    [[ "${line}" == *"${v}"* ]] || continue
    first="${v:0:1}"; last="${v: -1}"
    base=0; rest="${line}"
    while [[ "${rest}" == *"${v}"* ]]; do
      pre="${rest%%"${v}"*}"
      s=$((base + ${#pre})); e=$((s + ${#v}))
      if ! { [[ "${first}" == [0-9] && ${s} -gt 0 && "${line:s-1:1}" == [0-9] ]] \
          || [[ "${last}" == [0-9] && "${line:e:1}" == [0-9] ]]; }; then
        st+=("${s}"); en+=("${e}")
      fi
      base=$((s + 1)); rest="${line:base}"
    done
  done
  n=${#st[@]}
  if [[ ${n} -eq 0 ]]; then REPLY="${line}"; return 0; fi
  for ((i = 1; i < n; i++)); do   # insertion sort by start
    ts="${st[i]}"; te="${en[i]}"; j=$((i - 1))
    while [[ ${j} -ge 0 && ${st[j]} -gt ${ts} ]]; do
      st[j+1]="${st[j]}"; en[j+1]="${en[j]}"; j=$((j - 1))
    done
    st[j+1]="${ts}"; en[j+1]="${te}"
  done
  local out="" pos=0 cs ce
  cs="${st[0]}"; ce="${en[0]}"
  for ((i = 1; i <= n; i++)); do
    if [[ ${i} -lt ${n} && ${st[i]} -le ${ce} ]]; then
      [[ ${en[i]} -le ${ce} ]] || ce="${en[i]}"
      continue
    fi
    out+="${line:pos:cs-pos}***"
    pos="${ce}"
    if [[ ${i} -lt ${n} ]]; then cs="${st[i]}"; ce="${en[i]}"; fi
  done
  REPLY="${out}${line:pos}"
}

# _sec_redact_stream — filter stdin line by line through _sec_redact_line.
_sec_redact_stream() {
  local line
  while IFS= read -r line; do
    _sec_redact_line "${line}"
    printf '%s\n' "${REPLY}"
  done
  if [[ -n "${line}" ]]; then
    _sec_redact_line "${line}"
    printf '%s' "${REPLY}"
  fi
}

# _sec_mask TEXT — set _SM to TEXT with every registered value replaced. Nothing registered: no process.
_SM=""
_sec_mask() {
  _SM="$1"
  [[ ${#_SEC_REDACT_VALUES[@]} -eq 0 ]] || _SM="$(printf '%s' "$1" | _sec_redact_stream)"
}

# _sec_env_register KEY VALUE — register what a loaded .env value may hold that is secret.
# A value that is a URL: its passwords (helpers_redact_add_url), whatever the key. A key that ends in
# OTLP_HEADERS: the value and, per comma part, the text after the first = (without a leading Bearer or Basic).
# A key with a word of PASSWORD, PASSWD, PASS, PWD, TOKEN, SECRET, KEY, APIKEY, DSN, CREDENTIAL: the whole value.
# Never registered: true, false, yes, no, on, off, none, null (any case), and a key that ends in _FILE _DIR _PATH
# _NAME _HEADER _ID _TYPE _ALGORITHM _LENGTH _ENABLED _REQUIRED _SECONDS _MINUTES _HOURS _DAYS _TTL. A value
# shorter than the minimum is skipped, silently: a .env file holds many short values.
_sec_env_register() {
  local key="${1^^}" val="$2" min="${LIB_REDACT_MIN_LEN:-4}" part
  [[ -n "${val}" ]] || return 0
  [[ "${val}" != *://* ]] || helpers_redact_add_url "${val}"
  case "${val,,}" in true|false|yes|no|on|off|none|null) return 0 ;; esac
  case "${key}" in
    *_FILE|*_DIR|*_PATH|*_NAME|*_HEADER|*_ID|*_TYPE|*_ALGORITHM|*_LENGTH|*_ENABLED|*_REQUIRED|*_SECONDS|*_MINUTES|*_HOURS|*_DAYS|*_TTL) return 0 ;;
    *OTLP_HEADERS)
      [[ ${#val} -lt ${min} ]] || helpers_redact_add "${val}"
      while IFS= read -r part; do
        [[ "${part}" == *=* ]] || continue
        part="${part#*=}"; part="${part#Bearer }"; part="${part#Basic }"; part="${part#Bearer%20}"; part="${part#Basic%20}"
        [[ ${#part} -lt ${min} ]] || helpers_redact_add "${part}"
      done <<<"${val//,/$'\n'}"
      return 0 ;;
  esac
  if [[ "${key}" =~ (^|_)(PASSWORD|PASSWD|PASS|PWD|TOKEN|SECRET|KEY|APIKEY|DSN|CREDENTIALS?)S?(_|$) || "${key}" =~ (PASSWORD|PASSWD|TOKEN|SECRET|APIKEY|CREDENTIALS?)S?$ ]]; then
    [[ ${#val} -lt ${min} ]] || helpers_redact_add "${val}"
  fi
  return 0
}

# ---------- Logging helpers --------------------------------------------------
# timestamp — print the UTC time as YYYY-MM-DDTHH:MM:SSZ.
timestamp() { date -u +%Y-%m-%dT%H:%M:%SZ; }

# log MSG... — an info line on stdout (blue); a registered secret in it prints as ***.
# warn and error go to stderr (yellow, red), success to stdout (green); each hides secrets the same way.
# die MSG... — error MSG, then exit 2.
log()     { _sec_mask "$*"; printf '%b%s%s%b\n' "$BLUE"  "$(_ts)" "$_SM" "$RESET"; }
warn()    { _sec_mask "$*"; printf '%b%s%s%b\n' "$YELLOW" "$(_ts)" "$_SM" "$RESET" >&2; }
error()   { _sec_mask "$*"; printf '%b%s%s%b\n' "$RED"   "$(_ts)" "$_SM" "$RESET" >&2; }
success() { _sec_mask "$*"; printf '%b%s%s%b\n' "$GREEN" "$(_ts)" "$_SM" "$RESET"; }
die()     { error "$*"; exit 2; }

# ---------- Error trap handler ----------------------------------------------
# Consumers install with:  trap 'trap_err' ERR
# Fires under `set -e`/`errtrace` when any command fails; names the failing
# script, line and command (a registered secret in the command prints as ***).
# Uses the guarded colour vars, so it is CI-clean too.
trap_err() {
  local rc=$? cmd="${BASH_COMMAND:-<unknown>}"
  _sec_mask "$cmd"
  printf '%b[%s] ERROR @ %s:%d: %s (exit %d)%b\n' \
    "$RED" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
    "${BASH_SOURCE[1]:-}" "${BASH_LINENO[0]}" \
    "$_SM" "$rc" "$RESET" >&2
  exit "$rc"
}

# _join ARGS — comma-join the arguments ("a, b, c"), for the guards below.
_join() {
  local out="" arg
  for arg in "$@"; do out+="${out:+, }${arg}"; done
  printf '%s' "$out"
}

# ---------- Pre-flight guards ------------------------------------------------
# need_cmd CMD... — every command must exist; report all the missing ones.
need_cmd() {
  local c missing=()
  for c in "$@"; do
    command -v "$c" >/dev/null 2>&1 || missing+=("$c")
  done
  (( ${#missing[@]} == 0 )) || die "missing required command(s): $(_join "${missing[@]}")"
}

# need_docker_daemon — die with an actionable message unless the Docker daemon
# is reachable, so a later "cannot connect" is not the first thing the user sees.
need_docker_daemon() {
  local out
  out="$(docker info 2>&1 >/dev/null)" && return 0
  if [[ "$out" == *"permission denied"* ]]; then
    die "permission denied on the Docker socket: $(id -un) is not in the 'docker' group (sudo usermod -aG docker $(id -un))."
  fi
  die "cannot reach the Docker daemon — is it running? (systemctl start docker)"
}

# require_env_vars NAME... — every variable must be set and non-empty; report
# all the missing ones at once rather than failing on the first.
require_env_vars() {
  local name missing=()
  for name in "$@"; do
    [[ -n "${!name:-}" ]] || missing+=("$name")
  done
  (( ${#missing[@]} == 0 )) || die "missing required config value(s): $(_join "${missing[@]}")"
}

# assert_non_root — refuse to run as root while a secrets file is on disk. A
# routine deploy should never be root; override with ALLOW_ROOT=1 only on purpose.
assert_non_root() {
  [[ "${ALLOW_ROOT:-0}" == "1" ]] && return 0
  [[ "$(id -u)" -ne 0 ]] || die "refusing to run as root (set ALLOW_ROOT=1 to override)."
}

# ---------- Temp-file cleanup (signal-safe) ----------------------------------
# Credential helpers write short-lived files holding a token. An explicit `rm`
# covers the happy path and the error path, but not Ctrl-C — so one EXIT trap,
# registered here, covers every exit including a signal.
declare -a _LIB_CLEANUP=()

# lib_cleanup_register PATH — remove PATH (rm -rf) when the script exits, even on a signal.
lib_cleanup_register() { _LIB_CLEANUP+=("$1"); }

# _lib_cleanup_run — the EXIT trap: remove every registered path, then forget them.
_lib_cleanup_run() {
  local path
  for path in "${_LIB_CLEANUP[@]:-}"; do
    [[ -n "$path" ]] && rm -rf "$path"
  done
  _LIB_CLEANUP=()
}
trap _lib_cleanup_run EXIT

# ---------- Secret masking ---------------------------------------------------
# mask VALUE — prove a value exists without revealing it: "supersecret" -> "su****".
mask() {
  local s="$1"
  if [[ -z "$s" || ${#s} -le 4 ]]; then printf '****'; else printf '%s****' "${s:0:2}"; fi
}

# mask_conn CONN — hide the password in a URL:
#   "postgresql://u:p@host/db" -> "postgresql://u:****@host/db"
# The password runs from the first colon of the user information (the user name may be empty)
# to the last @, so it may hold @ and /; the values of the query parameters password, passwd,
# pwd and sslpassword are hidden too. Same result as mask_conn in scripts/lib/common.sh.
mask_conn() {
  printf '%s' "$1" | sed -E -e 's,([?&](password|passwd|pwd|sslpassword)=)[^&]*,\1****,gI' \
    -e 's,(://[^:/]*:).*@,\1****@,'
}

# ---------- Safe .env parser -------------------------------------------------
# safe_load_env FILE ARRNAME — parse KEY=VALUE (optionally `export KEY=VALUE`)
# into the caller's associative array. It does NOT `source` the file, so no
# shell code in it is ever executed: a value like EVIL=$(touch x) is stored
# literally, and a bare command line is skipped. One layer of matching surrounding
# quotes is stripped; an inline `#` is NOT a comment (values legitimately contain
# it), matching docker-compose .env semantics.
#
#   declare -A ENVV=()
#   safe_load_env .env.production ENVV
#
# A value that may be secret is registered for hiding (helpers_redact_add): the passwords of a URL value,
# and the whole value of a key with a word of PASSWORD, PASSWD, PASS, PWD, TOKEN, SECRET, KEY, APIKEY,
# DSN or CREDENTIAL. Flags (true, false...) and keys that end in _FILE, _DIR, _PATH, _NAME, _ID and the like
# are never registered. REGISTRY and GITHUB_REPOSITORY stay readable.
safe_load_env() {
  local file="$1" arrname="${2:-ENVV}"
  [[ -f "$file" ]] || die "env file not found: ${file}"
  local -n _target_arr="$arrname"

  local lineno=0 line key val
  while IFS= read -r line || [[ -n "$line" ]]; do
    lineno=$(( lineno + 1 ))
    line="${line%$'\r'}"                       # tolerate CRLF
    [[ -z "${line// /}" ]] && continue         # blank
    [[ "$line" == \#* ]] && continue           # full-line comment
    line="${line#export }"                     # optional `export` prefix
    [[ "$line" == *=* ]] || { warn "skipping malformed line ${file}:${lineno}"; continue; }
    key="${line%%=*}"; val="${line#*=}"
    key="${key// /}"
    [[ "$key" =~ ^[A-Za-z_][A-Za-z0-9_]*$ ]] \
      || { warn "skipping invalid key ${file}:${lineno} (its text is not printed)"; continue; }
    if   [[ "$val" == \"*\" ]]; then val="${val:1:${#val}-2}"
    elif [[ "$val" == \'*\' ]]; then val="${val:1:${#val}-2}"
    fi
    _target_arr["$key"]="$val"
    _sec_env_register "$key" "$val"
  done < "$file"
}

# ---------- Dry-run-aware command runners ------------------------------------
# Every state-mutating external command goes through `run`, so --dry-run prints
# the exact argv and executes nothing. `run_ro` is the read-only counterpart:
# inspecting state is exactly what a dry run needs to do, so it always executes.
DRY_RUN="${DRY_RUN:-false}"

# run CMD [ARG...] — run CMD; under --dry-run (DRY_RUN=true) print it instead and run nothing.
run() {
  if [[ "$DRY_RUN" == "true" ]]; then
    _sec_mask "$*"; printf '%s⇢ %s\n' "$(_ts)" "$_SM"
    return 0
  fi
  "$@"
}

# run_ro CMD [ARG...] — run CMD even under --dry-run (it only reads).
run_ro() { "$@"; }

# _show_run CMD [ARG...] — print, under a step banner, the *actual* tool command
# the step is about to run (syft <image>, grype sbom:…, osv-scanner …) with its
# resolved argument values, so a run log shows what really executes rather than
# only the `bash scan-*.sh` wrapper line. The precise argv is assembled inside the
# (frozen) scan scripts, which the wrapper cannot see; this reconstructs the
# canonical invocation from the same inputs the wrapper has (image ref, SBOM path,
# repo root, config), so keep each call in step with the script it precedes.
# Suppressed under --dry-run, where `run` already echoes the exact argv it would
# execute. Colours degrade to clean text on CI (see the ANSI block above).
_show_run() {
  [[ "$DRY_RUN" == "true" ]] && return 0
  _sec_mask "$*"; printf '%b%s$ %s%b\n' "$BLUE" "$(_ts)" "$_SM" "$RESET"
}

# ---------- Interactive confirmation -----------------------------------------
# confirm PROMPT — for anything that touches live infrastructure. Bypassed by
# LIB_ASSUME_YES (how CI calls it, i.e. --yes); refuses a non-interactive stdin
# otherwise, and always succeeds under --dry-run since nothing happens anyway.
LIB_ASSUME_YES="${LIB_ASSUME_YES:-false}"

confirm() {
  local prompt="$1"
  if [[ "$DRY_RUN" == "true" ]]; then
    _sec_mask "$prompt"; printf '%s⇢ (dry-run) would confirm: %s\n' "$(_ts)" "$_SM"
    return 0
  fi
  [[ "$LIB_ASSUME_YES" == "true" ]] && return 0
  if [[ ! -t 0 ]]; then
    die "refusing to proceed without confirmation on a non-interactive stdin (pass --yes)."
  fi
  local answer=""
  _sec_mask "$prompt"; printf '⚠  %s [y/N] ' "$_SM" >&2
  read -r answer <&2 || answer="n"
  case "${answer,,}" in
    y|yes) return 0 ;;
    *)     warn "aborted by user"; return 1 ;;
  esac
}

# confirm_break_glass VAR PROMPT — a confirmation that LIB_ASSUME_YES (--yes)
# does NOT satisfy, for the paths that knowingly ship something unverified. If
# --yes covered these, the safe path and the unsafe one would be one keystroke
# apart in an automated context. Consent is either spelling out the named VAR
# (VAR=1) or typing YES interactively.
confirm_break_glass() {
  local var="$1" prompt="$2"
  if [[ "$DRY_RUN" == "true" ]]; then
    _sec_mask "$prompt"; printf '%s⇢ (dry-run) would require break-glass consent: %s\n' "$(_ts)" "$_SM"
    return 0
  fi
  if [[ "${!var:-}" == "1" ]]; then
    warn "${var}=1 — proceeding without the usual guarantee."
    return 0
  fi
  if [[ ! -t 0 ]]; then
    die "refusing on a non-interactive stdin. --yes does not cover this; set ${var}=1 to mean it."
  fi
  local answer=""
  _sec_mask "$prompt"; printf '⚠  %s\n' "$_SM" >&2
  printf 'type YES to proceed: ' >&2
  read -r answer <&2 || answer=""
  [[ "$answer" == "YES" ]] && return 0
  warn "aborted — not confirmed"
  return 1
}

# ---------- Banners / phase dividers -----------------------------------------
_SEC_WIDTH=68

# _bar N — N box-drawing dashes, and nothing for N <= 0 (an unguarded `seq 1 0`
# would print one stray dash).
_bar() {
  local n="$1"
  (( n > 0 )) || return 0
  printf '━%.0s' $(seq 1 "$n")
}

# lib_banner TITLE [SUBTITLE] — a framed header, fixed width so it stays aligned
# in a CI log.
lib_banner() {
  local title="$1" subtitle="${2:-}"
  printf '%s┏━ %s%s %s\n'   "$DIM" "$title" "$(_bar $(( _SEC_WIDTH - ${#title} - 4 )))" "$RESET"
  [[ -n "$subtitle" ]] && printf '%s┃ %s%s\n' "$DIM" "$subtitle" "$RESET"
  printf '%s┗%s%s\n\n' "$DIM" "$(_bar "$_SEC_WIDTH")" "$RESET"
}

# lib_sep LABEL — opens each phase.
lib_sep() {
  local label="$1"
  printf '\n%s━━━ %s %s%s\n' "$DIM" "$label" "$(_bar $(( _SEC_WIDTH - ${#label} - 5 )))" "$RESET"
}

# ---------- pass / fail / summary gate ---------------------------------------
# A script records each step with pass/fail and ends with `summary`, which prints
# the lists and returns non-zero if anything failed — so it composes into a CI gate.
declare -a _LIB_PASSED=() _LIB_FAILED=() _LIB_SKIPPED=()

# pass NAME — record a passed step and print PASS.
# fail NAME — record a failed step and print FAIL (summary returns non-zero).
pass()    { _LIB_PASSED+=("$1");  success "PASS     $1"; }
fail()    { _LIB_FAILED+=("$1");   error  "FAIL     $1"; }
# skipped — an advisory layer did not run (its tool was unavailable). It is neither a
# pass nor a fail: it never gates (return stays 0), but it is listed so a "no coverage"
# gap is visible, never buried as a green PASS.
skipped() { _LIB_SKIPPED+=("$1"); warn "SKIPPED  $1 (advisory layer not run — no coverage)"; }

# _skipped_scan OUT_DIR TOOL REASON — degrade an advisory scan to an honest SKIPPED
# verdict when its tool could not be made available: write report.json {status:SKIPPED}
# and warn once. Callers exit 0 after this (advisory — a skipped layer is a visible gap,
# never a gate and never a silent green).
_skipped_scan() {
  local out_dir="$1" tool="$2" reason="$3"
  mkdir -p "$out_dir"
  jq -n --arg t "$tool" --arg r "$reason" \
    '{tool:$t, status:"SKIPPED", reason:$r}' > "$out_dir/report.json"
  warn "⚠ $tool unavailable — scan SKIPPED: $reason"
}

# summary — print the passed, skipped and failed lists; return 1 when a step failed.
summary() {
  lib_sep "summary"
  if (( ${#_LIB_PASSED[@]} > 0 )); then
    success "passed: $(_join "${_LIB_PASSED[@]}")"
  fi
  if (( ${#_LIB_SKIPPED[@]} > 0 )); then
    warn "skipped: $(_join "${_LIB_SKIPPED[@]}")"
  fi
  if (( ${#_LIB_FAILED[@]} > 0 )); then
    error "failed: $(_join "${_LIB_FAILED[@]}")"
    return 1
  fi
  [[ "$DRY_RUN" == "true" ]] && warn "dry-run: nothing was executed"
  return 0
}

# ---------- (existing) config loader + output resolution ---------------------
# Reads a yq expression from the YAML config file. Falls back gracefully if yq
# is unavailable.
CONFIG_FILE="${CONFIG_FILE:-infra/security/config.yaml}"
cfg() {
  # An `if`, not `command -v yq && yq … || true`: `A && B || C` is not
  # if-then-else (C runs when A is true and B fails — SC2015). Best-effort read:
  # print the value when yq exists, otherwise nothing; always exit 0.
  if command -v yq >/dev/null 2>&1; then
    yq -r "$1" "$CONFIG_FILE" 2>/dev/null || true
  fi
}

# Resolves SEC_OUTPUT_DIR from config.yaml, falling back to "output/security".
# Callers may override via the SEC_OUTPUT_DIR environment variable.
resolve_sec_output_dir() {
  if [[ -n "${SEC_OUTPUT_DIR:-}" ]]; then
    return
  fi
  SEC_OUTPUT_DIR="$(cfg '.output.base')"
  # An `if`, not `[[ -z ]] && X=...`: the latter is the last statement of this
  # function, and under `set -e` a false `[[ ]]` there trips the ERR trap (a
  # long-standing bash gotcha for `cmd && assign` as a function's final
  # statement). This makes the shared runtime safe to call from a consumer that
  # runs `set -Eeuo pipefail`, which is every one of them.
  if [[ -z "$SEC_OUTPUT_DIR" ]]; then
    SEC_OUTPUT_DIR="output/security"
  fi
}
