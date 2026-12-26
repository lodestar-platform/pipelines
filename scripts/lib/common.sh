# shellcheck shell=bash
# lib/common.sh: sourced by the scripts, never run.

# err MSG: one error line on stderr; a GitHub annotation when it runs in Actions.
err() {
  if [[ "${GITHUB_ACTIONS:-}" == true ]]; then
    printf '::error::%s: %s\n' "${0##*/}" "$*" >&2
  else
    printf '%s: %s\n' "${0##*/}" "$*" >&2
  fi
}

# die MSG: err, then exit 1.
die() {
  err "$@"
  exit 1
}

# The rest is copied from the template's scripts/lib/common.sh, for the gates in scripts/ci/.

if [ "${BASH_VERSINFO:-0}" -lt 4 ]; then
  echo "${0##*/}: needs bash 4 or newer, this is ${BASH_VERSION:+bash }${BASH_VERSION:-a shell that is not bash} (on macOS: brew install bash, then run it with that bash)" >&2
  exit 2
fi

if [[ -n "${NO_COLOR:-}" || ! -t 1 || "${TERM:-dumb}" == "dumb" ]]; then
  _LIB_COLOR=0
else
  _LIB_COLOR=1
fi

# shellcheck disable=SC2034  # the block is the template's; not every colour is used here
if [[ "${_LIB_COLOR}" -eq 1 ]]; then
  C_RED="$(printf '\033[31m')"
  C_GREEN="$(printf '\033[32m')"
  C_YEL="$(printf '\033[33m')"
  C_BLU="$(printf '\033[34m')"
  C_MAG="$(printf '\033[35m')"
  C_CYN="$(printf '\033[36m')"
  C_DIM="$(printf '\033[2m')"
  C_BLD="$(printf '\033[1m')"
  C_RST="$(printf '\033[0m')"
else
  C_RED=""
  C_GREEN=""
  C_YEL=""
  C_BLU=""
  C_MAG=""
  C_CYN=""
  C_DIM=""
  C_BLD=""
  C_RST=""
fi

LIB_TS="${LIB_TS:-1}"

_lib_ts() {
  [[ "${LIB_TS}" == "0" ]] && return 0
  printf '%s%s%s ' "${C_DIM}" "$(date -u +%H:%M:%SZ)" "${C_RST}"
}

_LIB_REDACT_VALUES=() # registered secrets, longest first (redact_add)

# _lib_mask TEXT — sets _LM to TEXT with every registered value replaced. Nothing registered: no process.
_lib_mask() {
  _LM="$1"
  [[ ${#_LIB_REDACT_VALUES[@]} -eq 0 ]] || _LM="$(printf '%s' "$1" | redact_stream)"
}

log_err() {
  _lib_mask "$*"
  printf '%s%s❌ %s%s\n' "$(_lib_ts)" "${C_RED}" "${_LM}" "${C_RST}" >&2
}

# ERR-trap reporter (S50): names the script, the line and the failing command.
# The line is the first frame outside scripts/lib/*.sh (BASH_SOURCE/BASH_LINENO), so a
# failure inside a wrapper (run) names the caller's line, and the wrapper's argv is
# printed expanded and quoted, never its source text "$@". The command goes through
# redact_stream. Call it as: trap 'lib_err_trap "name" "${LINENO}" "${BASH_COMMAND}" "$?"' ERR
lib_err_trap() {
  local rc_now=$?
  local script="${1:-<script>}" line="${2:-?}" cmd="${3:-<unknown>}" rc="${4:-${rc_now}}"
  local i arg quoted
  if _lib_is_lib_file "${BASH_SOURCE[1]:-}"; then
    for ((i = 2; i < ${#BASH_SOURCE[@]}; i++)); do
      _lib_is_lib_file "${BASH_SOURCE[i]}" && continue
      line="${BASH_LINENO[i - 1]}"
      break
    done
  fi
  if [[ ("${cmd}" == '"$@"' || "${cmd}" == 'bash -c "$*"') && ${#_LIB_WRAP_ARGV[@]} -gt 0 ]]; then
    cmd=""
    for arg in "${_LIB_WRAP_ARGV[@]}"; do # redact each argument, then quote it
      if [[ ${#_LIB_REDACT_VALUES[@]} -gt 0 ]]; then arg="$(printf '%s' "${arg}" | redact_stream)"; fi
      printf -v quoted '%q' "${arg}"
      cmd+="${quoted//\\\*\\\*\\\*/***} "
    done
    cmd="${cmd% }"
  elif [[ ${#_LIB_REDACT_VALUES[@]} -gt 0 ]]; then
    cmd="$(printf '%s' "${cmd}" | redact_stream)"
  fi
  log_err "failed at ${script}:${line} (exit ${rc}): ${cmd}"
}

_LIB_SRC_PREFIX="${BASH_SOURCE[0]%/*}/"
[[ "${BASH_SOURCE[0]}" == */* ]] || _LIB_SRC_PREFIX="./"

_lib_is_lib_file() {
  [[ -n "${1:-}" && "$1" == "${_LIB_SRC_PREFIX}"* ]]
}

# ---------------------------------------------------------------------------
# Output and UI (S20-S28). Additive: the log_* helpers above are unchanged.
# All of these write for people on stderr (S20); stdout stays for data.
#
# _lib_ascii — true when glyphs fall back to ASCII (S21): LIB_ASCII=1, or the
# effective locale (LC_ALL, else LC_CTYPE, else LANG; empty counts as C) is not UTF-8.
# _lib_glyph KIND — the glyph for ok|fail|warn|cmd: ✓ ✗ ⚠ ▶, or ok x ! > in ASCII.
# _lib_oneline TEXT — sets REPLY to TEXT with CR dropped and each LF followed by two
# spaces, so no printed line can start with "::" (a workflow-command injection).
# _lib_display TEXT — sets REPLY to TEXT for people (S93): the repo root removed from
# paths, $HOME written ~, registered secrets masked (S40).
# _lib_annotate KIND MSG — under GITHUB_ACTIONS=true prints ::error:: / ::warning::
# with MSG escaped (% -> %25, CR -> %0D, LF -> %0A) so it cannot inject a command.
# ---------------------------------------------------------------------------
_lib_ascii() {
  local loc="${LC_ALL:-${LC_CTYPE:-${LANG:-}}}"
  [[ "${LIB_ASCII:-0}" == "1" ]] && return 0
  [[ "${loc,,}" == *utf-8* || "${loc,,}" == *utf8* ]] || return 0
  return 1
}

_lib_glyph() {
  if _lib_ascii; then
    case "$1" in ok) printf 'ok' ;; fail) printf 'x' ;; warn) printf '!' ;; *) printf '>' ;; esac
  else
    case "$1" in ok) printf '✓' ;; fail) printf '✗' ;; warn) printf '⚠' ;; *) printf '▶' ;; esac
  fi
}

_lib_oneline() {
  REPLY="${1//$'\r'/}"
  REPLY="${REPLY//$'\n'/$'\n'  }"
}

_lib_display() {
  local s="$1" tilde='~'
  [[ -z "${LIB_REPO_ROOT:-}" ]] || s="${s//"${LIB_REPO_ROOT}/"/}"
  if [[ -n "${HOME:-}" && "${HOME}" != "/" && "${s}" == *"${HOME}"* ]]; then
    # only at a boundary: the next character is not [A-Za-z0-9._-] (or the end), so /home/u2 and /home/u.bak stay
    local rest="${s}" out="" after
    while [[ "${rest}" == *"${HOME}"* ]]; do
      out+="${rest%%"${HOME}"*}"
      after="${rest#*"${HOME}"}"
      if [[ -z "${after}" || "${after:0:1}" != [A-Za-z0-9._-] ]]; then out+="${tilde}"; else out+="${HOME}"; fi
      rest="${after}"
    done
    s="${out}${rest}"
  fi
  if [[ ${#_LIB_REDACT_VALUES[@]} -gt 0 ]]; then s="$(printf '%s' "${s}" | redact_stream)"; fi
  REPLY="${s}"
}

_lib_annotate() {
  [[ "${GITHUB_ACTIONS:-}" == "true" ]] || return 0
  local m="$2"
  m="${m//'%'/%25}"
  m="${m//$'\r'/%0D}"
  m="${m//$'\n'/%0A}"
  printf '::%s::%s\n' "$1" "${m}" >&2
}

# fail MSG — "✗ MSG" in red on stderr; under Actions also an ::error:: annotation.
# It only reports: it does not exit (use die for that). Say the fix in MSG (S28).
fail() {
  local m
  _lib_display "$*"
  m="${REPLY}"
  _lib_oneline "${m}"
  printf '%s%s%s %s%s\n' "$(_lib_ts)" "${C_RED}" "$(_lib_glyph fail)" "${REPLY}" "${C_RST}" >&2
  _lib_annotate error "${m}"
}

# need_tool NAME... (S30) — every external tool must be on PATH. A ✗ line names ALL the
# missing ones and the fix (make tools), then exit 127. need_cmd above does the same with its own message.
need_tool() {
  local t missing=()
  for t in "$@"; do
    command -v "${t}" >/dev/null 2>&1 || missing+=("${t}")
  done
  [[ ${#missing[@]} -eq 0 ]] && return 0
  fail "missing tool(s): ${missing[*]}; run make tools"
  exit 127
}

_LIB_WRAP_ARGV=()

_LIB_EXIT_HOOKS=()
_LIB_EXIT_HOOKS_RAN=0
_LIB_EXIT_RC=

exit_hook_add() {
  [[ $# -ge 1 && -n "$1" ]] || die "exit_hook_add: a command or function name is required"
  local sig existing hook
  if [[ ${#_LIB_EXIT_HOOKS[@]} -eq 0 ]]; then
    for sig in EXIT INT TERM HUP; do
      existing="$(trap -p "${sig}")"
      # `trap -- '' SIG` is a signal ignored at entry (nohup, a background start): not ours to refuse.
      if [[ -n "${existing}" && "${existing}" != "trap -- '' "* ]]; then
        log_err "exit_hook_add: ${sig} already has a trap; register cleanup with exit_hook_add instead (S51)"
        exit 2
      fi
    done
    trap '_lib_exit_hooks_run' EXIT
    trap '_lib_exit_hooks_signal 130' INT
    trap '_lib_exit_hooks_signal 143' TERM
    trap '_lib_exit_hooks_signal 129' HUP
  fi
  if [[ $# -eq 1 ]]; then hook="$1"; else printf -v hook '%q ' "$@"; fi
  _LIB_EXIT_HOOKS+=("${hook}")
}

_lib_exit_hooks_run() {
  local rc=$? i
  : "${_LIB_EXIT_RC:=${rc}}" # summary reads it (S26); the signal path has set it already
  [[ "${_LIB_EXIT_HOOKS_RAN}" -eq 0 ]] || return "${rc}"
  _LIB_EXIT_HOOKS_RAN=1
  trap '' INT TERM HUP
  set +e
  trap - ERR
  for ((i = ${#_LIB_EXIT_HOOKS[@]} - 1; i >= 0; i--)); do
    (
      set +e
      trap - ERR INT TERM HUP
      eval "${_LIB_EXIT_HOOKS[i]}"
    ) || true
  done
  return "${rc}"
}

_lib_exit_hooks_signal() {
  _LIB_EXIT_RC="$1"
  _lib_exit_hooks_run
  exit "$1"
}

# _lib_redact_line LINE — sets REPLY to LINE with every registered value replaced.
# Finds each value's valid occurrences as (start,end) pairs, merges the pairs that
# overlap or touch, and builds the output from slices (no per-character work).
_lib_redact_line() {
  local line="$1" v rest base pre s e first last n i j ts te
  local -a st=() en=()
  for v in "${_LIB_REDACT_VALUES[@]}"; do
    [[ "${line}" == *"${v}"* ]] || continue
    first="${v:0:1}"
    last="${v: -1}"
    base=0
    rest="${line}"
    while [[ "${rest}" == *"${v}"* ]]; do
      pre="${rest%%"${v}"*}"
      s=$((base + ${#pre}))
      e=$((s + ${#v}))
      if ! { [[ "${first}" == [0-9] && ${s} -gt 0 && "${line:s-1:1}" == [0-9] ]] ||
        [[ "${last}" == [0-9] && "${line:e:1}" == [0-9] ]]; }; then
        st+=("${s}")
        en+=("${e}")
      fi
      base=$((s + 1))
      rest="${line:base}"
    done
  done
  n=${#st[@]}
  if [[ ${n} -eq 0 ]]; then
    REPLY="${line}"; return 0
  fi
  for ((i = 1; i < n; i++)); do # insertion sort by start
    ts="${st[i]}"
    te="${en[i]}"
    j=$((i - 1))
    while [[ ${j} -ge 0 && ${st[j]} -gt ${ts} ]]; do
      st[j + 1]="${st[j]}"
      en[j + 1]="${en[j]}"
      j=$((j - 1))
    done
    st[j + 1]="${ts}"
    en[j + 1]="${te}"
  done
  local out="" pos=0 cs ce
  cs="${st[0]}"
  ce="${en[0]}"
  for ((i = 1; i <= n; i++)); do
    if [[ ${i} -lt ${n} && ${st[i]} -le ${ce} ]]; then
      [[ ${en[i]} -le ${ce} ]] || ce="${en[i]}"
      continue
    fi
    out+="${line:pos:cs-pos}***"
    pos="${ce}"
    if [[ ${i} -lt ${n} ]]; then
      cs="${st[i]}"
      ce="${en[i]}"
    fi
  done
  REPLY="${out}${line:pos}"
}

redact_stream() {
  local line
  while IFS= read -r line; do
    _lib_redact_line "${line}"
    printf '%s\n' "${REPLY}"
  done
  if [[ -n "${line}" ]]; then
    _lib_redact_line "${line}"
    printf '%s' "${REPLY}"
  fi
}

# The release name from the project's project.yaml (LIB_REPO_ROOT is the project), for kubeconform.sh.
lib_release_name_ok() { [[ "$1" =~ ^[a-z]([-a-z0-9]{0,39}[a-z0-9])?$ ]]; }

lib_project_read() {
  local file="${1:-${LIB_REPO_ROOT}/project.yaml}" line key value item items number=0 sq="'" seen
  local skip='^[[:space:]]*(#.*)?$' after='([[:space:]]+#.*)?[[:space:]]*$'
  local scalar="^(\"[^\"]*\"|${sq}[^${sq}]*${sq}|[^][:space:]\"${sq}#[][^[:space:]\"${sq}#]*)${after}"
  local list="^\\[([^][#]*)\\]${after}" entry='^[A-Za-z0-9_][A-Za-z0-9._-]*(/[A-Za-z0-9_][A-Za-z0-9._-]*)*$'
  LIB_PROJECT_NAME=""
  # Read and checked by scripts/plan_run.py, scripts/suites.py and scripts/chart_settings.py; their values may be nested.
  local nested=false
  for key in name profile frontends dockerfiles docs_site manifest_folders kind_suites live_suites chart; do
    printf -v "LIB_PROJECT_${key}" '%s' ""
    printf -v "LIB_PROJECT_LINE_${key}" '%s' ""
  done
  [[ -f "${file}" && -r "${file}" ]] ||
    LIB_EXIT=2 die "${file}: not found or not readable; it holds the project's name: name: <release name>"
  while IFS= read -r line || [[ -n "${line}" ]]; do
    number=$((number + 1))
    line="${line%$'\r'}"
    [[ ! "${line}" =~ ${skip} ]] || continue
    [[ "${nested}" != true || ! "${line}" =~ ^([[:space:]]|-[[:space:]]) ]] || continue
    nested=false
    if [[ "${line}" =~ ^(manifest_folders|kind_suites|live_suites|chart):([[:space:]]*([[{].*)?)$ ]]; then
      seen="LIB_PROJECT_LINE_${BASH_REMATCH[1]}" nested=true
      [[ -z "${!seen}" ]] || LIB_EXIT=2 die "${file}:${number}: ${BASH_REMATCH[1]} is there twice"
      printf -v "${seen}" '%s' "${number}"
      continue
    fi
    [[ "${line}" =~ ^(name|profile|frontends|dockerfiles|docs_site):[[:space:]]+(.*)$ ]] ||
      LIB_EXIT=2 die "${file}:${number}: not understood; a line is name, profile, frontends, dockerfiles or docs_site, then a colon and the value"
    key="${BASH_REMATCH[1]}" value="${BASH_REMATCH[2]}"
    seen="LIB_PROJECT_LINE_${key}"
    [[ -z "${!seen}" ]] || LIB_EXIT=2 die "${file}:${number}: ${key} is there twice"
    printf -v "${seen}" '%s' "${number}"
    case "${key}" in
      frontends | dockerfiles)
        [[ "${value}" =~ ${list} ]] || LIB_EXIT=2 die "${file}:${number}: ${key} is a list on one line: [first, second]"
        value="${BASH_REMATCH[1]}" items=""
        if [[ -n "${value//[[:space:]]/}" ]]; then
          while :; do
            item="${value%%,*}"
            item="${item#"${item%%[![:space:]]*}"}"
            item="${item%"${item##*[![:space:]]}"}"
            case "${item}" in \"*\" | "${sq}"*"${sq}") item="${item:1:${#item}-2}" ;; esac
            [[ "${item}" =~ ${entry} ]] ||
              LIB_EXIT=2 die "${file}:${number}: ${key}: an entry is a path in the repository, without spaces or .."
            items+="${items:+ }${item}"
            [[ "${value}" == *,* ]] || break
            value="${value#*,}"
          done
        fi
        printf -v "LIB_PROJECT_${key}" '%s' "${items}"
        ;;
      *)
        [[ "${value}" =~ ${scalar} ]] || LIB_EXIT=2 die "${file}:${number}: ${key}: not one value"
        value="${BASH_REMATCH[1]}"
        case "${value}" in \"* | "${sq}"*) value="${value:1:${#value}-2}" ;; esac
        case "${key}" in
          name)
            lib_release_name_ok "${value}" ||
              LIB_EXIT=2 die "${file}:${number}: the name must be lowercase letters, digits and -, start with a letter, not end in -, at most 41 characters"
            LIB_PROJECT_NAME="${value}"
            ;;
          profile)
            [[ "${value}" =~ ^(lite|standard|production)$ ]] ||
              LIB_EXIT=2 die "${file}:${number}: profile is lite, standard or production"
            ;;
          docs_site)
            [[ "${value}" =~ ${entry} ]] ||
              LIB_EXIT=2 die "${file}:${number}: docs_site is a folder of the repository"
            ;;
        esac
        printf -v "LIB_PROJECT_${key}" '%s' "${value}"
        ;;
    esac
  done <"${file}"
  [[ -n "${LIB_PROJECT_NAME}" ]] || LIB_EXIT=2 die "${file}: no name: line"
}

lib_project_name() {
  lib_project_read "${1:-}"
  printf '%s\n' "${LIB_PROJECT_NAME}"
}

lib_release_from_project() {
  local file="${1:-${LIB_REPO_ROOT}/project.yaml}" name dir="."
  # Spelled in two pieces, so the rename of an adoption leaves it.
  local placeholder="your-""service-name"
  name="$(lib_project_name "${file}")" || exit 2
  [[ "${file}" != */* ]] || dir="${file%/*}"
  [[ "${name}" != "${placeholder}" || ! -e "${dir}/.template-version" ]] ||
    LIB_EXIT=2 die "${file}: the name is still the template's placeholder ${placeholder} in an adopted repository: put the name of the running release into project.yaml, or set DEPLOY_RELEASE (in workflows: the variable SERVICE_NAME)"
  printf '%s\n' "${name}"
}

lib_default_release() {
  [[ -z "${DEPLOY_RELEASE:-}" ]] || return 0
  DEPLOY_RELEASE="$(lib_release_from_project "${LIB_REPO_ROOT}/project.yaml")" || exit 2
}

log_warn() {
  _lib_mask "$*"
  printf '%s%s⚠  %s%s\n' "$(_lib_ts)" "${C_YEL}" "${_LM}" "${C_RST}" >&2
}

# warn_line MSG — "⚠ MSG" in yellow on stderr; under Actions also a ::warning:: annotation.
warn_line() {
  local m
  _lib_display "$*"
  m="${REPLY}"
  _lib_oneline "${m}"
  printf '%s%s%s %s%s\n' "$(_lib_ts)" "${C_YEL}" "$(_lib_glyph warn)" "${REPLY}" "${C_RST}" >&2
  _lib_annotate warning "${m}"
}

redact_add() {
  local v="${1:-}" min="${LIB_REDACT_MIN_LEN:-4}" part
  [[ -n "${v}" ]] || return 0
  if [[ "${v}" != *$'\n'* ]]; then
    if [[ ${#v} -lt ${min} ]]; then
      log_warn "redact_add: value shorter than ${min} characters not registered; it cannot be masked safely"
      return 1
    fi
    _lib_redact_insert "${v}"
    return 0
  fi
  while IFS= read -r part || [[ -n "${part}" ]]; do
    [[ ${#part} -ge ${min} ]] && _lib_redact_insert "${part}"
  done <<<"${v}"
  return 0
}

_lib_redact_insert() {
  local v="$1" i
  for ((i = 0; i < ${#_LIB_REDACT_VALUES[@]}; i++)); do
    [[ "${_LIB_REDACT_VALUES[i]}" == "${v}" ]] && return 0
    [[ ${#_LIB_REDACT_VALUES[i]} -lt ${#v} ]] && break
  done
  _LIB_REDACT_VALUES=("${_LIB_REDACT_VALUES[@]:0:i}" "${v}" "${_LIB_REDACT_VALUES[@]:i}")
}
log_info() {
  _lib_mask "$*"
  printf '%s%sℹ  %s%s\n' "$(_lib_ts)" "${C_BLU}" "${_LM}" "${C_RST}"
}
log_ok() {
  _lib_mask "$*"
  printf '%s%s✅ %s%s\n' "$(_lib_ts)" "${C_GREEN}" "${_LM}" "${C_RST}"
}
