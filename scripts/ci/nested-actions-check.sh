#!/usr/bin/env bash
# nested-actions-check.sh — every action a pinned action calls, at any depth, must be in the Actions allow-list.
#
# GitHub's allowed-actions policy also checks the `uses:` inside a composite action (actions/attest-sbom calls
# actions/attest, for one). An allow-list built from a project's own `uses:` lines misses these, so a pin bump that adds
# a nested action fails later, in the job that needs it. This check finds it first, in the project in PROJECT_ROOT
# (default: the current folder). The allow-list is the caller's file (ALLOWED_ACTIONS_FILE); no script of the project
# runs. It reads the YAML with the pinned yq (anchors resolved), not line by line: in a workflow `jobs.*.uses` and
# `jobs.*.steps[].uses`, in an action `runs.steps[].uses`. For every SHA-pinned `uses:` in .github/workflows and
# .github/actions it reads that action's action.yml (or action.yaml) at the pinned SHA, then the actions that one calls,
# and so on until no new action appears (each file is fetched once; more than 200 different actions is an error). It fails
# for any whose
# owner/repo[/path] is not in the allow-list, naming the whole chain. The actions that the project's own workflows and
# actions use must be on the allow-list too. A reference that is
# not a full 40-digit commit fails: for an action GitHub itself refuses it (the repository setting sha_pinning_required);
# for a reusable workflow it is this check's rule. A job-level OWNER/REPO/.github/workflows/FILE.yml@COMMIT is
# fetched as that workflow file and read as one. One exception to the full commit: a job-level call of a workflow that
# lodestar-platform/pipelines offers to callers, at a final tag vX.Y.Z; it is read at that tag, and its own ./ and $/
# calls mean the same tag; inside it a job-level `uses: ./.github/workflows/inner.yml` means the
# same repository at the same commit, so it is read too (it counts for the limit and appears in the chain), while a
# step-level `uses: ./path` there means the caller's checkout and is skipped. In the project's own files every
# step-level `uses: ./PATH` is read and followed, wherever the folder is; one without an action.yml or action.yaml,
# behind a link or outside the project is an error.
# In another repository's file `$/PATH` is that repository at the same commit: read and judged like any other call.
# docker:// is skipped; any other value
# that is not OWNER/REPO[/PATH]@REF, or not a string, is an error naming the file. A file that yq cannot read, or
# that holds several YAML documents, a link or a control character in a name under .github, or a fetch that fails after
# its retries from both of GitHub's servers (raw.githubusercontent.com, then api.github.com), is an error, never a pass.
# A redirect is not followed, so the token reaches no other host.
#
# Usage: nested-actions-check.sh [-h|--help]
# Env:   ALLOWED_ACTIONS_FILE      required: the allow-list, one pattern a line in GitHub's form; an action is allowed
#                                  only by a line OWNER/REPO[/PATH]@* (other forms allow nothing). A relative path counts
#                                  from PROJECT_ROOT.
#        PROJECT_ROOT              the project whose .github is scanned (default: the current folder).
#        GITHUB_TOKEN              optional, read-only; lifts the rate limit only; sent as a header to raw.githubusercontent.com and api.github.com.
#        NESTED_ACTIONS_FIXTURES   a directory of <owner>/<repo>[/<subpath>]/action.yml files read instead of the network (tests).
# Needs: the pinned yq (make tools), and curl unless NESTED_ACTIONS_FIXTURES is set.
# Exit codes: 0 covered; 1 a nested action is missing from the allow-list, the list is missing or empty, a file cannot be
# read or a fetch failed; 2 usage, no ALLOWED_ACTIONS_FILE or a PROJECT_ROOT that is no folder; 127 a tool is missing;
# 130 on INT; 143 on TERM.
set -Eeuo pipefail
set -o errtrace

own="$(CDPATH='' cd -- "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)"
# shellcheck source=/dev/null
source "${own}/scripts/lib/common.sh"
# shellcheck source=/dev/null
source "${own}/scripts/lib/yq.sh"
trap 'lib_err_trap "nested-actions-check" "${LINENO}" "${BASH_COMMAND}" "$?"' ERR

usage() { sed -n '/^# Usage:/,/^# 130 on INT/s/^# \{0,1\}//p' "${BASH_SOURCE[0]}"; }
case "${1:-}" in
  -h | --help)
    usage; exit 0
    ;;
esac
(($# == 0)) || {
  echo "usage: nested-actions-check.sh (no arguments)" >&2
  usage >&2; exit 2
}

PROJECT_ROOT="${PROJECT_ROOT:-.}"
[[ -d "${PROJECT_ROOT}" ]] || {
  echo "nested-actions-check: PROJECT_ROOT is not a folder: ${PROJECT_ROOT}" >&2
  exit 2
}
[[ -n "${ALLOWED_ACTIONS_FILE:-}" ]] || {
  echo "nested-actions-check: ALLOWED_ACTIONS_FILE is not set" >&2
  exit 2
}
FIXTURES="${NESTED_ACTIONS_FIXTURES:-}"
MAX_ACTIONS=200
fail=0

export PATH="${own}/.tools/bin:${PATH}"
need_tool yq grep sort mktemp find
[[ -n "${FIXTURES}" ]] || need_tool curl
yq::require_pinned "${own}" || exit 1
CDPATH='' cd -- "${PROJECT_ROOT}"

# say MSG: an error line. Control characters of the project's or a fetched file's text are replaced.
say() { printf '%s\n' "${1//[[:cntrl:]]/?}" >&2; }

TMP="$(mktemp -d)"
exit_hook_add rm -rf "${TMP}"
HDR=()
if [[ -z "${FIXTURES}" && -n "${GITHUB_TOKEN:-}" ]]; then
  # A header file, so the token is in neither the command line nor the output.
  (
    umask 077
    printf 'Authorization: Bearer %s\n' "${GITHUB_TOKEN}" >"${TMP}/hdr"
  )
  HDR=(-H "@${TMP}/hdr")
fi
unset GITHUB_TOKEN

# A value of `uses:` as JSON (what yq prints) and its two readable forms.
LOCAL_RE='^"(\./[^"\\]*|docker://[^"\\]*)"$'
ACTION_RE='^"([A-Za-z0-9_-][A-Za-z0-9_.-]*/[A-Za-z0-9_.-]+(/[A-Za-z0-9_./-]+)?)@([A-Za-z0-9_./-]+)"$'

# fetch_file OWNER REPO SUBPATH REF NAME -> body in $TMP/body; status 0 found, 44 absent, other = failed.
fetch_file() {
  local o="$1" r="$2" sub="$3" ref="$4" name="$5" path
  path="${sub:+${sub}/}${name}"
  if [[ -n "${FIXTURES}" ]]; then
    [[ -f "${FIXTURES}/${o}/${r}/${path}" ]] || return 44
    cp "${FIXTURES}/${o}/${r}/${path}" "${TMP}/body"
    return 0
  fi
  local at="${ref}" raw api
  # A shared workflow's tag as a tag: a branch of the same name is not taken.
  [[ "${o}/${r}" != "${SHARED_REPOSITORY}" || ! "${ref}" =~ ^${FINAL_TAG}$ ]] || at="refs/tags/${ref}"
  raw="https://raw.githubusercontent.com/${o}/${r}/${at}/${path}"
  api="https://api.github.com/repos/${o}/${r}/contents/${path}?ref=${at}"
  # The file server first: its answers count for no API limit. It has answered 503 for minutes, so the API, which
  # serves the same commit, is asked next and stays first from then on. The last try waits about two minutes.
  if ((RAW_BUSY == 0)); then
    get "${raw}" 2
    case "${CODE}" in 200) return 0 ;; 404) return 44 ;; esac
    RAW_BUSY=1
    say "note: raw.githubusercontent.com does not answer (HTTP ${CODE}); reading through api.github.com"
  fi
  get "${api}" 3 -H 'Accept: application/vnd.github.raw+json'
  case "${CODE}" in 200) return 0 ;; 404) return 44 ;; esac
  local first="${CODE}"
  get "${raw}" 7
  case "${CODE}" in
    200) return 0 ;;
    404) return 44 ;;
  esac
  say "error: fetching ${o}/${r}/${path} at ${ref} failed (HTTP ${CODE}; api.github.com: HTTP ${first})"
  return 1
}

# get URL RETRIES [CURL_ARGUMENT...] -> the body in $TMP/body and the status in CODE (000: no answer).
# The repo's download convention (scripts/tools.sh): bounded retries, a connect timeout and a stall limit. No -f, so a
# 404 (try action.yaml) is told apart from an outage; curl retries 429 and 5xx itself; --max-time bounds each attempt.
# -q: no curlrc. No -L: a redirect is a failed fetch, so the header goes to these two hosts of GitHub only.
RAW_BUSY=0
get() {
  local url="$1" retries="$2"
  shift 2
  CODE="$(curl -q -sS --proto '=https' --tlsv1.2 --retry "${retries}" --retry-connrefused --connect-timeout 15 --speed-limit 1024 --speed-time 30 --max-time 60 \
    "${HDR[@]}" "$@" -o "${TMP}/body" -w '%{http_code}' "${url}")" || CODE=000
}

# A file name follows `--`: a folder of the project can be named like an option of yq.
# yaml_ok FILE LABEL: one YAML document that yq can read; otherwise a message naming LABEL, status 1.
yaml_ok() {
  local docs
  docs="$(yq 'document_index' -- "$1" 2>"${TMP}/yq.err")" || {
    say "error: $2 cannot be read as YAML: $(head -n 1 "${TMP}/yq.err")"
    return 1
  }
  if [[ "${docs}" == *$'\n'* ]]; then
    say "error: $2 holds several YAML documents; refusing to guess which one counts"
    return 1
  fi
}

# uses_values FILE KIND LABEL: every `uses:` value of a workflow or an action, one JSON value a line, anchors resolved.
uses_values() {
  local file="$1" kind="$2" label="$3" expr
  if [[ "${kind}" == jobs ]]; then
    expr='explode(.) | .jobs[] | select(has("uses")) | .uses'
  elif [[ "${kind}" == steps ]]; then
    expr='explode(.) | .jobs[].steps[] | select(has("uses")) | .uses'
  elif [[ "${kind}" == workflow ]]; then
    expr='explode(.) | (.jobs[] | select(has("uses")) | .uses), (.jobs[].steps[] | select(has("uses")) | .uses)'
  else
    expr='explode(.) | .runs.steps[] | select(has("uses")) | .uses'
  fi
  yq -o=json -I=0 "${expr}" -- "${file}" 2>"${TMP}/yq.err" || {
    say "error: ${label}: cannot read its uses: $(head -n 1 "${TMP}/yq.err")"
    return 1
  }
}

# The shared workflows that a job may call by a final tag. infra/security/ci_hardening_lint.py holds the list
# (SHARED_WORKFLOWS); a test compares this copy with it.
NUMBER='(0|[1-9][0-9]*)'
SHARED_REPOSITORY='lodestar-platform/pipelines'
SHARED_WORKFLOWS='reusable-ci|reusable-build-sign-attest|reusable-chart-release|reusable-override-report|reusable-baseline|reusable-labels'
FINAL_TAG="v${NUMBER}\.${NUMBER}\.${NUMBER}"
SHARED_RE="^${SHARED_REPOSITORY}/\.github/workflows/(${SHARED_WORKFLOWS})\.yml@${FINAL_TAG}\$"

# spec_of VALUE LABEL [LEVEL] -> sets SPEC to path@ref, or "" for ./ and docker://; anything else is an error naming LABEL.
# A ref that is not a full commit (40 hex digits) is an error too, but the check goes on (fail=1): the repository
# setting sha_pinning_required makes GitHub refuse such a reference at run time. LEVEL job: a shared workflow at a
# final tag is fine; LEVEL same: the reference stands for a ./ or $/ of such a workflow. Both set TAGGED=1.
spec_of() {
  SPEC="" TAGGED=0
  if [[ "$1" =~ ${LOCAL_RE} ]]; then return 0; fi
  if [[ "$1" =~ ${ACTION_RE} ]]; then
    local apath="${BASH_REMATCH[1]}" aref="${BASH_REMATCH[3]}"
    SPEC="${apath}@${aref}"
    if [[ "${3:-}" == same || ("${3:-}" == job && "${SPEC}" =~ ${SHARED_RE}) ]]; then
      TAGGED=1
    elif [[ ! "${aref}" =~ ^[0-9a-f]{40}$ ]]; then
      if [[ "${apath}" =~ ^[^/]+/[^/]+/\.github/workflows/[^/]+\.ya?ml$ ]]; then
        say "error: $2: uses: ${SPEC} is not pinned to a full commit (40 hex digits); this repository requires it for a reusable workflow too (GitHub's own rule covers actions only). By tag, only a job may call ${SHARED_REPOSITORY}'s (${SHARED_WORKFLOWS}).yml at vX.Y.Z."
      else
        say "error: $2: uses: ${SPEC} is not pinned to a full commit (40 hex digits); the repository setting sha_pinning_required makes GitHub refuse it at run time."
      fi
      fail=1
    fi
    return 0
  fi
  say "error: $2: uses: $1 is not ./PATH, docker://IMAGE or OWNER/REPO[/PATH]@REF"
  return 1
}

# remote_yml SPEC (owner/repo[/sub]@ref) -> the file in $TMP/action.yml and KIND (action or workflow). A path of the form
# OWNER/REPO/.github/workflows/FILE.yml is fetched as that file and read as a workflow; any other is an action.yml or
# action.yaml. An error when nothing is fetched, or when the body is empty, not YAML, several documents, or has no
# top-level runs: (jobs: for a workflow) mapping (a truncated body or a proxy page must not read as "no nested uses").
remote_yml() {
  local spec="$1" ref path o r sub rc name kind names top
  ref="${spec##*@}"
  path="${spec%@*}"
  IFS=/ read -r o r sub <<<"${path}"
  if [[ "${path}" =~ ^[^/]+/[^/]+/(\.github/workflows)/([^/]+\.ya?ml)$ ]]; then
    KIND=workflow top=jobs sub="${BASH_REMATCH[1]}" names="${BASH_REMATCH[2]}"
  else
    KIND=action top=runs names="action.yml action.yaml"
  fi
  for name in ${names}; do
    rc=0
    fetch_file "${o}" "${r}" "${sub}" "${ref}" "${name}" || rc=$?
    if ((rc == 0)); then
      cp "${TMP}/body" "${TMP}/action.yml"
      yaml_ok "${TMP}/action.yml" "${o}/${r}${sub:+/${sub}} at ${ref} (${name})" || return 1
      kind="$(yq ".${top} | type" "${TMP}/action.yml" 2>/dev/null)" || kind=""
      if [[ "${kind}" != '!!map' ]]; then
        say "error: ${o}/${r}${sub:+/${sub}} at ${ref}: ${name} is empty or has no top-level ${top}:; refusing to treat it as having no nested uses"
        return 1
      fi
      return 0
    fi
    ((rc == 44)) || return 1
  done
  say "error: no ${names// / or } for ${path} at ${ref}"
  return 1
}

# The caller's allow-list.
[[ -f "${ALLOWED_ACTIONS_FILE}" ]] || {
  say "error: ALLOWED_ACTIONS_FILE is no file: ${ALLOWED_ACTIONS_FILE}"; exit 1
}
ALLOWED="$(<"${ALLOWED_ACTIONS_FILE}")"
[[ "${ALLOWED}" =~ [^[:space:]] ]] || {
  say "error: ALLOWED_ACTIONS_FILE holds no pattern"; exit 1
}
# allowed OWNER/REPO[/SUB]: the full path must be listed (owner/repo@* is not known to cover a subpath action).
allowed() { grep -qxF "$1@*" <<<"${ALLOWED}"; }

# The SHA-pinned actions that the project's workflows and composite actions use.
[[ -d .github/workflows ]] || {
  say "error: no .github/workflows folder in ${PROJECT_ROOT}"; exit 1
}
# A link would be skipped by the listing below, and a control character would break its lines: both are refused.
folders=(.github/workflows)
[[ ! -e .github/actions && ! -L .github/actions ]] || folders+=(.github/actions) # a project may have no actions of its own
odd="$(find .github -maxdepth 0 -type l &&
  find "${folders[@]}" \( -type l -o -name '*[[:cntrl:]]*' \) -print)" || {
    say "error: cannot list .github"; exit 1
  }
[[ -z "${odd}" ]] || {
  say "error: a link or a name with a control character under .github: ${odd}"; exit 1
}
find .github/workflows -type f \( -name '*.yml' -o -name '*.yaml' \) >"${TMP}/files" || {
  say "error: cannot list .github/workflows"; exit 1
}
sed -i 's/^/workflow /' "${TMP}/files"
if [[ -d .github/actions ]]; then
  find .github/actions -type f \( -name action.yml -o -name action.yaml \) >"${TMP}/actions" || {
    say "error: cannot list .github/actions"; exit 1
  }
  sed 's/^/action /' "${TMP}/actions" >>"${TMP}/files"
fi
LC_ALL=C sort -u "${TMP}/files" >"${TMP}/sorted"

declare -A PIN=() SEEN=() READ=() LISTED=() DERIVED=()
FILES=()
while read -r kind file; do
  FILES+=("${kind} ${file}")
  LISTED[${file}]=1
done <"${TMP}/sorted"
# add_local VALUE FILE: the action of a step's `uses: ./PATH` (a folder of the project), to be read like the others.
add_local() {
  local rel="${1#\"./}" path="" part name found=0
  local -a parts
  rel="${rel%\"}"
  IFS=/ read -r -a parts <<<"${rel}"
  for part in "${parts[@]}"; do
    [[ -n "${part}" && "${part}" != . ]] || continue
    if [[ "${part}" == .. ]]; then
      say "error: $2: uses: ./${rel}: outside the project"
      return 1
    fi
    path="${path:+${path}/}${part}"
    if [[ -L "${path}" ]]; then
      say "error: $2: uses: ./${rel}: a link"
      return 1
    fi
  done
  for name in action.yml action.yaml; do
    name="${path:+${path}/}${name}"
    if [[ -L "${name}" ]]; then
      say "error: $2: uses: ./${rel}: a link"
      return 1
    fi
    [[ -f "${name}" ]] || continue
    found=1
    # The listing above names these files with their folder, as here.
    [[ -z "${LISTED[${name}]:-}" ]] || continue
    LISTED[${name}]=1
    FILES+=("action ${name}")
  done
  ((found)) || {
    say "error: $2: uses: ./${rel}: no action.yml or action.yaml there"
    return 1
  }
}
for ((f = 0; f < ${#FILES[@]}; f++)); do
  # not with read: it would drop the spaces a folder's name starts or ends with
  kind="${FILES[f]%% *}" file="${FILES[f]#* }"
  yaml_ok "${file}" "${file}" || exit 1
  values="$(uses_values "${file}" "${kind}" "${file}")" || exit 1
  steps="${values}" jobs=""
  if [[ "${kind}" == workflow ]]; then
    steps="$(uses_values "${file}" steps "${file}")" || exit 1
    jobs="$(uses_values "${file}" jobs "${file}")" || exit 1
  fi
  while IFS= read -r value; do
    [[ "${value}" =~ ^\"\./[^\"\\]*\"$ ]] || continue
    add_local "${value}" "${file}" || exit 1
  done <<<"${steps}"
  # The values are the jobs' calls first, then the steps'.
  left=0
  [[ -z "${jobs}" ]] || { left="${jobs//[!$'\n']/}" && left=$((${#left} + 1)); }
  while IFS= read -r value; do
    [[ -n "${value}" ]] || continue
    level=step
    if ((left > 0)); then level=job left=$((left - 1)); fi
    spec_of "${value}" "${file}" "${level}" || exit 1
    [[ -n "${SPEC}" ]] || continue
    # Our own actions must be on the allow-list too: the list is built from lines, which miss a flow map or a quoted key.
    if ! allowed "${SPEC%@*}" && [[ -z "${SEEN["own ${file} ${SPEC%@*}"]:-}" ]]; then
      SEEN["own ${file} ${SPEC%@*}"]=1
      say "error: ${file} uses ${SPEC%@*}, which is not in the Actions allow-list; GitHub would refuse the job."
      say "       Fix: add it to the allow-list (ALLOWED_ACTIONS_FILE) and to the repository's Actions settings."
      fail=1
    fi
    if ((TAGGED)) || [[ "${SPEC}" =~ @[0-9a-f]{40}$ ]]; then PIN[${SPEC}]=1; fi
  done <<<"${values}"
done
PINNED=()
if ((${#PIN[@]})); then
  printf '%s\n' "${!PIN[@]}" | LC_ALL=C sort >"${TMP}/pinned"
  mapfile -t PINNED <"${TMP}/pinned"
fi
((${#PINNED[@]})) || {
  say "error: no SHA-pinned uses: found under .github"; exit 1
}

# Follow the calls until no new action appears: a queue and the set of those already read.
QUEUE=() CHAINS=()
for wrapper in "${PINNED[@]}"; do
  READ[${wrapper}]=1
  QUEUE+=("${wrapper}")
  CHAINS+=("${wrapper%@*}")
done
# enqueue NESTED EDGE: read NESTED later, once, within the limit.
enqueue() {
  if [[ -n "${READ[$1]:-}" ]]; then return 0; fi
  if ((${#READ[@]} >= MAX_ACTIONS)); then
    say "error: more than ${MAX_ACTIONS} different actions are reached from the pinned ones (at $2); refusing to go on"
    exit 1
  fi
  READ[$1]=1
  QUEUE+=("$1")
  CHAINS+=("$2")
}
for ((i = 0; i < ${#QUEUE[@]}; i++)); do
  current="${QUEUE[i]}" chain="${CHAINS[i]}"
  cur_path="${current%@*}"
  remote_yml "${current}" || exit 1
  values="$(uses_values "${TMP}/action.yml" "${KIND}" "${chain}")" || exit 1
  # What ./ and $/ stand for, when the file that holds them is ours at a final tag.
  DERIVED=()
  own_tag=0
  [[ ! "${current}" =~ ^${SHARED_REPOSITORY}/[^@]+@${FINAL_TAG}$ ]] || own_tag=1
  # In a reusable workflow of another repository a job-level ./.github/workflows/F.yml is that repository at the same
  # commit: judged and read like any other call.
  if [[ "${KIND}" == workflow ]]; then
    jobs="$(uses_values "${TMP}/action.yml" jobs "${chain}")" || exit 1
    IFS=/ read -r owner repo _ <<<"${cur_path}"
    while IFS= read -r value; do
      [[ "${value}" =~ ^\"\./\.github/workflows/([^\"\\/]+\.ya?ml)\"$ ]] || continue
      derived="\"${owner}/${repo}/.github/workflows/${BASH_REMATCH[1]}@${current##*@}\""
      values+=$'\n'"${derived}"
      DERIVED[${derived}]=1
    done <<<"${jobs}"
  fi
  while IFS= read -r value; do
    [[ -n "${value}" ]] || continue
    # `$/PATH` there is that repository at the same commit.
    if [[ "${value}" =~ ^\"\$/([^\"\\]+)\"$ ]]; then
      IFS=/ read -r owner repo _ <<<"${cur_path}"
      value="\"${owner}/${repo}/${BASH_REMATCH[1]}@${current##*@}\""
      DERIVED[${value}]=1
    fi
    level=step
    if ((own_tag)) && [[ -n "${DERIVED[${value}]:-}" ]]; then level=same; fi
    spec_of "${value}" "${chain}" "${level}" || exit 1
    nested="${SPEC}"
    [[ -n "${nested}" ]] || continue
    nest_path="${nested%@*}"
    edge="${chain} -> ${nest_path}"
    if ! allowed "${nest_path}" && [[ -z "${SEEN[${edge}]:-}" ]]; then
      SEEN[${edge}]=1
      if [[ "${chain}" == "${cur_path}" ]]; then
        say "error: ${cur_path} calls ${nest_path}, which is not in the Actions allow-list (its full path must be listed); GitHub checks nested uses: too, so the job would fail."
      else
        say "error: ${cur_path} (called by ${chain% -> "${cur_path}"}) calls ${nest_path}, which is not in the Actions allow-list."
      fi
      say "       Fix: add ${nest_path} to the allow-list (ALLOWED_ACTIONS_FILE) and to the repository's Actions settings."
      fail=1
    fi
    enqueue "${nested}" "${edge}"
  done <<<"${values}"
done
((fail == 0)) || exit 1
echo "nested actions: all ${#PINNED[@]} pinned actions call only allow-listed actions"
