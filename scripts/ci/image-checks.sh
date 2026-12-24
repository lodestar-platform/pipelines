#!/usr/bin/env bash
# image-checks.sh — structure checks for one built image of the project.
#
# Usage: image-checks.sh [-h|--help] [--strict] <image-id> <image-ref>
#   <image-id>   an `id` in the project's .github/container-images.yml, the one source of the image's settings
#                (`distroless`, and the optional `run_env` and `run_args` of the health-check container)
#   <image-ref>  what docker can resolve: a local tag, or <repository>@sha256:<digest>
#   --strict     labels must not be `unknown` (the Dockerfiles' default source)
#
# Checks (every failure prints an ::error:: line; all checks run, then the exit status is 1 on any):
#   user         Config.User is numeric and not 0
#   no shell     distroless images only: no shell, package manager or fetcher in the filesystem, read
#                from `docker export` (nothing in the image is executed to find out)
#   healthcheck  the image declares one, and a throwaway container becomes healthy within the bound
#                start period + interval x retries + timeout, read from the image; skipped, with the reason
#                logged, for an image whose manifest entry sets `healthcheck_exempt: <reason>`
#   labels       the OCI source, version, revision, created and title labels are present and non-empty
#
# Environment: PROJECT_ROOT (default: the current folder), IMAGE_CHECKS_MANIFEST (the caller's manifest; default the
# project's .github/container-images.yml), IMAGE_CHECKS_POLL (seconds between health polls), HEALTHCHECK_EXEMPT_IDS
# (the ids that may set healthcheck_exempt; default none). container_matrix.py checks the whole manifest first.
# Needs docker, yq, tar and python3 with PyYAML.
# The ::error:: lines go to stdout, with text from the image on one line. The diagnostics of a failed health
# check go through redact_stream (the values of the secret-looking run_env entries are hidden); in GitHub Actions
# they are fenced with ::stop-commands::TOKEN, so a log line of the container cannot act as a workflow command.
# Exit: 0 every check passed; 1 a check failed, the manifest cannot be read or is refused, or the image id is unknown;
# 2 wrong arguments or a PROJECT_ROOT that is no folder; 127 a tool is missing; 130 or 143 after INT or TERM (the containers are removed first).
# standard S03: a test sources this file and it must change no shell option, so -E is set in main, not here
set -euo pipefail

own="$(CDPATH='' cd -- "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
export PATH="${own}/.tools/bin:${PATH}"
[[ ! -d "${own}/.tools/venv/bin" ]] || export PATH="${own}/.tools/venv/bin:${PATH}"
# shellcheck source=scripts/lib/common.sh
source "${own}/scripts/lib/common.sh"

USER_RE='^[1-9][0-9]*(:[0-9]+)?$'
FORBIDDEN='sh|bash|ash|dash|zsh|busybox|apt|apt-get|dpkg|apk|pip|pip3|npm|npx|pnpm|curl|wget'
BIN_DIRS='bin|sbin|usr/bin|usr/sbin|usr/local/bin|usr/local/sbin'
LABELS=(source version revision created title)
NS=1000000000

failed=0
distroless="" exempt="" run_env="" run_args=""
containers=()

# check_fail MSG — the ::error:: line of a failed check, on one line (MSG may hold text of the image).
check_fail() {
  local msg
  msg="$(printf '%s' "$*" | tr '[:cntrl:]' ' ')"
  echo "::error::image-checks (${id:-?}): ${msg}"
  failed=1
}

cleanup() {
  local name
  for name in "${containers[@]}"; do
    docker rm -f "${name}" >/dev/null 2>&1 || true
  done
}

# wait_bound START INTERVAL TIMEOUT RETRIES — the longest a container may take to become healthy, in
# whole seconds (the first three in nanoseconds, as docker inspect prints them). A zero value takes
# Docker's default: interval 30s, timeout 30s, retries 3.
wait_bound() {
  local start=$1 interval=$2 timeout=$3 retries=$4
  ((interval > 0)) || interval=$((30 * NS))
  ((timeout > 0)) || timeout=$((30 * NS))
  ((retries > 0)) || retries=3
  echo $(((start + interval * retries + timeout + NS - 1) / NS))
}

manifest_get() { # manifest_get YQ-EXPRESSION — evaluated on the image entry with id $id
  ID="${id}" yq -r ".images[] | select(.id == strenv(ID)) | $1" <<<"${checked}"
}

# read_setting VAR NAME YQ-EXPRESSION — VAR gets the setting once; a yq that fails ends the run.
read_setting() {
  local out
  out="$(manifest_get "$3")" || {
    check_fail "cannot read ${2} of '${id}' in ${manifest} (yq failed)"; exit 1
  }
  printf -v "$1" '%s' "${out}"
}

check_user() {
  local user
  user="$(docker image inspect --format '{{.Config.User}}' "${ref}")" || {
    check_fail "docker image inspect failed reading the user of ${ref}"; return
  }
  if [[ "${user}" =~ ${USER_RE} ]]; then
    echo "user: ok (${user})"
  else
    check_fail "user is '${user}'; the image must run as a numeric, non-zero user (USER 10001)"
  fi
}

check_no_shell() {
  case "${distroless}" in
    true) ;;
    false | null)
      echo "no shell: skipped (not a distroless image)"
      return
      ;;
    *)
      check_fail "distroless of '${id}' in ${manifest} is '${distroless}'; it must be true or false"
      return
      ;;
  esac
  local name="image-checks-fs-${id}-$$-${RANDOM}" found listing trimmed rc=0
  containers+=("${name}")
  docker create --name "${name}" "${ref}" >/dev/null || {
    check_fail "docker create failed for ${ref}"; return
  }
  listing="$(docker export "${name}" | tar -t)" || {
    check_fail "docker export failed for ${ref}"; return
  }
  docker rm -f "${name}" >/dev/null || true
  [[ -n "${listing}" ]] || {
    check_fail "docker export of ${ref} listed no file; there is nothing to search for a shell"; return
  }
  trimmed="$(sed 's|^\./||; s|/$||' <<<"${listing}")" || {
    check_fail "sed failed reading the file list of ${ref}"; return
  }
  # grep exits 1 for "found nothing"; any higher status is a failure of grep itself.
  found="$(grep -E "^(${BIN_DIRS})/(${FORBIDDEN})$" <<<"${trimmed}")" || rc=$?
  if ((rc > 1)); then
    check_fail "grep failed searching the file list of ${ref} (exit ${rc})"
  elif [[ -n "${found}" ]]; then
    check_fail "a distroless image must have no shell, package manager or fetcher; found: /${found//$'\n'/ /}"
  else
    echo "no shell: ok"
  fi
}

fence_token=""
# close_fence — ends the ::stop-commands:: fence, once. The end token must start a line.
close_fence() {
  [[ -z "${fence_token}" ]] || echo "::${fence_token}::"
  fence_token=""
}
# close_fence_hook — the exit hook: the output may stop in the middle of a line, so it starts a new one.
close_fence_hook() {
  [[ -z "${fence_token}" ]] || echo
  close_fence
}

# show_diagnostics CONTAINER — the health log and the last log lines, redacted; in GitHub Actions inside a
# ::stop-commands:: fence that is also closed when the script is stopped half way.
show_diagnostics() {
  if [[ "${GITHUB_ACTIONS:-}" == "true" ]]; then
    fence_token="$(head -c 16 /dev/urandom | od -An -tx1 | tr -d ' \n')" || fence_token=""
    if [[ -z "${fence_token}" ]]; then
      echo "--- diagnostics left out: no random token for ::stop-commands::"
      return
    fi
    exit_hook_add close_fence_hook
    echo "::stop-commands::${fence_token}"
  fi
  local diag
  diag="$({
    echo "--- last health log entries"
    docker inspect --format '{{range .State.Health.Log}}{{.ExitCode}} {{.Output}}{{"\n"}}{{end}}' "$1" | tail -n 5 || true
    echo "--- last container log lines"
    docker logs --tail 20 "$1" 2>&1 || true
  } | redact_stream || true)"
  printf '%s\n' "${diag}"
  close_fence
}

check_healthcheck() {
  local test times start interval timeout retries bound
  test="$(docker image inspect --format '{{if .Config.Healthcheck}}{{.Config.Healthcheck.Test}}{{end}}' "${ref}")" ||
    {
      check_fail "docker image inspect failed reading the HEALTHCHECK of ${ref}"; return
    }
  if [[ -n "${exempt}" ]]; then
    if [[ -n "${test}" && "${test}" != "[NONE]" ]]; then
      check_fail "the image declares a HEALTHCHECK, so it may not be healthcheck_exempt"
      return
    else
      echo "healthcheck: skipped (${exempt})"
      return
    fi
  fi
  if [[ -z "${test}" || "${test}" == "[NONE]" ]]; then
    check_fail "the image declares no HEALTHCHECK"
    return
  fi
  times="$(docker image inspect --format '{{json .Config.Healthcheck.StartPeriod}} {{json .Config.Healthcheck.Interval}} {{json .Config.Healthcheck.Timeout}} {{json .Config.Healthcheck.Retries}}' "${ref}")" ||
    {
      check_fail "docker image inspect failed reading the HEALTHCHECK timings of ${ref}"; return
    }
  read -r start interval timeout retries <<<"${times}"
  bound="$(wait_bound "${start}" "${interval}" "${timeout}" "${retries}")"

  local name="image-checks-${id}-$$-${RANDOM}" args=() line state
  containers+=("${name}")
  while IFS= read -r line; do [[ -z "${line}" ]] || args+=(-e "${line}"); done <<<"${run_env}"
  while IFS= read -r line; do [[ -z "${line}" ]] || args+=("${line}"); done <<<"${run_args}"
  docker run -d --name "${name}" "${args[@]}" "${ref}" >/dev/null || {
    check_fail "docker run failed for ${ref}"; return
  }

  SECONDS=0
  while true; do
    state="$(docker inspect --format '{{.State.Status}} {{.State.Health.Status}}' "${name}")" ||
      {
        check_fail "docker inspect failed for the health-check container of ${ref}"; return
      }
    case "${state}" in
      *" healthy")
        echo "healthcheck: ok (healthy after ${SECONDS}s, bound ${bound}s)"
        return
        ;;
      exited* | dead*)
        check_fail "the container exited before it became healthy (${state%% *})"
        show_diagnostics "${name}"
        return
        ;;
      *" unhealthy")
        check_fail "the container became unhealthy"
        show_diagnostics "${name}"
        return
        ;;
    esac
    if ((SECONDS >= bound)); then
      check_fail "the container was not healthy within ${bound}s (start period + interval x retries + timeout); state: ${state}"
      show_diagnostics "${name}"
      return
    fi
    sleep "${IMAGE_CHECKS_POLL:-1}"
  done
}

check_labels() {
  local label value bad=0
  for label in "${LABELS[@]}"; do
    value="$(docker image inspect --format "{{index .Config.Labels \"org.opencontainers.image.${label}\"}}" "${ref}")" ||
      {
        check_fail "docker image inspect failed reading the labels of ${ref}"; return
      }
    if [[ -z "${value}" ]]; then
      check_fail "label org.opencontainers.image.${label} is missing or empty"
      bad=1
    elif ((strict)) && [[ "${value}" == "unknown" ]]; then
      check_fail "label org.opencontainers.image.${label} is 'unknown' (strict): pass the build argument"
      bad=1
    fi
  done
  ((bad)) || echo "labels: ok"
}

main() {
  case "${1:-}" in
    -h | --help)
      sed -n '2,/^set -/p' "${BASH_SOURCE[0]}" | sed -e '/^set -/d' -e 's/^# \{0,1\}//'; exit 0
      ;;
  esac
  set -E
  trap 'lib_err_trap "image-checks" "${LINENO}" "${BASH_COMMAND}" "$?"' ERR
  strict=0
  if [[ "${1:-}" == "--strict" ]]; then
    strict=1
    shift
  fi
  if (($# != 2)); then
    echo "usage: image-checks.sh [--strict] <image-id> <image-ref>" >&2
    exit 2
  fi
  id="$1"
  ref="$2"
  local root="${PROJECT_ROOT:-.}" config count line name
  if [[ ! -d "${root}" ]]; then
    echo "image-checks: PROJECT_ROOT is not a folder: ${root}" >&2
    exit 2
  fi
  config="${IMAGE_CHECKS_MANIFEST:-.github/container-images.yml}"
  [[ -z "${IMAGE_CHECKS_MANIFEST:-}" || "${config}" == /* ]] || config="${PWD}/${config}"
  manifest="${config}"
  need_tool docker yq tar python3
  checked="$(python3 -I "${own}/.github/scripts/container_matrix.py" --dump --root "${root}" --config "${config}")" ||
    {
      check_fail "cannot read the image manifest ${manifest}, or it is refused"; exit 1
    }
  count="$(ID="${id}" yq -r '[.images[] | select(.id == strenv(ID))] | length' <<<"${checked}")" ||
    {
      check_fail "cannot read the image manifest ${manifest} (yq failed)"; exit 1
    }
  if [[ "${count}" != "1" ]]; then
    check_fail "no image '${id}' in ${manifest}"
    exit 1
  fi
  read_setting distroless distroless '.distroless'
  read_setting exempt healthcheck_exempt '.healthcheck_exempt // ""'
  read_setting run_env run_env '(.run_env // {}) | to_entries | .[] | .key + "=" + .value'
  read_setting run_args run_args '(.run_args // []) | .[]'
  # A secret-looking value is hidden in every diagnostic from here on.
  while IFS= read -r line; do
    name="${line%%=*}"
    case "${name^^}" in
      *PASSWORD* | *TOKEN* | *SECRET* | *KEY* | *DSN* | *CREDENTIAL* | *URL*) redact_add "${line#*=}" || true ;;
    esac
  done <<<"${run_env}"
  exit_hook_add cleanup
  echo "image-checks: ${id} (${ref})$( ((strict)) && echo ' [strict]')"
  check_user
  check_no_shell
  check_healthcheck
  check_labels
  exit "${failed}"
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  main "$@"
fi
