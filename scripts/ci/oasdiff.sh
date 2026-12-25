#!/usr/bin/env bash
# oasdiff.sh — fail a pull request that makes a breaking change to the committed OpenAPI snapshot, unless it
# carries the `breaking-change` label. The project is PROJECT_ROOT (default: the current folder).
#
#   scripts/ci/oasdiff.sh                  compare the snapshot with the base branch's (the pull request case)
#   scripts/ci/oasdiff.sh BASE.json REV.json   compare two files (the tests use this)
#   scripts/ci/oasdiff.sh -h | --help      print the usage
#
# Environment:
#   EVENT_NAME              anything but `pull_request` skips with a summary line (push to main, tags).
#   BREAKING_CHANGE_LABEL   `true` when the pull request carries the `breaking-change` label.
#   OPENAPI_SNAPSHOT        the snapshot path in PROJECT_ROOT (default frontend-nextjs/lib/api/openapi.json).
#   OPENAPI_BASE_SNAPSHOT   its path in the base (default: OPENAPI_SNAPSHOT).
#   OASDIFF_GUIDE           the page the failure message points to (default wiki/api-lifecycle.md).
#
# The base snapshot is read from the first parent of HEAD. On a pull request, actions/checkout tests the merge commit
# (refs/pull/N/merge), which GitHub rebuilds on the current base branch, so its first parent is the base the pull
# request will merge into (`github.event.pull_request.base.sha` is not refreshed when the base moves). The job checks
# out with fetch-depth 2 so that parent is present; no network fetch is needed. Locally, run it on a merge commit.
#
# Only "the base has no snapshot and the revision has one" is a skip (a new API, said as a warning). A path that neither has,
# or a base tree git cannot read, fails: a check that looked at nothing must not pass. Before the call, both files
# must be JSON objects with an `openapi` string and at least one path: oasdiff itself reports "no breaking change"
# for an empty base and a breaking change (which the label allows) for an empty revision.
# A document with only `webhooks` or only `components` is refused too: an API has paths.
#
# `oasdiff breaking BASE REVISION --fail-on ERR` exits 1 on any error-level breaking change; see
# https://github.com/oasdiff/oasdiff/blob/main/docs/BREAKING-CHANGES.md and `oasdiff breaking --help`. Any other
# non-zero exit (for example a spec that fails to load) is a failure whatever the label says.
# It runs in an empty folder, so no configuration file of the project changes what counts.
# Install the pinned binary with `make tools`.
#
# Exit codes: 0 passed or skipped, 1 a breaking change or a check that could not run, 2 misuse or a
# PROJECT_ROOT that is no folder, 127 a missing tool;
# any other code is oasdiff's own.
set -Eeuo pipefail
set -o errtrace

own="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck source=/dev/null
source "${own}/scripts/lib/common.sh"
trap 'lib_err_trap "oasdiff" "${LINENO}" "${BASH_COMMAND}" "$?"' ERR
export PATH="${own}/.tools/bin:${PATH}"
snapshot="${OPENAPI_SNAPSHOT:-frontend-nextjs/lib/api/openapi.json}"
base_snapshot="${OPENAPI_BASE_SNAPSHOT:-${snapshot}}"

usage() {
  cat <<'USAGE'
Usage: oasdiff.sh [BASE.json REVISION.json]

With no argument: compare the OpenAPI snapshot with the one in the first parent of HEAD (a pull request's merge commit).
With two files: compare them. Environment: PROJECT_ROOT, EVENT_NAME, BREAKING_CHANGE_LABEL, OPENAPI_SNAPSHOT,
OPENAPI_BASE_SNAPSHOT, OASDIFF_GUIDE (see the script header).
USAGE
}

# say TEXT: a result line, on stdout and in the step summary.
say() {
  echo "oasdiff: $*"
  if [[ -n "${GITHUB_STEP_SUMMARY:-}" ]]; then echo "oasdiff: $*" >>"${GITHUB_STEP_SUMMARY}"; fi
}

# check_spec ROLE FILE: the file is an OpenAPI object with at least one path, or the check stops with exit 1.
check_spec() {
  local role="$1" file="$2"
  if [[ ! -f "${file}" ]]; then
    fail "oasdiff: the ${role} spec ${file} does not exist; the label does not apply"
    exit 1
  fi
  if ! jq -e 'type == "object" and (.openapi | type == "string") and (.paths | type == "object" and length > 0)' "${file}" >/dev/null 2>&1; then
    fail "oasdiff: the ${role} spec ${file} is not an OpenAPI object with an openapi version and at least one path; the label does not apply"
    exit 1
  fi
}

case "${1:-}" in
  -h | --help)
    usage; exit 0
    ;;
esac
if (($# != 0 && $# != 2)); then
  fail "oasdiff.sh takes no argument or two (BASE REVISION), not $#"
  usage >&2
  exit 2
fi

PROJECT_ROOT="${PROJECT_ROOT:-.}"
if [[ ! -d "${PROJECT_ROOT}" ]]; then
  echo "oasdiff: PROJECT_ROOT is not a folder: ${PROJECT_ROOT}" >&2
  exit 2
fi

if (($# == 2)); then
  base="$1"
  revision="$2"
else
  if [[ "${EVENT_NAME:-pull_request}" != "pull_request" ]]; then
    say "skipped: the API compatibility check runs on pull requests only (event: ${EVENT_NAME})"
    exit 0
  fi
  CDPATH='' cd -- "${PROJECT_ROOT}"
  if ! git rev-parse --verify --quiet HEAD^2 >/dev/null; then
    echo "oasdiff: HEAD is not a merge commit (expected the pull request's merge commit with fetch-depth 2)" >&2
    exit 2
  fi
  tmp="$(mktemp -d)"
  exit_hook_add rm -rf "${tmp}"
  base="${tmp}/base-openapi.json"
  # ls-tree: exit 0 with no output means "not in that commit"; any other exit means the tree cannot be read.
  rc=0
  entry="$(git ls-tree HEAD^1 -- "${base_snapshot}" 2>"${tmp}/git.err")" || rc=$?
  if ((rc != 0)); then
    fail "oasdiff: git cannot read the base tree (exit ${rc}): $(cat "${tmp}/git.err")"
    exit 1
  fi
  if [[ -z "${entry}" ]]; then
    if [[ ! -e "${snapshot}" ]]; then
      fail "oasdiff: ${base_snapshot} is in neither the base nor the checked revision; check OPENAPI_SNAPSHOT"
      exit 1
    fi
    echo "::warning title=API compatibility::new API: the base has no ${base_snapshot}, so nothing was compared"
    say "skipped: the base revision has no ${base_snapshot} yet"
    exit 0
  fi
  git show "HEAD^1:./${base_snapshot#./}" >"${base}"
  revision="${snapshot}"
fi

need_tool oasdiff jq
check_spec base "${base}"
check_spec revision "${revision}"

# oasdiff reads .oasdiff.* from the folder it runs in, which a pull request controls: it runs in an empty one.
empty="$(mktemp -d)"
exit_hook_add rm -rf "${empty}"
base="$(realpath -- "${base}")"
revision="$(realpath -- "${revision}")"
status=0
(cd "${empty}" && oasdiff breaking "${base}" "${revision}" --fail-on ERR) || status=$?
case "${status}" in
  0)
    say "no breaking change"
    exit 0
    ;;
  1)
    if [[ "${BREAKING_CHANGE_LABEL:-false}" == "true" ]]; then
      say "breaking changes allowed: the pull request carries the breaking-change label"
      exit 0
    fi
    say "breaking changes found. Make them backward compatible, or add the breaking-change label (a maintainer with triage permission or above) once the change is deliberate (see ${OASDIFF_GUIDE:-wiki/api-lifecycle.md})"
    exit 1
    ;;
  *)
    say "oasdiff failed (exit ${status}), for example on a spec that does not load; the label does not apply"
    exit "${status}"
    ;;
esac
