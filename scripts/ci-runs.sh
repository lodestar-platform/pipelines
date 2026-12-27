#!/usr/bin/env bash
# ci-runs.sh — GitHub's answers about the tests of a commit, as `evidence.py test-summary` reads them.
#
# Writes OUTDIR/runs-N.json (the commit's workflow runs, every page) and, for each run of a push that calls this
# repository's reusable-ci.yml, OUTDIR/jobs-RUNID-N.json (the latest attempt, every page). It first waits until
# each of these runs has a `CI OK` job with a conclusion, and asks every 30 seconds. It judges nothing: a red run
# is written as it is. Files of an earlier call in OUTDIR are removed. Needs gh (with GH_TOKEN) and jq.
#
# Environment: CI_WAIT_MINUTES (default 60), how long to wait for the results; CI_START_MINUTES (default 10), how
# long to wait for a first run. Both count rounds of 30 seconds, not the clock.
# Exit codes: 0 written; 1 no result in time (also: five failed rounds in a row, an answer without its fields);
# 2 misuse.
#
# Usage: ci-runs.sh OWNER/REPO SHA OUTDIR
set -euo pipefail

CI_PATH=lodestar-platform/pipelines/.github/workflows/reusable-ci.yml
CALL_SECONDS=60
# GitHub ends a call after 10 seconds with a 502. For a run with 90 jobs and a second attempt, 100 jobs a page took
# longer every time; 30 took under 5 seconds.
JOBS_PER_PAGE=30

die() { # STATUS MESSAGE
  echo "ci-runs: $2" >&2
  exit "$1"
}

case "${1:-}" in
  -h | --help)
    sed -n '2,/^# Usage:/p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
    exit 0
    ;;
esac
(($# == 3)) || die 2 "usage: ci-runs.sh OWNER/REPO SHA OUTDIR"
repo="$1" sha="$2" out="$3"
[[ "${repo}" =~ ^[A-Za-z0-9][A-Za-z0-9-]*/[A-Za-z0-9._-]+$ ]] || die 2 "not OWNER/REPO: ${repo}"
[[ "${sha}" =~ ^[0-9a-f]{40}$ ]] || die 2 "not a full commit id: ${sha}"
wait_minutes="${CI_WAIT_MINUTES:-60}" start_minutes="${CI_START_MINUTES:-10}"
[[ "${wait_minutes}" =~ ^[0-9]{1,4}$ && "${start_minutes}" =~ ^[0-9]{1,4}$ ]] ||
  die 2 "CI_WAIT_MINUTES and CI_START_MINUTES must be whole numbers"
wait_rounds=$((10#${wait_minutes} * 2)) start_rounds=$((10#${start_minutes} * 2))

mkdir -p "${out}" || die 2 "cannot make ${out}"
for file in "${out}"/*.json; do
  if [[ "${file##*/}" =~ ^(runs-[0-9]+|jobs-[0-9]+-[0-9]+)\.json$ ]]; then
    rm -f "${file:?}"
  fi
done
work="$(mktemp -d)"
trap 'rm -rf "${work:?}"' EXIT

# pages PATH KEY NAME CHECK — every page of PATH into work/NAME-N.json. CHECK is what each item of KEY must hold.
pages() {
  local page=0 have=0 total count file
  while :; do
    page=$((page + 1))
    file="${work}/$3-${page}.json"
    if ! timeout -k 10 "${CALL_SECONDS}" gh api "$1&page=${page}" >"${file}" 2>"${work}/error"; then
      echo "ci-runs: a call failed: $(head -n 1 "${work}/error")" >&2
      return 1
    fi
    jq -e "(.total_count | type == \"number\") and (.$2 | type == \"array\") and all(.$2[]; $4)" \
      "${file}" >/dev/null 2>&1 || die 1 "an answer about ${repo} lacks a field: $3, page ${page}"
    read -r total count < <(jq -r "\"\(.total_count) \(.$2 | length)\"" "${file}")
    have=$((have + count))
    ((have < total)) || return 0
    ((count > 0)) || {
      echo "ci-runs: a page of $3 is missing" >&2
      return 1
    }
  done
}

RUN_FIELDS='(.id | type == "number") and (.head_sha | type == "string") and (.event | type == "string")
  and has("referenced_workflows") and all(.referenced_workflows[]?; .path | type == "string")'
JOB_FIELDS='(.run_id | type == "number") and (.name | type == "string") and has("conclusion")'

# One look at GitHub: 0 every result is there; 1 a call failed; 3 a run still goes; 4 there is no run.
look() {
  local ids id state=0
  rm -f "${work:?}"/*.json
  pages "repos/${repo}/actions/runs?head_sha=${sha}&per_page=100" workflow_runs runs "${RUN_FIELDS}" || return 1
  ids="$(jq -r --arg sha "${sha}" --arg ci "${CI_PATH}@" '.workflow_runs[]
    | select(.head_sha == $sha and .event == "push" and any(.referenced_workflows[]?; .path | startswith($ci)))
    | .id' "${work}"/runs-*.json | sort -un)"
  [[ -n "${ids}" ]] || return 4
  for id in ${ids}; do
    pages "repos/${repo}/actions/runs/${id}/jobs?filter=latest&per_page=${JOBS_PER_PAGE}" jobs "jobs-${id}" "${JOB_FIELDS}" ||
      return 1
    jq -se '[.[].jobs[] | select(.name | endswith("CI OK"))] | length > 0 and all(.conclusion != null)' \
      "${work}/jobs-${id}"-*.json >/dev/null || state=3
  done
  return "${state}"
}

round=0 failed=0
while :; do
  round=$((round + 1))
  state=0
  # `look` runs without -e here: each of its commands that can fail says what follows.
  look || state=$?
  case "${state}" in
    0) break ;;
    1)
      failed=$((failed + 1))
      ((failed < 5)) || die 1 "no result: 5 rounds in a row failed"
      ;;
    *) failed=0 ;;
  esac
  ((state != 4 || round < start_rounds)) ||
    die 1 "no run of the shared CI on a push of ${sha} after ${start_minutes} minutes"
  ((round < wait_rounds)) || die 1 "no result for ${sha} after ${wait_minutes} minutes"
  sleep 30
done
mv "${work:?}"/*.json "${out}/"
echo "ci-runs: the results of ${sha} are in ${out}"
