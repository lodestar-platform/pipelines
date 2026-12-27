#!/usr/bin/env bats
# -----------------------------------------------------------------------------
# ci-runs.bats — scripts/ci-runs.sh: it writes GitHub's answers about the CI runs of a commit, once every run has
# its `CI OK`. `gh` is a stand-in (fixtures/image-evidence/fake.py), `sleep` returns at once.
# -----------------------------------------------------------------------------

# shellcheck disable=SC2016 # stub bodies are single-quoted on purpose
bats_require_minimum_version 1.5.0

SHA=0123456789abcdef0123456789abcdef01234567
CI=lodestar-platform/pipelines/.github/workflows/reusable-ci.yml

setup() {
  load lib/stubs
  stubs_init
  stub_nosleep
  REPO_ROOT="$(cd "${BATS_TEST_DIRNAME}/../.." && pwd)"
  SCRIPT="${REPO_ROOT}/scripts/ci-runs.sh"
  export STUB_FAKE="${BATS_TEST_DIRNAME}/fixtures/image-evidence/fake.py"
  export STUB_ROUNDS="${BATS_TEST_TMPDIR}/rounds.json"
  export TMPDIR="${BATS_TEST_TMPDIR}"
  OUT="${BATS_TEST_TMPDIR}/out"
  stub gh 'exec python3 "$STUB_FAKE" gh "$@"'
}

# a_run ID [EVENT] [CALLED]
a_run() {
  jq -nc --argjson id "$1" --arg event "${2:-push}" --arg path "${3:-${CI}}@refs/tags/v1.0.0" --arg sha "${SHA}" \
    '{id: $id, path: ".github/workflows/ci.yml", head_sha: $sha, event: $event, conclusion: "success", referenced_workflows: [{path: $path, sha: $sha, ref: "refs/tags/v1.0.0"}]}'
}
# jobs ID CONCLUSION — a job, and `CI OK` with CONCLUSION (JSON)
jobs() {
  jq -nc --argjson id "$1" --argjson end "$2" \
    '[{id: ($id * 10), run_id: $id, name: "ci / tests", conclusion: "success"}, {id: ($id * 10 + 1), run_id: $id, name: "ci / CI OK", conclusion: $end}]'
}
# a_round RUNS_JSON_LINES [ID JOBS]...
a_round() {
  local runs="$1" all='{}'
  shift
  while (($#)); do
    all="$(jq -c --arg id "$1" --argjson jobs "$2" '.[$id] = $jobs' <<<"${all}")"
    shift 2
  done
  jq -sc --argjson jobs "${all}" '{runs: ., jobs: $jobs}' <<<"${runs}"
}
rounds() { printf '%s\n' "$@" | jq -s . >"${STUB_ROUNDS}"; }
ask() { run --separate-stderr bash "${SCRIPT}" acme/shop "${SHA}" "${OUT}"; }
asked() { cat "${STUB_ROUNDS}.count"; }

@test "it waits for a run that is still going and writes it when it ends, red or green" {
  rounds "$(a_round "$(a_run 1)" 1 "$(jobs 1 null)")" "$(a_round "$(a_run 1)" 1 "$(jobs 1 '"failure"')")"
  ask
  [ "${status}" -eq 0 ]
  [ "$(asked)" -eq 2 ]
  [ "$(jq -r '.jobs[1].conclusion' "${OUT}/jobs-1-1.json")" = failure ]
  [ "$(jq -r '.workflow_runs[0].id' "${OUT}/runs-1.json")" = 1 ]
  stub_called "sleep 30"
}

@test "it waits for every run, and takes every page" {
  export STUB_PAGE_SIZE=1
  local both
  both="$(a_run 1 && a_run 2)"
  rounds "$(a_round "${both}" 1 "$(jobs 1 '"success"')" 2 "$(jobs 2 null)")" \
    "$(a_round "${both}" 1 "$(jobs 1 '"success"')" 2 "$(jobs 2 '"success"')")"
  ask
  [ "${status}" -eq 0 ]
  [ "$(asked)" -eq 2 ]
  local f
  for f in runs-1 runs-2 jobs-1-1 jobs-1-2 jobs-2-1 jobs-2-2; do [ -s "${OUT}/${f}.json" ]; done
}

@test "a run with 90 jobs is asked in pages that GitHub answers in time" {
  local many
  many="$(jq -nc '[range(89) | {id: ., run_id: 1, name: "ci / job \(.)", conclusion: "success"}] + [{id: 89, run_id: 1, name: "ci / CI OK", conclusion: "success"}]')"
  rounds "$(a_round "$(a_run 1)" 1 "${many}")"
  ask
  [ "${status}" -eq 0 ]
  [ "$(asked)" -eq 1 ]
  [ "$(jq -s '[.[].jobs[]] | length' "${OUT}"/jobs-1-*.json)" -eq 90 ]
}

@test "evidence.py reads what it writes" {
  rounds "$(a_round "$(a_run 1)" 1 "$(jobs 1 '"success"')")"
  ask
  [ "${status}" -eq 0 ]
  run python3 "${REPO_ROOT}/scripts/evidence.py" test-summary --commit "${SHA}" --profile standard --mode required \
    --tool-version 1 --out "${BATS_TEST_TMPDIR}/summary.json" "${OUT}"/*.json
  [ "${status}" -eq 0 ]
}

@test "a pull_request run and a run of another workflow are not asked for their jobs" {
  local all
  all="$(a_run 1 && a_run 2 pull_request && a_run 3 push acme/shop/.github/workflows/other.yml)"
  rounds "$(a_round "${all}" 1 "$(jobs 1 '"success"')")"
  ask
  [ "${status}" -eq 0 ]
  [ "$(cd "${OUT}" && echo jobs-*)" = jobs-1-1.json ]
}

@test "a failed call between good ones is tried again" {
  rounds "$(a_round "$(a_run 1)" 1 "$(jobs 1 null)")" '{"fail": true}' \
    "$(a_round "$(a_run 1)" 1 "$(jobs 1 '"success"')")"
  ask
  [ "${status}" -eq 0 ]
  [ "$(asked)" -eq 3 ]
}

@test "five failed rounds in a row end it, four do not" {
  local bad='{"fail": true}' good
  good="$(a_round "$(a_run 1)" 1 "$(jobs 1 '"success"')")"
  rounds "${bad}" "${bad}" "${bad}" "${bad}" "${good}"
  ask
  [ "${status}" -eq 0 ]
  rm "${STUB_ROUNDS}.count"
  rounds "${bad}" "${bad}" "${bad}" "${bad}" "${bad}" "${good}"
  ask
  [ "${status}" -eq 1 ]
  [ "$(asked)" -eq 5 ]
  [[ "${stderr}" == *"5 rounds"* ]]
  [ ! -e "${OUT}/runs-1.json" ]
}

@test "no run of the commit ends it after CI_START_MINUTES, naming the commit" {
  rounds "$(a_round "$(a_run 2 pull_request)")"
  CI_START_MINUTES=2 ask
  [ "${status}" -eq 1 ]
  [ "$(asked)" -eq 4 ]
  [[ "${stderr}" == *"${SHA}"* ]]
}

@test "a run that never ends ends it after CI_WAIT_MINUTES of rounds" {
  rounds "$(a_round "$(a_run 1)" 1 "$(jobs 1 null)")"
  CI_WAIT_MINUTES=3 ask
  [ "${status}" -eq 1 ]
  [ "$(asked)" -eq 6 ]
}

@test "an answer without a field is an error, never no run" {
  local field
  for field in id head_sha event referenced_workflows; do
    rm -f "${STUB_ROUNDS}.count"
    rounds "$(a_round "$(a_run 1 | jq -c "del(.${field})")" 1 "$(jobs 1 '"success"')")"
    ask
    [ "${status}" -eq 1 ]
    [ "$(asked)" -eq 1 ]
    [[ "${stderr}" == *"lacks a field"* ]]
  done
  rm "${STUB_ROUNDS}.count"
  rounds "$(a_round "$(a_run 1)" 1 "$(jobs 1 '"success"' | jq -c 'del(.[1].conclusion)')")"
  ask
  [ "${status}" -eq 1 ]
  [[ "${stderr}" == *"lacks a field"* ]]
}

@test "files of an earlier call are removed, and no other file" {
  mkdir -p "${OUT}"
  touch "${OUT}/runs-7.json" "${OUT}/jobs-7-1.json" "${OUT}/runs-notes.json" "${OUT}/keep.json"
  rounds "$(a_round "$(a_run 1)" 1 "$(jobs 1 '"success"')")"
  ask
  [ "${status}" -eq 0 ]
  [ ! -e "${OUT}/runs-7.json" ]
  [ ! -e "${OUT}/jobs-7-1.json" ]
  [ -e "${OUT}/runs-notes.json" ]
  [ -e "${OUT}/keep.json" ]
}

@test "misuse ends with 2 and asks nothing" {
  local args
  for args in "" "acme/shop ${SHA}" "shop ${SHA} ${OUT}" "acme/shop abc ${OUT}" "acme/shop ${SHA} ${OUT} more"; do
    # shellcheck disable=SC2086 # the words of one case
    run bash "${SCRIPT}" ${args}
    [ "${status}" -eq 2 ]
  done
  CI_WAIT_MINUTES=soon run bash "${SCRIPT}" acme/shop "${SHA}" "${OUT}"
  [ "${status}" -eq 2 ]
  run ! stub_called "gh "
}
