#!/usr/bin/env bats
# scripts/ci/lighthouse-collect.sh: `lhci collect`, tried again only when Lighthouse lost the page's trace.

# shellcheck disable=SC2016 # stub bodies are single-quoted on purpose
bats_require_minimum_version 1.5.0

load lib/stubs

setup() {
  REPO_ROOT="$(cd "${BATS_TEST_DIRNAME}/../.." && pwd)"
  SCRIPT="${REPO_ROOT}/scripts/ci/lighthouse-collect.sh"
  export PROJECT_ROOT="${BATS_TEST_TMPDIR}/my project"
  mkdir -p "${PROJECT_ROOT}"
  stubs_init
  export LOST='Runtime error encountered: Something went wrong with recording the trace over your page load. Please run Lighthouse again. (NO_NAVSTART)'
  export RUNS="${BATS_TEST_TMPDIR}/runs"
}

# lhci FAILURES MESSAGE CODE: each of the first FAILURES calls leaves a report, prints MESSAGE to stderr and ends with
# CODE; the next one leaves its own report and succeeds. Like an lhci that keeps old reports.
lhci() {
  export FAILURES="$1" MESSAGE="$2" CODE="$3"
  stub pnpm 'echo x >>"$RUNS"; n=$(wc -l <"$RUNS"); mkdir -p .lighthouseci; : >".lighthouseci/lhr-$n.json"
echo "Run #1 of try $n"
if ((n <= FAILURES)); then echo "$MESSAGE" >&2; exit "$CODE"; fi'
}

calls() { wc -l <"${RUNS}"; }
reports() { ls "${PROJECT_ROOT}/.lighthouseci"; }

@test "success is one call, with the config, and no notice" {
  lhci 0 '' 0
  run bash "${SCRIPT}"
  [ "${status}" -eq 0 ]
  [ "$(calls)" -eq 1 ]
  [[ "${output}" == *"Run #1 of try 1"* ]]
  [[ "${output}" != *"::notice"* ]]
  stub_called 'pnpm exec lhci collect --config=lighthouserc.json'
}

@test "a lost trace is tried again, with one notice, and the failed try's reports are gone" {
  lhci 1 "${LOST}" 1
  : >"${PROJECT_ROOT}/keep"
  run bash "${SCRIPT}"
  [ "${status}" -eq 0 ]
  [ "$(calls)" -eq 2 ]
  [ "$(grep -c '^::notice' <<<"${output}")" -eq 1 ]
  [[ "${output}" == *"::notice title=Lighthouse::"*"NO_NAVSTART"*"attempt 2 of 3"* ]]
  [ "$(reports)" = lhr-2.json ]
  [ -f "${PROJECT_ROOT}/keep" ]
}

@test "a lost trace three times fails with lhci's code" {
  lhci 9 "${LOST}" 7
  run bash "${SCRIPT}"
  [ "${status}" -eq 7 ]
  [ "$(calls)" -eq 3 ]
  [ "$(grep -c '^::notice' <<<"${output}")" -eq 2 ]
}

@test "another error fails at once, also another runtime error" {
  lhci 9 'Runtime error encountered: The page did not paint any content. (NO_FCP)' 1
  run bash "${SCRIPT}"
  [ "${status}" -eq 1 ]
  [ "$(calls)" -eq 1 ]
  [[ "${output}" == *"NO_FCP"* ]]
  [[ "${output}" != *"::notice"* ]]
  [ "$(reports)" = lhr-1.json ]
}
