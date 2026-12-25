#!/usr/bin/env bats

setup() {
  script="${BATS_TEST_DIRNAME}/../scripts/ci/pr-title.sh"
  export GITHUB_STEP_SUMMARY="${BATS_TEST_TMPDIR}/summary"
  : >"${GITHUB_STEP_SUMMARY}"
}

check() { PR_TITLE="$1" PR_BREAKING="${2:-false}" run bash "${script}"; }

@test "a Conventional Commit title passes" {
  for title in "feat: add a thing" "fix(deps): raise it" "refactor(a,b/c)!: change it" "ci!: x"; do
    check "${title}"
    [ "${status}" -eq 0 ] || { echo "${title}: ${output}"; false; }
  done
}

@test "another title fails" {
  for title in "" "Add a thing" "feat:add" "feat: " "feature: x" "Feat: x" "feat(): x" "feat(A): x" \
    "feat (x): y" " feat: x" "docs,build: x" "release: 1.2.3" $'feat: x\ny' $'feat: x\ty' $'x\nfeat: y'; do
    check "${title}"
    [ "${status}" -eq 1 ] || { echo "${title@Q}: ${status} ${output}"; false; }
  done
}

@test "the breaking-change label needs the breaking marker" {
  check "feat: x" true
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"breaking marker"* ]]
  check "feat(api)!: x" true
  [ "${status}" -eq 0 ]
}

@test "the title is never printed or written to the summary" {
  for title in '::error::STUB_MARK' '##[error]STUB_MARK' '[STUB_MARK](http://x) <img>' 'feat: STUB_MARK ::warning::x'; do
    check "${title}" true
    [[ "${output}" != *STUB_MARK* ]] || { echo "${output}"; false; }
    run cat "${GITHUB_STEP_SUMMARY}"
    [[ "${output}" != *STUB_MARK* ]] || { echo "${output}"; false; }
  done
}

@test "a title is never run" {
  check "feat: \$(touch ${BATS_TEST_TMPDIR}/ran) \`touch ${BATS_TEST_TMPDIR}/ran\`"
  [ "${status}" -eq 0 ]
  [ ! -e "${BATS_TEST_TMPDIR}/ran" ]
}

@test "without the title or with another label value it is misuse" {
  run env -u PR_TITLE PR_BREAKING=false bash "${script}"
  [ "${status}" -eq 2 ]
  run env -u PR_BREAKING PR_TITLE="feat: x" bash "${script}"
  [ "${status}" -eq 2 ]
  check "feat: x" yes
  [ "${status}" -eq 2 ]
}

@test "the verdict is in the summary" {
  check "feat: x"
  grep -q 'title ok' "${GITHUB_STEP_SUMMARY}"
  check "nope"
  grep -q 'title refused' "${GITHUB_STEP_SUMMARY}"
}

@test "the titles of Renovate, Dependabot and release-please pass" {
  for title in "chore(deps): update dependency ruff to v0.15.0" "fix(deps): update all non-major dependencies" \
    "chore(deps): lock file maintenance" "build(deps): bump actions/checkout from 6.0.0 to 7.0.1" \
    "build(deps-dev): bump the dev group across 1 directory with 3 updates" "chore(main): release 1.2.3" \
    "chore: release main"; do
    check "${title}"
    [ "${status}" -eq 0 ] || { echo "${title}: ${output}"; false; }
  done
}
