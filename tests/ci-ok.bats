#!/usr/bin/env bats
# scripts/ci-ok.sh: it passes only when there is a result and every result is "success".

setup() {
  script="${BATS_TEST_DIRNAME}/../scripts/ci-ok.sh"
  unset GITHUB_ACTIONS
}

gate() { NEEDS="$1" run bash "${script}"; }

@test "ci-ok passes when every job succeeded" {
  gate '{"a":{"result":"success"},"b":{"result":"success","outputs":{}}}'
  [ "${status}" -eq 0 ]
}

@test "ci-ok names a failed job" {
  gate '{"a":{"result":"success"},"b":{"result":"failure"}}'
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"b=failure"* ]]
  [[ "${output}" != *"a="* ]]
}

@test "ci-ok names a skipped job" {
  gate '{"a":{"result":"skipped"}}'
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"a=skipped"* ]]
}

@test "ci-ok names a cancelled job" {
  gate '{"a":{"result":"cancelled"}}'
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"a=cancelled"* ]]
}

@test "ci-ok names every job that did not succeed" {
  gate '{"a":{"result":"skipped"},"b":{"result":"cancelled"}}'
  [[ "${output}" == *"a=skipped, b=cancelled"* ]]
}

@test "ci-ok fails on a job with no result" {
  gate '{"a":{},"b":"success"}'
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"a=no result"* ]]
  [[ "${output}" == *"b=unreadable"* ]]
}

@test "ci-ok fails on no jobs" {
  gate '{}'
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"no job results"* ]]
}

@test "ci-ok fails on an empty value" {
  gate ''
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"no job results"* ]]
}

@test "ci-ok fails when the value is not set" {
  run env -u NEEDS bash "${script}"
  [ "${status}" -eq 1 ]
}

@test "ci-ok fails on unreadable JSON" {
  for value in 'not json' '[]' 'null' '{"a":{"result":"success"}} {}' '{"a":{"result":"success"}} x'; do
    gate "${value}"
    [ "${status}" -eq 1 ]
  done
}

@test "ci-ok writes a GitHub error annotation in Actions" {
  GITHUB_ACTIONS=true gate '{"a":{"result":"failure"}}'
  [[ "${output}" == "::error::"* ]]
}
