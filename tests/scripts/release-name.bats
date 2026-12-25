#!/usr/bin/env bats
# release-name.sh: the release name of a run, from SERVICE_NAME or the project's project.yaml.

setup() {
  SCRIPT="$(cd "${BATS_TEST_DIRNAME}/../.." && pwd)/scripts/ci/release-name.sh"
  P="${BATS_TEST_TMPDIR}/p"
  mkdir -p "${P}"
  echo 'name: myservice' >"${P}/project.yaml"
  export PROJECT_ROOT="${P}"
  unset SERVICE_NAME
}

@test "the name of project.yaml is printed" {
  run bash "${SCRIPT}"
  [ "${status}" -eq 0 ]
  [ "${output}" = "myservice" ]
}

@test "the variable wins, and one that cannot work is refused" {
  SERVICE_NAME=other run bash "${SCRIPT}"
  [ "${status}" -eq 0 ]
  [ "${output}" = "other" ]
  SERVICE_NAME='a b' run bash "${SCRIPT}"
  [ "${status}" -eq 2 ]
}

@test "a project without project.yaml is refused" {
  rm "${P}/project.yaml"
  run bash "${SCRIPT}"
  [ "${status}" -eq 2 ]
}
