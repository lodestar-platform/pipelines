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

@test "release-name.sh passes over the keys that only the plan reads" {
  local project="${BATS_TEST_TMPDIR}/plan-keys" value
  mkdir -p "${project}"
  for value in '[infra/k8s/bootstrap]' '[., b]  # why' $'\n  - infra/k8s/bootstrap'; do
    printf 'manifest_folders: %s\nname: my-app\nkind_suites:\n  - node: floor\n    targets: [a]\n' "${value}" >"${project}/project.yaml"
    run env -u SERVICE_NAME PROJECT_ROOT="${project}" bash "${BATS_TEST_DIRNAME}/../../scripts/ci/release-name.sh"
    [ "${status}" -eq 0 ]
    [ "${output}" = my-app ]
  done
}

@test "release-name.sh refuses a plan key that is there twice" {
  printf 'name: my-app\nmanifest_folders: [a]\nmanifest_folders: [b]\n' >"${BATS_TEST_TMPDIR}/project.yaml"
  run env -u SERVICE_NAME PROJECT_ROOT="${BATS_TEST_TMPDIR}" bash "${BATS_TEST_DIRNAME}/../../scripts/ci/release-name.sh"
  [ "${status}" -eq 2 ]
  [[ "${output}" == *"manifest_folders is there twice"* ]]
}
