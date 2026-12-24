#!/usr/bin/env bats
# check-pnpm-version.mjs: the pnpm that runs is the one the package.json of PROJECT_ROOT names.
# shellcheck disable=SC2016 # the stand-in expands its own variables

bats_require_minimum_version 1.5.0

setup() {
  SCRIPT="$(cd "${BATS_TEST_DIRNAME}/../.." && pwd)/scripts/ci/check-pnpm-version.mjs"
  P="${BATS_TEST_TMPDIR}/my project"
  mkdir -p "${P}" "${BATS_TEST_TMPDIR}/bin" "${BATS_TEST_TMPDIR}/elsewhere"
  cd "${BATS_TEST_TMPDIR}/elsewhere" || return 1
  # Like pnpm: unless told to ignore it, it runs the version that packageManager names.
  printf '%s\n' '#!/bin/sh' 'if [ "$pnpm_config_pm_on_fail" = ignore ]; then echo "${STUB_PNPM:-12.0.1}"' \
    'else sed -n "s/.*pnpm@\([0-9.]*\).*/\1/p" package.json; fi' >"${BATS_TEST_TMPDIR}/bin/pnpm"
  chmod +x "${BATS_TEST_TMPDIR}/bin/pnpm"
  export PATH="${BATS_TEST_TMPDIR}/bin:${PATH}" PROJECT_ROOT="${P}"
  unset PINNED_PNPM_VERSION pnpm_config_pm_on_fail
  echo '{"packageManager": "pnpm@12.0.1"}' >"${P}/package.json"
}

@test "the same version passes, silently" {
  run -0 node "${SCRIPT}"
  [ -z "${output}" ]
}

@test "without PROJECT_ROOT the current folder is the project" {
  cd "${P}"
  unset PROJECT_ROOT
  STUB_PNPM=12.0.2 run -1 node "${SCRIPT}"
  [[ "${output}" == *"pnpm 12.0.2 is running but packageManager names pnpm@12.0.1"* ]]
}

@test "another version fails" {
  STUB_PNPM=11.0.0 run -1 node "${SCRIPT}"
  [[ "${output}" == *"pnpm 11.0.0 is running"* ]]
}

@test "no exact packageManager fails" {
  echo '{}' >"${P}/package.json"
  run -1 node "${SCRIPT}"
  [[ "${output}" == *"packageManager must be pnpm@"* ]]
}

@test "no pnpm on PATH fails" {
  rm "${BATS_TEST_TMPDIR}/bin/pnpm"
  local node
  node="$(command -v node)"
  PATH="${BATS_TEST_TMPDIR}/bin" run -1 "${node}" "${SCRIPT}"
  [[ "${output}" == *"(none on PATH)"* ]]
}

@test "no package.json fails" {
  rm "${P}/package.json"
  run -1 node "${SCRIPT}"
  [[ "${output}" == *"ENOENT"* ]]
}

@test "a PROJECT_ROOT that is no folder is exit 2" {
  PROJECT_ROOT="${P}/nope" run -2 node "${SCRIPT}"
  [[ "${output}" == *"PROJECT_ROOT is not a folder: ${P}/nope"* ]]
}

@test "started through a link it still checks" {
  ln -s "${SCRIPT}" "${BATS_TEST_TMPDIR}/link.mjs"
  STUB_PNPM=11.0.0 run -1 node "${BATS_TEST_TMPDIR}/link.mjs"
}

@test "the pinned pnpm is asked, not the one packageManager would switch to" {
  echo '{"packageManager": "pnpm@11.0.0"}' >"${P}/package.json"
  run -1 node "${SCRIPT}"
  [[ "${output}" == *"pnpm 12.0.1 is running but packageManager names pnpm@11.0.0"* ]]
}

@test "packageManager that differs from the pin fails, with both versions" {
  PINNED_PNPM_VERSION=12.0.1 run -0 node "${SCRIPT}"
  STUB_PNPM=12.0.1 PINNED_PNPM_VERSION=12.5.0 run -1 node "${SCRIPT}"
  [[ "${output}" == *"packageManager names pnpm@12.0.1 but mise.toml pins pnpm 12.5.0"* ]]
}
