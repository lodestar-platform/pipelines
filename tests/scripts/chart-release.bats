#!/usr/bin/env bats
# -----------------------------------------------------------------------------
# chart-release.bats — scripts/ci/chart-release.sh: what is packaged and what is checked before a push. `helm` is a
# stub; yq, tar and sha256sum are real.
# -----------------------------------------------------------------------------

# shellcheck disable=SC2016 # stub bodies are single-quoted on purpose
bats_require_minimum_version 1.5.0

setup() {
  load lib/stubs
  stubs_init
  REPO_ROOT="$(cd "${BATS_TEST_DIRNAME}/../.." && pwd)"
  SCRIPT="${REPO_ROOT}/scripts/ci/chart-release.sh"
  export TMPDIR="${BATS_TEST_TMPDIR}" STUB_SEEN="${BATS_TEST_TMPDIR}/seen"
  # `package DIR --version V --app-version V --destination OUT`: writes the file and what it was given.
  # helm runs in a clean environment, without STUB_LOG: it leaves its arguments and environment beside its folder.
  stub helm 'echo "$*" >"${0%/*}/../args"; env >"${0%/*}/../seen"; echo "packaged"; : >"$8/app-$4.tgz"'
  mkdir -p "${BATS_TEST_TMPDIR}/project/charts/app"
  cd "${BATS_TEST_TMPDIR}/project" || return 1
  printf 'apiVersion: v2\nname: app\nversion: 0.1.0\n' >charts/app/Chart.yaml
}

package() { run --separate-stderr bash "${SCRIPT}" package charts/app app 1.2.3 "${BATS_TEST_TMPDIR}/out"; }
depends() { printf 'dependencies:\n  - name: lib\n    version: 1.0.0\n' >>charts/app/Chart.yaml; }

@test "package: the release's version as version and appVersion, a clean environment, the sha256 alone on stdout" {
  STUB_TOKEN=xyzzy package
  [ "${status}" -eq 0 ]
  [ "${output}" = "$(sha256sum "${BATS_TEST_TMPDIR}/out/app-1.2.3.tgz" | cut -d' ' -f1)" ]
  grep -q "^package charts/app --version 1.2.3 --app-version 1.2.3 --destination " "${BATS_TEST_TMPDIR}/args"
  grep -q '^HOME=' "${STUB_SEEN}"
  run ! grep -qE 'xyzzy|^HELM_' "${STUB_SEEN}"
  run ! grep -qx "HOME=${HOME}" "${STUB_SEEN}"
}

@test "package: a declared dependency needs Chart.lock and its vendored copy, a folder or an archive" {
  depends
  package
  [ "${status}" -eq 1 ]
  [[ "${stderr}" == *"::error::the dependency lib is not vendored"* ]]
  mkdir -p charts/app/charts && : >charts/app/charts/lib-1.0.0.tgz
  package
  [ "${status}" -eq 1 ]
  : >charts/app/Chart.lock
  package
  [ "${status}" -eq 0 ]
  rm charts/app/charts/lib-1.0.0.tgz
  : >charts/app/charts/library-1.0.0.tgz
  package
  [ "${status}" -eq 1 ]
}

@test "package: a link out of the chart, a linked Chart.yaml, another apiVersion or a folder outside are refused" {
  ln -s /etc/hostname charts/app/out
  package
  [ "${status}" -eq 1 ]
  [[ "${stderr}" == *"symbolic link"* ]]
  rm charts/app/out
  mv charts/app/Chart.yaml charts/app/real.yaml && ln -s real.yaml charts/app/Chart.yaml
  package
  [ "${status}" -eq 1 ]
  rm charts/app/Chart.yaml && printf 'apiVersion: v1\nname: app\n' >charts/app/Chart.yaml
  package
  [ "${status}" -eq 1 ]
  run bash "${SCRIPT}" package .. app 1.2.3 "${BATS_TEST_TMPDIR}/out"
  [ "${status}" -eq 1 ]
  [ ! -e "${BATS_TEST_TMPDIR}/args" ]
}

# made NAME VERSION: a package as helm lays it out; prints its sha256.
made() {
  mkdir -p "${BATS_TEST_TMPDIR}/made/app"
  printf 'apiVersion: v2\nname: %s\nversion: %s\n' "$1" "$2" >"${BATS_TEST_TMPDIR}/made/app/Chart.yaml"
  tar -czf "${BATS_TEST_TMPDIR}/p.tgz" -C "${BATS_TEST_TMPDIR}/made" app
  sha256sum "${BATS_TEST_TMPDIR}/p.tgz" | cut -d' ' -f1
}
check() { run --separate-stderr bash "${SCRIPT}" check "${BATS_TEST_TMPDIR}/p.tgz" app 1.2.3 "$1"; }

@test "check: the file of the plan passes; another sha256, name or version is refused" {
  local sum
  sum="$(made app 1.2.3)"
  check "${sum}"
  [ "${status}" -eq 0 ]
  check "$(printf '0%.0s' {1..64})"
  [ "${status}" -eq 1 ]
  [[ "${stderr}" == *"not the one that was made"* ]]
  check "$(made app 1.2.4)"
  [ "${status}" -eq 1 ]
  [[ "${stderr}" == *"the package is app 1.2.4, not app 1.2.3"* ]]
  check "$(made other 1.2.3)"
  [ "${status}" -eq 1 ]
}

@test "package: KEEP_APP_VERSION leaves appVersion to Chart.yaml; another value is misuse" {
  stub helm 'echo "$*" >"${0%/*}/../args"; : >"$6/app-$4.tgz"'
  KEEP_APP_VERSION=true package
  [ "${status}" -eq 0 ]
  grep -q "^package charts/app --version 1.2.3 --destination " "${BATS_TEST_TMPDIR}/args"
  KEEP_APP_VERSION=yes package
  [ "${status}" -eq 2 ]
}

@test "misuse ends with 2" {
  run bash "${SCRIPT}" package charts/app app
  [ "${status}" -eq 2 ]
  run bash "${SCRIPT}" push
  [ "${status}" -eq 2 ]
}
