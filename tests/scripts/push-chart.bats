#!/usr/bin/env bats
# -----------------------------------------------------------------------------
# push-chart.bats — scripts/release/push-chart.sh against a stub helm that follows a script of answers, with no real sleep:
# the attempts and their waits, the refusal that is not retried, the digest and the exit status.
# -----------------------------------------------------------------------------

# shellcheck disable=SC2016 # stub bodies are single-quoted on purpose
bats_require_minimum_version 1.5.0

load lib/stubs

# The script puts the .tools/bin beside it first on PATH: a copy without one, so a stand-in is not hidden.
own_copy() {
  OWN="${BATS_TEST_TMPDIR}/own"
  mkdir -p "${OWN}/.github" "${OWN}/.tools"
  cp -R "${REPO_ROOT}/scripts" "${OWN}/scripts"
  cp -R "${REPO_ROOT}/.github/scripts" "${OWN}/.github/scripts"
  ln -s "${REPO_ROOT}/.tools/venv" "${OWN}/.tools/venv"
}

setup() {
  REPO_ROOT="$(cd "${BATS_TEST_DIRNAME}/../.." && pwd)"
  own_copy
  SCRIPT="${OWN}/scripts/release/push-chart.sh"
  stubs_init
  stub_nosleep
  export ANSWERS="${BATS_TEST_TMPDIR}/answers" COUNT="${BATS_TEST_TMPDIR}/count"
  : >"${COUNT}"
  # line N of ANSWERS is the answer to call N: ok, nodigest, notfound or denied
  stub helm 'echo call >>"$COUNT"
case "$(sed -n "$(wc -l <"$COUNT")p" "$ANSWERS")" in
  ok) echo "Pushed: ghcr.io/o/r/charts/c:1.2.3" >&2; echo "Digest: sha256:$(printf "a%.0s" {1..64})" >&2 ;;
  nodigest) echo "Pushed: ghcr.io/o/r/charts/c:1.2.3" ;;
  notfound) echo "Error: failed to perform \"Tag\" on destination: sha256:abc: not found" >&2; exit 1 ;;
  denied) echo "Error: DENIED: permission_denied: write_package" >&2; exit 1 ;;
  *) exit 99 ;;
esac'
  unset PUSH_CHART_WAIT_SECONDS
  export GITHUB_ACTIONS=true
}

push() { run --separate-stderr bash "${SCRIPT}" c-1.2.3.tgz oci://ghcr.io/o/r/charts; }
calls() { wc -l <"${COUNT}"; }

@test "not found on the Tag, then success: the digest alone on stdout, 2 calls of the same package" {
  printf '%s\n' notfound ok >"${ANSWERS}"
  push
  [ "${status}" -eq 0 ]
  [ "${output}" = "sha256:$(printf 'a%.0s' {1..64})" ]
  [ "$(calls)" -eq 2 ]
  [ "$(grep -c '^helm push c-1.2.3.tgz oci://ghcr.io/o/r/charts$' "${STUB_LOG}")" -eq 2 ]
  [[ "${stderr}" == *'"Tag" on destination'* && "${stderr}" == *"Pushed: "* ]]
  [[ "${stderr}" != *"::error::"* ]]
  stub_called "sleep 10"
}

@test "a permission refusal stops after 1 call and names the package settings" {
  printf '%s\n' denied ok >"${ANSWERS}"
  push
  [ "${status}" -eq 1 ]
  [ -z "${output}" ]
  [ "$(calls)" -eq 1 ]
  [[ "${stderr}" == *"permission_denied: write_package"* ]]
  [[ "${stderr}" == *"::error::helm push failed: "*"package settings"*"re-run the failed jobs (wiki/releasing.md, The chart)"* ]]
  run ! stub_called "sleep"
}

@test "not found 4 times: 4 calls, waits of 10, 30 and 60, and the error names the re-run" {
  printf '%s\n' notfound notfound notfound notfound ok >"${ANSWERS}"
  push
  [ "${status}" -eq 1 ]
  [ -z "${output}" ]
  [ "$(calls)" -eq 4 ]
  [ "$(grep '^sleep ' "${STUB_LOG}" | tr '\n' ,)" = "sleep 10,sleep 30,sleep 60," ]
  [[ "${stderr}" == *"::error::"*"did not accept the push after 4 attempts"*"sha256:abc: not found"*"re-run the failed jobs"* ]]
}

@test "PUSH_CHART_WAIT_SECONDS overrides the waits; a list that is not three numbers exits 2 with no call" {
  printf '%s\n' notfound notfound notfound ok >"${ANSWERS}"
  PUSH_CHART_WAIT_SECONDS="0 1 2" push
  [ "${status}" -eq 0 ]
  [ "$(grep '^sleep ' "${STUB_LOG}" | tr '\n' ,)" = "sleep 0,sleep 1,sleep 2," ]
  : >"${COUNT}"
  PUSH_CHART_WAIT_SECONDS="0 x" push
  [ "${status}" -eq 2 ]
  [ "$(calls)" -eq 0 ]
}

@test "success without a Digest line exits 1" {
  printf '%s\n' nodigest >"${ANSWERS}"
  push
  [ "${status}" -eq 1 ]
  [ -z "${output}" ]
  [ "$(calls)" -eq 1 ]
  [[ "${stderr}" == *"::error::helm push reported no valid digest"* ]]
}

@test "no arguments, or three: the usage, exit 2, helm not called" {
  run bash "${SCRIPT}"
  [ "${status}" -eq 2 ]
  [[ "${output}" == *"usage: push-chart.sh PACKAGE OCI_REPOSITORY"* ]]
  run bash "${SCRIPT}" a b c
  [ "${status}" -eq 2 ]
  [[ "${output}" == *"usage: push-chart.sh"* ]]
  [ "$(calls)" -eq 0 ]
}
