#!/usr/bin/env bats
# -----------------------------------------------------------------------------
# image-checks.bats — scripts/ci/image-checks.sh against a stub docker.
#
# The stub answers from STUB_* variables, so no image is built or run. Each check has a
# passing and a failing case; the container is removed on failure; the wait bound is
# tested as arithmetic and as a run that exceeds it.
# -----------------------------------------------------------------------------

# shellcheck disable=SC2030,SC2031 # signal_removes_container runs the script and its caller reads $status

bats_require_minimum_version 1.5.0

NS=1000000000

setup() {
  REPO_ROOT="$(cd "${BATS_TEST_DIRNAME}/../.." && pwd)"
  SCRIPT="${REPO_ROOT}/scripts/ci/image-checks.sh"
  export IMAGE_CHECKS_POLL=0.05
  export HEALTHCHECK_EXEMPT_IDS=waf
  export PROJECT_ROOT="${BATS_TEST_TMPDIR}/project" GIT_CEILING_DIRECTORIES="${BATS_TEST_TMPDIR}"
  git init -q "${PROJECT_ROOT}"
  for f in slim full waf sneaky; do echo "FROM scratch" >"${PROJECT_ROOT}/Dockerfile.${f}"; done
  git -C "${PROJECT_ROOT}" add .
  export STUB_LOG="${BATS_TEST_TMPDIR}/docker.log"
  : >"${STUB_LOG}"
  export IMAGE_CHECKS_MANIFEST="${BATS_TEST_TMPDIR}/images.yml"
  cat >"${IMAGE_CHECKS_MANIFEST}" <<'YML'
schema_version: 1
runners: {linux/amd64: ubuntu-24.04}
images:
  - id: slim
    repository: "ghcr.io/o/r/slim"
    dockerfile: Dockerfile.slim
    distroless: true
    run_env:
      MODE: alone
    run_args: ["--read-only"]
  - id: full
    repository: "ghcr.io/o/r/full"
    dockerfile: Dockerfile.full
    distroless: false
  - id: waf
    repository: "ghcr.io/o/r/waf"
    dockerfile: Dockerfile.waf
    distroless: true
    healthcheck_exempt: "no probe binary; Kubernetes probes the health listener"
YML
  # A healthy, non-root image with every label, as the stub default.
  export STUB_USER=10001
  export STUB_HC_TEST='[CMD /probe]'
  export STUB_HC_TIMES="0 $((1 * NS)) $((1 * NS)) 1"
  export STUB_STATES="${BATS_TEST_TMPDIR}/states"
  echo "running healthy" >"${STUB_STATES}"
  mkdir -p "${BATS_TEST_TMPDIR}/rootfs/usr/bin" "${BATS_TEST_TMPDIR}/rootfs/etc"
  touch "${BATS_TEST_TMPDIR}/rootfs/usr/bin/python3" "${BATS_TEST_TMPDIR}/rootfs/etc/passwd"
  export STUB_TAR="${BATS_TEST_TMPDIR}/export.tar"
  tar -C "${BATS_TEST_TMPDIR}/rootfs" -cf "${STUB_TAR}" .
  mkdir -p "${BATS_TEST_TMPDIR}/bin"
  cp "${BATS_TEST_DIRNAME}/fixtures/docker-stub.sh" "${BATS_TEST_TMPDIR}/bin/docker"
  PATH="${BATS_TEST_TMPDIR}/bin:${PATH}"
}

@test "all checks pass for a healthy distroless image" {
  run bash "${SCRIPT}" slim ghcr.io/o/r/slim:t
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"user: ok"* ]]
  [[ "${output}" == *"no shell: ok"* ]]
  [[ "${output}" == *"healthcheck: ok"* ]]
  [[ "${output}" == *"labels: ok"* ]]
}

@test "usage: missing arguments fail" {
  run bash "${SCRIPT}" slim
  [ "${status}" -eq 2 ]
  [[ "${output}" == *"usage:"* ]]
}

@test "an unknown image id fails" {
  run bash "${SCRIPT}" nope ghcr.io/o/r/x:t
  [ "${status}" -ne 0 ]
  [[ "${output}" == *"::error::"*"nope"* ]]
}

@test "user: root (uid 0) fails" {
  STUB_USER=0 run bash "${SCRIPT}" slim ref:t
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"::error::"*"user"* ]]
}

@test "user: an empty user (root by default) fails" {
  STUB_USER='' run bash "${SCRIPT}" slim ref:t
  [ "${status}" -eq 1 ]
}

@test "user: a name instead of a number fails" {
  STUB_USER=appuser run bash "${SCRIPT}" slim ref:t
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"::error::"*"appuser"* ]]
}

@test "user: uid:gid with a non-zero uid passes" {
  STUB_USER=10001:10001 run bash "${SCRIPT}" slim ref:t
  [ "${status}" -eq 0 ]
}

@test "distroless: a shell in the filesystem fails" {
  touch "${BATS_TEST_TMPDIR}/rootfs/usr/bin/sh"
  tar -C "${BATS_TEST_TMPDIR}/rootfs" -cf "${STUB_TAR}" .
  run bash "${SCRIPT}" slim ref:t
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"::error::"*"/usr/bin/sh"* ]]
}

@test "distroless: a fetcher in /usr/local/bin fails" {
  mkdir -p "${BATS_TEST_TMPDIR}/rootfs/usr/local/bin"
  touch "${BATS_TEST_TMPDIR}/rootfs/usr/local/bin/curl"
  tar -C "${BATS_TEST_TMPDIR}/rootfs" -cf "${STUB_TAR}" .
  run bash "${SCRIPT}" slim ref:t
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"/usr/local/bin/curl"* ]]
}

@test "distroless: a similar name (shfmt, python3-pip) is not a shell" {
  touch "${BATS_TEST_TMPDIR}/rootfs/usr/bin/shfmt" "${BATS_TEST_TMPDIR}/rootfs/usr/bin/pipe"
  tar -C "${BATS_TEST_TMPDIR}/rootfs" -cf "${STUB_TAR}" .
  run bash "${SCRIPT}" slim ref:t
  [ "${status}" -eq 0 ]
}

@test "non-distroless: a shell is allowed and the log says the check is skipped" {
  touch "${BATS_TEST_TMPDIR}/rootfs/usr/bin/sh"
  tar -C "${BATS_TEST_TMPDIR}/rootfs" -cf "${STUB_TAR}" .
  run bash "${SCRIPT}" full ref:t
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"no shell: skipped"* ]]
  run ! grep -q '^export' "${STUB_LOG}"
}

@test "the filesystem is only inspected, never executed" {
  run bash "${SCRIPT}" slim ref:t
  [ "${status}" -eq 0 ]
  # the only docker run is the health container, never an exec or a run of the image's tools
  run ! grep -q '^exec' "${STUB_LOG}"
  [ "$(grep -c '^run ' "${STUB_LOG}")" -eq 1 ]
}

@test "labels: a missing label fails and names it" {
  STUB_LABEL_REVISION='' run bash "${SCRIPT}" slim ref:t
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"::error::"*"revision"* ]]
}

@test "labels: unknown passes without --strict" {
  STUB_LABEL_VERSION=unknown run bash "${SCRIPT}" slim ref:t
  [ "${status}" -eq 0 ]
}

@test "labels: unknown fails with --strict" {
  STUB_LABEL_CREATED=unknown run bash "${SCRIPT}" --strict slim ref:t
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"::error::"*"created"*"unknown"* ]]
}

@test "labels: the Dockerfiles' default source passes without --strict and fails with it" {
  STUB_LABEL_SOURCE=unknown run bash "${SCRIPT}" slim ref:t
  [ "${status}" -eq 0 ]
  STUB_LABEL_SOURCE=unknown run bash "${SCRIPT}" --strict slim ref:t
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"::error::"*"source"*"unknown"* ]]
}

@test "labels: real values pass with --strict" {
  STUB_LABEL_SOURCE="https://github.com/acme/widget" run bash "${SCRIPT}" --strict slim ref:t
  [ "${status}" -eq 0 ]
}

@test "healthcheck: an image without one fails" {
  STUB_HC_TEST='' run bash "${SCRIPT}" slim ref:t
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"::error::"*"HEALTHCHECK"* ]]
}

@test "healthcheck: an exempt image is not run, and the log gives the manifest's reason" {
  STUB_HC_TEST="" run bash "${SCRIPT}" waf ref:t
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"healthcheck: skipped (no probe binary; Kubernetes probes the health listener)"* ]]
  run grep -q '^run ' "${STUB_LOG}"
  [ "${status}" -ne 0 ]
}

@test "healthcheck: an exemption the caller did not allow refuses the manifest, and nothing is run" {
  cat >>"${IMAGE_CHECKS_MANIFEST}" <<'YML'
  - id: sneaky
    repository: "ghcr.io/o/r/sneaky"
    dockerfile: Dockerfile.sneaky
    distroless: true
    healthcheck_exempt: "flaky"
YML
  run bash "${SCRIPT}" sneaky ref:t
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"healthcheck_exempt is allowed only for waf, not 'sneaky'"* ]]
  run ! grep -q '^run ' "${STUB_LOG}"
}

@test "healthcheck: an exempt image that declares a HEALTHCHECK fails (the exemption would hide it)" {
  run bash "${SCRIPT}" waf ref:t
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"::error::"*"declares a HEALTHCHECK"* ]]
}

@test "healthcheck: the exemption is per image; the others still need one" {
  STUB_HC_TEST='' run bash "${SCRIPT}" slim ref:t
  [ "${status}" -eq 1 ]
}

@test "healthcheck: NONE counts as no healthcheck" {
  STUB_HC_TEST='[NONE]' run bash "${SCRIPT}" slim ref:t
  [ "${status}" -eq 1 ]
}

@test "healthcheck: starting then healthy passes" {
  printf 'running starting\nrunning starting\nrunning healthy\n' >"${STUB_STATES}"
  run bash "${SCRIPT}" slim ref:t
  [ "${status}" -eq 0 ]
}

@test "healthcheck: the container runs without published ports and with the manifest's settings" {
  run bash "${SCRIPT}" slim ref:t
  [ "${status}" -eq 0 ]
  line="$(grep '^run ' "${STUB_LOG}")"
  [[ "${line}" == *"-e MODE=alone"* ]]
  [[ "${line}" == *"--read-only"* ]]
  [[ "${line}" != *" -p "* && "${line}" != *"-P"* && "${line}" != *"--publish"* ]]
  [[ "${line}" =~ --name\ image-checks-slim- ]]
}

@test "healthcheck: unhealthy fails and shows the health log and container logs" {
  echo "running unhealthy" >"${STUB_STATES}"
  run bash "${SCRIPT}" slim ref:t
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"::error::"*"unhealthy"* ]]
  [[ "${output}" == *"probe refused"* ]]
  [[ "${output}" == *"app log line"* ]]
}

@test "healthcheck: an exited container fails" {
  echo "exited starting" >"${STUB_STATES}"
  run bash "${SCRIPT}" slim ref:t
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"::error::"*"exited"* ]]
  [[ "${output}" == *"app log line"* ]]
}

@test "healthcheck: an exited container is reported as exited even when docker marks it unhealthy" {
  echo "exited unhealthy" >"${STUB_STATES}"
  run bash "${SCRIPT}" slim ref:t
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"::error::"*"exited"* ]]
}

@test "healthcheck: staying in starting past the bound fails" {
  echo "running starting" >"${STUB_STATES}"
  SECONDS=0
  run bash "${SCRIPT}" slim ref:t
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"::error::"*"not healthy within 2s"* ]]
  [ "${SECONDS}" -le 10 ]
}

@test "the container is removed by its exact name on failure and on success" {
  echo "running unhealthy" >"${STUB_STATES}"
  run bash "${SCRIPT}" slim ref:t
  name="$(sed -n 's/^run .*--name \([^ ]*\) .*/\1/p' "${STUB_LOG}")"
  [ -n "${name}" ]
  grep -qx "rm -f ${name}" "${STUB_LOG}"
  : >"${STUB_LOG}"
  echo "running healthy" >"${STUB_STATES}"
  run bash "${SCRIPT}" slim ref:t
  name="$(sed -n 's/^run .*--name \([^ ]*\) .*/\1/p' "${STUB_LOG}")"
  grep -qx "rm -f ${name}" "${STUB_LOG}"
}

@test "the filesystem container is removed too" {
  run bash "${SCRIPT}" slim ref:t
  name="$(sed -n 's/^create --name \([^ ]*\) .*/\1/p' "${STUB_LOG}")"
  [ -n "${name}" ]
  grep -qx "rm -f ${name}" "${STUB_LOG}"
}

@test "nothing but exact-name removal is used to clean up" {
  run bash "${SCRIPT}" slim ref:t
  run ! grep -Eq '^(ps|stop|kill|prune|system)' "${STUB_LOG}"
  run ! grep -q 'prune' "${STUB_LOG}"
}

# The bound: start period + interval x retries + timeout, in whole seconds, with Docker's defaults
# (interval 30s, timeout 30s, retries 3) for zero values.
bound() { bash -c 'source "$1"; wait_bound "${@:2}"' _ "${SCRIPT}" "$@"; }

@test "wait bound: start + interval x retries + timeout" {
  run bound $((30 * NS)) $((10 * NS)) $((5 * NS)) 5
  [ "${output}" -eq 85 ]
}

@test "wait bound: the backend's settings" {
  run bound $((15 * NS)) $((10 * NS)) $((5 * NS)) 3
  [ "${output}" -eq 50 ]
}

@test "wait bound: zero values take Docker's defaults" {
  run bound 0 0 0 0
  [ "${output}" -eq 120 ]
}

@test "wait bound: fractions round up" {
  run bound 0 $((1500000000)) $((500000000)) 1
  [ "${output}" -eq 2 ]
}

# A docker call that fails is reported with ::error:: naming the step and the image, and fails closed.
@test "a failing docker call is reported with ::error:: naming the step and the image" {
  for step in user hctest labels create export run state; do
    STUB_FAIL="${step}" run bash "${SCRIPT}" slim ghcr.io/o/r/slim:t
    [ "${status}" -eq 1 ] || {
      echo "step ${step}: status ${status}"; return 1
    }
    [[ "${output}" == *"::error::"*"ghcr.io/o/r/slim:t"* ]] || {
      echo "step ${step}: ${output}"; return 1
    }
  done
}

@test "a failing docker call names its step" {
  STUB_FAIL=hctimes run bash "${SCRIPT}" slim ref:t
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"::error::"*"HEALTHCHECK timings"*"ref:t"* ]]
  STUB_FAIL=run run bash "${SCRIPT}" slim ref:t
  [[ "${output}" == *"::error::"*"docker run"*"ref:t"* ]]
  STUB_FAIL='create' run bash "${SCRIPT}" slim ref:t
  [[ "${output}" == *"::error::"*"docker create"*"ref:t"* ]]
  STUB_FAIL='export' run bash "${SCRIPT}" slim ref:t
  [[ "${output}" == *"::error::"*"docker export"*"ref:t"* ]]
}

@test "a failing docker call does not stop the other checks" {
  STUB_FAIL=user run bash "${SCRIPT}" slim ref:t
  [[ "${output}" == *"healthcheck: ok"* ]]
  [[ "${output}" == *"labels: ok"* ]]
}

@test "a failing docker call still removes the container" {
  STUB_FAIL=state run bash "${SCRIPT}" slim ref:t
  name="$(sed -n 's/^run .*--name \([^ ]*\) .*/\1/p' "${STUB_LOG}")"
  grep -qx "rm -f ${name}" "${STUB_LOG}"
}

# --- the shared library, lost failures, redaction, signals -------------------------------------------------------------

# tree_init: a small copy of the repository (the script, the library, a .tools/bin of stand-ins) so a stand-in for yq,
# sed or grep sits in front of every tool of the machine, whatever the script puts on PATH.
tree_init() {
  TREE="${BATS_TEST_TMPDIR}/tree"
  mkdir -p "${TREE}/scripts/ci" "${TREE}/scripts/lib" "${TREE}/.tools/bin"
  cp "${SCRIPT}" "${TREE}/scripts/ci/image-checks.sh"
  cp "${REPO_ROOT}/scripts/lib/common.sh" "${TREE}/scripts/lib/common.sh"
  mkdir -p "${TREE}/.github"
  cp -R "${REPO_ROOT}/.github/scripts" "${TREE}/.github/scripts"
  ln -s "${REPO_ROOT}/.tools/venv" "${TREE}/.tools/venv"
  TSCRIPT="${TREE}/scripts/ci/image-checks.sh"
}

# real_tool NAME: the machine's tool, by absolute path, for a stand-in that passes most calls on.
real_tool() { command -v "$1"; }

# tree_stub NAME PATTERN EXIT: NAME in the tree's .tools/bin fails with EXIT when its arguments contain PATTERN
# and otherwise runs the real tool.
tree_stub() {
  printf '%s\n' '#!/usr/bin/env bash' \
    "[[ \"\$*\" != *'$2'* ]] || { echo \"stub $1: forced failure\" >&2; exit $3; }" \
    "exec \"$(real_tool "$1")\" \"\$@\"" >"${TREE}/.tools/bin/$1"
  chmod +x "${TREE}/.tools/bin/$1"
}

@test "-h and --help print the header on stdout and exit 0 without docker or yq" {
  mkdir -p "${BATS_TEST_TMPDIR}/sys"
  for t in bash env sed dirname cat tr date; do ln -s "$(real_tool "${t}")" "${BATS_TEST_TMPDIR}/sys/${t}"; done
  for flag in -h --help; do
    run --separate-stderr env PATH="${BATS_TEST_TMPDIR}/sys" "$(real_tool bash)" "${SCRIPT}" "${flag}"
    [ "${status}" -eq 0 ]
    [[ "${output}" == *"Usage: image-checks.sh"* ]]
    [ -z "${stderr}" ]
  done
}

@test "a missing yq exits 127 with the install hint" {
  tree_init
  mkdir -p "${BATS_TEST_TMPDIR}/sys"
  for t in bash env sed grep dirname cat tr; do ln -s "$(real_tool "${t}")" "${BATS_TEST_TMPDIR}/sys/${t}"; done
  ln -s "${BATS_TEST_TMPDIR}/bin/docker" "${BATS_TEST_TMPDIR}/sys/docker"
  run -127 env PATH="${BATS_TEST_TMPDIR}/sys" "$(real_tool bash)" "${TSCRIPT}" slim ref:t
  [[ "${output}" == *"yq"* ]]
}

@test "a manifest that cannot be read and an unknown image id say different things" {
  IMAGE_CHECKS_MANIFEST="${BATS_TEST_TMPDIR}/missing.yml" run bash "${SCRIPT}" slim ref:t
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"::error::"*"cannot read"*"missing.yml"* ]]
  [[ "${output}" != *"no image"* ]]
  run bash "${SCRIPT}" nope ref:t
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"no image 'nope'"* ]]
  [[ "${output}" != *"cannot read"* ]]
}

@test "a yq that fails reading distroless stops the run, it is not read as 'not a distroless image'" {
  tree_init
  tree_stub yq '.distroless' 1
  run bash "${TSCRIPT}" slim ref:t
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"::error::"*"distroless"* ]]
  [[ "${output}" != *"skipped (not a distroless image)"* ]]
  run ! grep -q '^run ' "${STUB_LOG}"
}

@test "a yq that fails reading run_env or run_args stops the run before the container starts" {
  tree_init
  for key in run_env run_args healthcheck_exempt; do
    : >"${STUB_LOG}"
    tree_stub yq ".${key}" 1
    run bash "${TSCRIPT}" slim ref:t
    [ "${status}" -eq 1 ] || {
      echo "${key}: status ${status}"; return 1
    }
    [[ "${output}" == *"::error::"*"${key}"* ]] || {
      echo "${key}: ${output}"; return 1
    }
    run ! grep -q '^run ' "${STUB_LOG}"
  done
}

@test "a failing sed or grep in the shell search is an error, not 'no shell: ok'" {
  tree_init
  tree_stub sed 's|^\./||' 2
  run bash "${TSCRIPT}" slim ref:t
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"::error::"*"sed failed"* ]]
  [[ "${output}" != *"no shell: ok"* ]]
  tree_stub sed 'never-matches' 0
  tree_stub grep '-E ^(' 2
  run bash "${TSCRIPT}" slim ref:t
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"::error::"*"grep failed"* ]]
  [[ "${output}" != *"no shell: ok"* ]]
}

@test "an empty file listing from docker export is an error, not 'no shell: ok'" {
  STUB_TAR_EMPTY=1 run bash "${SCRIPT}" slim ref:t
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"::error::"*"listed no file"* ]]
  [[ "${output}" != *"no shell: ok"* ]]
}

@test "text from the image goes into the error line on one line, without control characters" {
  STUB_USER=$'app\n::error::forged\x1b[31m' run bash "${SCRIPT}" slim ref:t
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"::error::image-checks (slim): user is 'app ::error::forged [31m'"* ]]
  [[ "${output}" != *$'\n::error::forged'* ]]
  [[ "${output}" != *$'\x1b'* ]]
}

@test "the library's fail is not shadowed: the check's error line stays on stdout" {
  STUB_USER=0 run --separate-stderr bash "${SCRIPT}" slim ref:t
  [[ "${output}" == *"::error::image-checks (slim): user is '0'"* ]]
  [[ "${stderr}" != *"::error::image-checks"* ]]
}

# --- the diagnostics of a failed health check ---

diag_manifest_with_secret() {
  cat >"${IMAGE_CHECKS_MANIFEST}" <<'YML'
schema_version: 1
runners: {linux/amd64: ubuntu-24.04}
images:
  - id: slim
    repository: "ghcr.io/o/r/slim"
    dockerfile: Dockerfile.slim
    distroless: true
    run_env:
      DB_PASSWORD: hunter2-sekrit
      API_URL: https://user:pw-xyzzy@example.org/x
      MODE: public-mode
YML
}

@test "the diagnostics of a failed health check hide the values of the secret-looking run_env entries" {
  diag_manifest_with_secret
  echo "running unhealthy" >"${STUB_STATES}"
  STUB_LOG_EXTRA='boot with hunter2-sekrit and https://user:pw-xyzzy@example.org/x and public-mode' run bash "${SCRIPT}" slim ref:t
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"app log line"* ]]
  [[ "${output}" == *"boot with *** and *** and public-mode"* ]]
  [[ "${output}" != *"hunter2-sekrit"* && "${output}" != *"pw-xyzzy"* ]]
}

@test "in GitHub Actions the diagnostics sit between ::stop-commands::TOKEN and ::TOKEN::, and the error line stays outside" {
  echo "running unhealthy" >"${STUB_STATES}"
  GITHUB_ACTIONS=true STUB_LOG_EXTRA='::error::from the container' run bash "${SCRIPT}" slim ref:t
  [ "${status}" -eq 1 ]
  token="$(sed -n 's/^::stop-commands::\(.*\)$/\1/p' <<<"${output}")"
  [ "${#token}" -ge 16 ]
  [ "$(grep -c "^::${token}::\$" <<<"${output}")" -eq 1 ]
  inside="$(sed -n "/^::stop-commands::/,/^::${token}::\$/p" <<<"${output}")"
  [[ "${inside}" == *"::error::from the container"* ]]
  [[ "${inside}" != *"::error::image-checks"* ]]
  [[ "${output}" == *"::error::image-checks (slim): the container became unhealthy"* ]]
}

@test "the stop-commands token is closed when the log call fails" {
  echo "running unhealthy" >"${STUB_STATES}"
  GITHUB_ACTIONS=true STUB_FAIL=logs run bash "${SCRIPT}" slim ref:t
  [ "${status}" -eq 1 ]
  token="$(sed -n 's/^::stop-commands::\(.*\)$/\1/p' <<<"${output}")"
  [ -n "${token}" ]
  [ "$(grep -c "^::${token}::\$" <<<"${output}")" -ge 1 ]
}

@test "outside GitHub Actions the diagnostics are not fenced" {
  echo "running unhealthy" >"${STUB_STATES}"
  GITHUB_ACTIONS=false run bash "${SCRIPT}" slim ref:t
  [ "${status}" -eq 1 ]
  [[ "${output}" != *"stop-commands"* ]]
}

# --- the exit hook and the signals ---

# signal_removes_container SIGNAL STATUS: the stand-in sends SIGNAL to the script during the health wait.
signal_removes_container() {
  echo "running starting" >"${STUB_STATES}"
  STUB_SIG="$1" run bash "${SCRIPT}" slim ref:t
  [ "${status}" -eq "$2" ]
  name="$(sed -n 's/^run .*--name \([^ ]*\) .*/\1/p' "${STUB_LOG}")"
  [ -n "${name}" ]
  [ "$(grep -cx "rm -f ${name}" "${STUB_LOG}")" -ge 1 ]
}

@test "INT during the health wait removes the container by name and exits 130" {
  signal_removes_container INT 130
}

@test "TERM during the health wait removes the container by name and exits 143" {
  signal_removes_container TERM 143
}

@test "sourcing the script changes no shell option and installs no trap, and defines no fail of its own" {
  run bash -c 'set -euo pipefail
    { set +o; shopt -p; trap -p; } > "$2/before"
    source "$1"
    { set +o; shopt -p; trap -p; } > "$2/after"
    cmp "$2/before" "$2/after"
    [[ "$(type -t check_fail)" == function ]]
    ! declare -f fail | grep -q "::error::"' _ "${SCRIPT}" "${BATS_TEST_TMPDIR}"
  [ "${status}" -eq 0 ]
}

# --- the end of the fence, the shell-check word, strict, the temporary folder ---

@test "a last log line without a line break does not swallow the end token of the fence" {
  echo "running unhealthy" >"${STUB_STATES}"
  GITHUB_ACTIONS=true STUB_LOG_EXTRA=fatal STUB_LOG_NOEOL=1 run bash "${SCRIPT}" slim ref:t
  [ "${status}" -eq 1 ]
  token="$(sed -n 's/^::stop-commands::\(.*\)$/\1/p' <<<"${output}")"
  [ -n "${token}" ]
  [ "$(grep -cx "::${token}::" <<<"${output}")" -eq 1 ]
}

@test "the exit hook that closes the fence starts on a new line" {
  run bash -c 'source "$1"; fence_token=abc123; close_fence_hook; printf "|"; [[ -z "$fence_token" ]]' _ "${SCRIPT}"
  [ "${status}" -eq 0 ]
  [ "${output}" = $'\n::abc123::\n|' ]
}

# yq_answers PATTERN TEXT: in the tree, yq prints TEXT when its arguments hold PATTERN, else it is the real yq.
yq_answers() {
  printf '%s\n' '#!/usr/bin/env bash' "[[ \"\$*\" != *'$1'* ]] || { printf '%s\n' '$2'; exit 0; }" \
    "exec \"$(real_tool yq)\" \"\$@\"" >"${TREE}/.tools/bin/yq"
  chmod +x "${TREE}/.tools/bin/yq"
}

@test "the no-shell check is skipped only for false or null; an empty or other answer from yq stops with a message" {
  tree_init
  for word in maybe True yes; do
    yq_answers '.distroless' "${word}"
    run bash "${TSCRIPT}" slim ref:t
    [ "${status}" -eq 1 ] || {
      echo "${word}: status ${status}"; return 1
    }
    [[ "${output}" == *"::error::"*"distroless"*"${word}"* ]] || {
      echo "${word}: ${output}"; return 1
    }
    [[ "${output}" != *"skipped (not a distroless image)"* ]]
  done
  yq_answers '.distroless' ''
  run bash "${TSCRIPT}" slim ref:t
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"::error::"*"distroless"* ]]
  yq_answers '.distroless' 'false'
  run bash "${TSCRIPT}" slim ref:t
  [[ "${output}" == *"skipped (not a distroless image)"* ]]
  yq_answers '.distroless' 'null'
  run bash "${TSCRIPT}" slim ref:t
  [[ "${output}" == *"skipped (not a distroless image)"* ]]
}

@test "--strict without python3 exits 127 and names it" {
  tree_init
  rm "${TREE}/.tools/venv" # the venv holds a python3 too
  mkdir -p "${BATS_TEST_TMPDIR}/sys"
  for t in bash env sed grep dirname cat tr tar yq head od; do ln -s "$(real_tool "${t}")" "${BATS_TEST_TMPDIR}/sys/${t}"; done
  ln -s "${BATS_TEST_TMPDIR}/bin/docker" "${BATS_TEST_TMPDIR}/sys/docker"
  run -127 env PATH="${BATS_TEST_TMPDIR}/sys" "$(real_tool bash)" "${TSCRIPT}" --strict slim ref:t
  [[ "${output}" == *"python3"* ]]
}

@test "the docker stand-in's export needs no temporary folder" {
  printf '#!/bin/sh\nexit 99\n' >"${BATS_TEST_TMPDIR}/bin/mktemp"
  chmod +x "${BATS_TEST_TMPDIR}/bin/mktemp"
  rm -f "${STUB_TAR}"
  unset STUB_TAR
  run bash "${SCRIPT}" slim ref:t
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"no shell: ok"* ]]
}

@test "TERM while the diagnostics are printed closes the fence once, at the start of a line, and removes the container" {
  echo "running unhealthy" >"${STUB_STATES}"
  GITHUB_ACTIONS=true STUB_SIG_ON_LOGS=TERM STUB_LOG_EXTRA=fatal STUB_LOG_NOEOL=1 run bash "${SCRIPT}" slim ref:t
  [ "${status}" -eq 143 ]
  token="$(sed -n 's/^::stop-commands::\(.*\)$/\1/p' <<<"${output}")"
  [ -n "${token}" ]
  [ "$(grep -cx "::${token}::" <<<"${output}")" -eq 1 ]
  name="$(sed -n 's/^run .*--name \([^ ]*\) .*/\1/p' "${STUB_LOG}")"
  grep -qx "rm -f ${name}" "${STUB_LOG}"
}
