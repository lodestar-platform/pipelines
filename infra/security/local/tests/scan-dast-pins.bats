#!/usr/bin/env bats
# -----------------------------------------------------------------------------
# scan-dast-pins.bats: ../scan-dast.sh's containers. scan-dast.bats has the verdicts and the
# teardown; this file adds only the output dir mode, the published port and the
# EXIT trap. A stub docker answers the app start and the ZAP run; a stub curl is
# the health probe. No docker, no network, no wait (the app is healthy at once).
# -----------------------------------------------------------------------------

# shellcheck disable=SC2016 # stub bodies and fixtures are single-quoted on purpose
bats_require_minimum_version 1.5.0

load ../../../../tests/scripts/lib/stubs

setup() {
  export SCAN_ADVISORY=1 # findings exit 0; without it they exit 1, see the end of this file
  SCRIPT="$(cd "${BATS_TEST_DIRNAME}/.." && pwd)/scan-dast.sh"
  stubs_init
  export LIB_TS=0 NO_COLOR=1
  stub_nosleep
  OUT="${BATS_TEST_TMPDIR}/out"
  mkdir -p "${OUT}"
  export DAST_TARGET_IMAGE="demo:1" DAST_HEALTH_PATH=/ SECURITY_DAST_HEALTH_DELAY_SECONDS=0
  unset DAST_PORT DAST_TARGET_RUNNING DAST_ZAP_CONTAINER
  stub curl
  # docker: info and the app start succeed; the ZAP run writes an empty report named by -J into the -v source dir.
  # `info --format F` answers the daemon-mode probes: STUB_INFO_FAIL fails it, STUB_ROOTLESS is the Podman
  # field (empty: the field is missing, as on Docker), STUB_SECOPTS the SecurityOptions JSON.
  stub docker '
prev=""; id=cid-app; for a in "$@"; do [ "$a" != --rm ] || id=cid-zap; done
for a in "$@"; do [ "$prev" != --cidfile ] || echo "$id" >"$a"; prev="$a"; done
case "$1" in
  info)
    [ "$#" -eq 1 ] && exit 0
    [ -z "$STUB_INFO_FAIL" ] || exit 1
    case "$3" in
      *Rootless*) [ -n "$STUB_ROOTLESS" ] || exit 1; echo "$STUB_ROOTLESS" ;;
      *) echo "${STUB_SECOPTS:-[\"name=seccomp,profile=builtin\"]}" ;;
    esac
    exit 0 ;;
  run)
    src=""; json=""
    for ((i = 1; i <= $#; i++)); do
      case "${!i}" in -v) j=$((i + 1)); src="${!j%%:*}" ;; -J) j=$((i + 1)); json="${!j}" ;; esac
    done
    [[ -n "$json" ]] && printf "{\"site\":[{\"alerts\":[]}]}" > "$src/$json"
    exit 0 ;;
esac'
}

# The octal mode of a path (GNU stat, else BSD stat).
_mode() { stat -c %a "$1" 2>/dev/null || stat -f %Lp "$1"; }

@test "the output dir is mode 750, never world-writable" {
  PROJECT_ROOT="${BATS_TEST_TMPDIR}" run bash "${SCRIPT}" "${OUT}"
  [ "${status}" -eq 0 ]
  [ "$(_mode "${OUT}/dast")" = "750" ]
}

@test "an output dir left at 777 by an older run is tightened to 750" {
  mkdir -p "${OUT}/dast"
  chmod 777 "${OUT}/dast"
  PROJECT_ROOT="${BATS_TEST_TMPDIR}" run bash "${SCRIPT}" "${OUT}"
  [ "${status}" -eq 0 ]
  [ "$(_mode "${OUT}/dast")" = "750" ]
}

@test "the script no longer opens the dir with a+rwx" {
  run ! grep -Eq 'chmod[[:space:]]+(a\+rwx|777|0777)' "${SCRIPT}"
}

@test "ZAP runs as the caller's uid:gid" {
  PROJECT_ROOT="${BATS_TEST_TMPDIR}" run bash "${SCRIPT}" "${OUT}"
  [ "${status}" -eq 0 ]
  stub_called "--user $(id -u):$(id -g) "
  stub_called "-e HOME=/tmp "
}

@test "the target app is published on 127.0.0.1 only" {
  PROJECT_ROOT="${BATS_TEST_TMPDIR}" run bash "${SCRIPT}" "${OUT}"
  [ "${status}" -eq 0 ]
  stub_called " --name dast-target -p 127.0.0.1:8000:8000 demo:1"
}

@test "DAST_PORT only changes the host side of the published port" {
  DAST_PORT=9123 PROJECT_ROOT="${BATS_TEST_TMPDIR}" run bash "${SCRIPT}" "${OUT}"
  [ "${status}" -eq 0 ]
  stub_called "-p 127.0.0.1:9123:8000 demo:1"
}

@test "control: a path registered with the library is removed on a normal exit" {
  MARK="${BATS_TEST_TMPDIR}/marker"
  : >"${MARK}"
  run bash -c 'source "$1/_helpers.sh"; lib_cleanup_register "$2"' _ "$(dirname "${SCRIPT}")$([[ "${SCRIPT}" == */local/* ]] && echo /..)" "${MARK}"
  [ "${status}" -eq 0 ]
  [ ! -e "${MARK}" ]
}

# _marked_copy — a copy of the script with one line added after the library is sourced: it registers a marker
# path the way a library caller would. The original stays untouched. Sets $COPY and $MARK.
_marked_copy() {
  local c="${BATS_TEST_TMPDIR}/copy" sec
  mkdir -p "${c}/local"
  sec="$(dirname "${SCRIPT}")/.."
  ln -s "${sec}/_helpers.sh" "${c}/_helpers.sh"
  ln -s "${sec}/config.yaml" "${c}/config.yaml"
  # scan-common.sh finds scripts/lib from its own folder
  printf 'source "%s"\n' "${sec}/local/scan-common.sh" >"${c}/local/scan-common.sh"
  MARK="${BATS_TEST_TMPDIR}/marker"
  : >"${MARK}"
  sed "s#^trap 'trap_err' ERR\$#&\nlib_cleanup_register \"${MARK}\"#" "${SCRIPT}" >"${c}/local/scan-dast.sh"
  grep -q "lib_cleanup_register" "${c}/local/scan-dast.sh"
  COPY="${c}/local/scan-dast.sh"
}

@test "the EXIT teardown joins the library's cleanup registry: a registered path is removed" {
  _marked_copy
  PROJECT_ROOT="${BATS_TEST_TMPDIR}" run bash "${COPY}" "${OUT}"
  [ "${status}" -eq 0 ]
  [ ! -e "${MARK}" ]
  stub_called "docker rm -f cid-app"
}

@test "ZAP tool error: exit 1, the app container is removed once, the registry is cleaned" {
  stub docker '
prev=""; id=cid-app; for a in "$@"; do [ "$a" != --rm ] || id=cid-zap; done
for a in "$@"; do [ "$prev" != --cidfile ] || echo "$id" >"$a"; prev="$a"; done
case "$1" in
  info) exit 0 ;;
  run) for a in "$@"; do [ "$a" = --rm ] && exit 3; done; exit 0 ;;
esac'
  _marked_copy
  PROJECT_ROOT="${BATS_TEST_TMPDIR}" run bash "${COPY}" "${OUT}"
  [ "${status}" -eq 1 ]
  [ "$(grep -cF 'docker rm -f cid-app' "${STUB_LOG}")" -eq 1 ]
  [ ! -e "${MARK}" ]
}

@test "TERM: exit 143, the app container is removed once, the registry is cleaned" {
  stub docker '
prev=""; id=cid-app; for a in "$@"; do [ "$a" != --rm ] || id=cid-zap; done
for a in "$@"; do [ "$prev" != --cidfile ] || echo "$id" >"$a"; prev="$a"; done
case "$1" in
  info) exit 0 ;;
  run) for a in "$@"; do [ "$a" = --rm ] && kill -TERM "$(ps -o ppid= -p "$PPID" | tr -d " ")"; done; exit 0 ;;
esac'
  _marked_copy
  PROJECT_ROOT="${BATS_TEST_TMPDIR}" run bash "${COPY}" "${OUT}"
  [ "${status}" -eq 143 ]
  [ "$(grep -cF 'docker rm -f cid-app' "${STUB_LOG}")" -eq 1 ]
  [ ! -e "${MARK}" ]
}

@test "an ERR in the script (the report write fails) still tears down and cleans the registry" {
  _marked_copy
  # ZAP's run leaves a directory where report.json goes: the jq redirect fails (ERR trap)
  sed -i '2i for a in "$@"; do [ "$a" != --rm ] || { rm "'"${OUT}"'/dast/report.json"; mkdir "'"${OUT}"'/dast/report.json"; }; done' "${STUB_BIN}/docker"
  PROJECT_ROOT="${BATS_TEST_TMPDIR}" run bash "${COPY}" "${OUT}"
  [ "${status}" -ne 0 ]
  [ "$(grep -cF 'docker rm -f cid-app' "${STUB_LOG}")" -eq 1 ]
  [ ! -e "${MARK}" ]
}

_zap_line() { grep -F -- 'zap-baseline.py' "${STUB_LOG}" | head -1; }

@test "ZAP argv: a rootful daemon gets --user uid:gid, a writable home for Java" {
  PROJECT_ROOT="${BATS_TEST_TMPDIR}" run bash "${SCRIPT}" "${OUT}"
  [ "${status}" -eq 0 ]
  line="$(_zap_line)"
  [[ "${line}" == *"--user $(id -u):$(id -g) -e HOME=/tmp -e JAVA_TOOL_OPTIONS=-Duser.home=/tmp --network host"* ]]
  [[ "${line}" != *userns* ]]
}

@test "ZAP argv: rootless Docker (SecurityOptions name=rootless) runs ZAP as container root" {
  STUB_SECOPTS='["name=seccomp,profile=builtin","name=rootless"]' PROJECT_ROOT="${BATS_TEST_TMPDIR}" run bash "${SCRIPT}" "${OUT}"
  [ "${status}" -eq 0 ]
  [[ "$(_zap_line)" == *"--user 0:0 -e HOME=/tmp"* ]]
}

@test "ZAP argv: rootless Podman (Host.Security.Rootless true) runs ZAP as container root" {
  STUB_ROOTLESS=true PROJECT_ROOT="${BATS_TEST_TMPDIR}" run bash "${SCRIPT}" "${OUT}"
  [ "${status}" -eq 0 ]
  [[ "$(_zap_line)" == *"--user 0:0 -e HOME=/tmp"* ]]
}

@test "ZAP argv: rootful Podman (Rootless false) keeps --user uid:gid" {
  STUB_ROOTLESS=false PROJECT_ROOT="${BATS_TEST_TMPDIR}" run bash "${SCRIPT}" "${OUT}"
  [ "${status}" -eq 0 ]
  [[ "$(_zap_line)" == *"--user $(id -u):$(id -g) -e HOME=/tmp"* ]]
}

@test "ZAP argv: a userns-remap daemon adds --userns=host" {
  STUB_SECOPTS='["name=seccomp,profile=builtin","name=userns"]' PROJECT_ROOT="${BATS_TEST_TMPDIR}" run bash "${SCRIPT}" "${OUT}"
  [ "${status}" -eq 0 ]
  [[ "$(_zap_line)" == *"--user $(id -u):$(id -g) --userns=host -e HOME=/tmp"* ]]
}

@test "ZAP argv: a failing detection falls back to --user uid:gid and does not abort" {
  STUB_INFO_FAIL=1 PROJECT_ROOT="${BATS_TEST_TMPDIR}" run bash "${SCRIPT}" "${OUT}"
  [ "${status}" -eq 0 ]
  [[ "$(_zap_line)" == *"--user $(id -u):$(id -g) -e HOME=/tmp"* ]]
}

@test "--dry-run shows the plain --user path and makes no daemon-mode probe" {
  STUB_ROOTLESS=true DRY_RUN=true PROJECT_ROOT="${BATS_TEST_TMPDIR}" run bash "${SCRIPT}" "${OUT}"
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"--user $(id -u):$(id -g) -e HOME=/tmp"* ]]
  run ! stub_called "info --format"
}

@test "a root caller is refused before any docker call or directory change" {
  stub id 'echo 0'
  rm -rf "${OUT}"
  PROJECT_ROOT="${BATS_TEST_TMPDIR}" run bash "${SCRIPT}" "${OUT}"
  [ "${status}" -eq 2 ]
  [[ "${output}" == *"refusing to run as root"* ]]
  [ ! -e "${OUT}" ]
  run ! stub_called "docker "
}

@test "ALLOW_ROOT=1 lets a root caller run, as --user 0:0" {
  stub id 'echo 0'
  ALLOW_ROOT=1 PROJECT_ROOT="${BATS_TEST_TMPDIR}" run bash "${SCRIPT}" "${OUT}"
  [ "${status}" -eq 0 ]
  [[ "$(_zap_line)" == *"--user 0:0 -e HOME=/tmp"* ]]
}

@test "a ZAP report left by an older run is removed before the ZAP run" {
  mkdir -p "${OUT}/dast"
  printf STALE >"${OUT}/dast/zap.json"
  printf STALE >"${OUT}/dast/zap.yaml"
  stub docker '
prev=""; id=cid-app; for a in "$@"; do [ "$a" != --rm ] || id=cid-zap; done
for a in "$@"; do [ "$prev" != --cidfile ] || echo "$id" >"$a"; prev="$a"; done
case "$1" in
  info) exit 0 ;;
  run)
    for a in "$@"; do [ "$a" = --rm ] || continue
      [ ! -e "'"${OUT}"'/dast/zap.json" ] && [ ! -e "'"${OUT}"'/dast/zap.yaml" ] && : > "'"${BATS_TEST_TMPDIR}"'/was-clean"
      printf "{\"site\":[{\"alerts\":[]}]}" > "'"${OUT}"'/dast/zap.json"
    done
    exit 0 ;;
esac'
  PROJECT_ROOT="${BATS_TEST_TMPDIR}" run bash "${SCRIPT}" "${OUT}"
  [ "${status}" -eq 0 ]
  [ -e "${BATS_TEST_TMPDIR}/was-clean" ]
}
