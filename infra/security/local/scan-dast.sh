#!/usr/bin/env bash
# -----------------------------------------------------------------------------
# scan-dast.sh — dynamic application security test with the OWASP ZAP baseline, run from its pinned Docker image
# (dast.zap_image). It needs a running app: it starts DAST_TARGET_IMAGE in a container, waits for it (bounded), scans it
# and always removes the container, also after a signal.
#
# DAST_TARGET_RUNNING=true scans a target that is already up instead of starting one; DAST_ZAP_CONTAINER names the ZAP
# container. Each container is removed by the id that docker gave it.
#
# What a file of the project can do: name the path of the health check (dast.health_path), a path of plain characters.
# The image, the address, the port and the ZAP image come from the caller's environment, never from a file.
#
# Usage: scan-dast.sh [SEC_OUTPUT_DIR]   (through ../run.sh)
# -----------------------------------------------------------------------------
set -Eeuo pipefail

# ---------- Shared runtime ----------
# shellcheck source=/dev/null
source "$(dirname "$(dirname "${BASH_SOURCE[0]}")")/_helpers.sh"
: "${DRY_RUN?set by _helpers.sh}"
trap 'trap_err' ERR

usage() {
  cat <<'USAGE'
Usage: scan-dast.sh [SEC_OUTPUT_DIR]

Dynamic app scan (OWASP ZAP baseline). Starts DAST_TARGET_IMAGE, health-checks it at DAST_TARGET_URL, scans it and always
removes the container. With DAST_TARGET_RUNNING=true it scans what already answers at DAST_TARGET_URL.

Exit codes: 0 no finding; 1 findings (0 with SCAN_ADVISORY=1), a ZAP tool error or no report; 2 misuse, a health path
that is missing or not a plain path, no ZAP image, or running as root; 3 nothing scanned (no Docker, no target image, the
target is not ready); 127 no jq; 130 and 143 after INT and TERM.

  SEC_OUTPUT_DIR  security output dir  (default: config.yaml output.base)
USAGE
  exit 0
}
case "${1:-}" in -h | --help) usage ;; esac
# shellcheck source=infra/security/local/scan_common.sh
source "$(dirname "${BASH_SOURCE[0]}")/scan_common.sh"
assert_non_root # ZAP would run as uid 0; ALLOW_ROOT=1 overrides

# ---------- Defaults ----------
SEC_OUTPUT_DIR="${1:-${SEC_OUTPUT_DIR:-}}"
resolve_sec_output_dir # env → config → output/security
# Absolute: docker -v treats a relative source as a named volume.
OUT_DIR="$(realpath -m -- "${SEC_OUTPUT_DIR%/}/dast")"
merged_sarif="${OUT_DIR}/dast.sarif"
report="${OUT_DIR}/report.json"
# The empty SARIF exists on every path, so an upload always has a file; the ERROR report stays when the run stops early.
if [[ "${DRY_RUN}" != "true" ]]; then
  mkdir -p "${OUT_DIR}"
  chmod 750 "${OUT_DIR}" # owner + group only; an older run's a+rwx dir is tightened
  echo '{"version":"2.1.0","runs":[]}' >"${merged_sarif}"
  echo '{"tool":"OWASP ZAP baseline","status":"ERROR","reason":"the run did not finish"}' >"${report}"
fi

# The one location every SARIF result carries. Code scanning accepts only files of the project's repository; the URL that
# was scanned is not one.
DAST_SARIF_LOCATION="${DAST_SARIF_LOCATION:-infra/security/config.yaml}"

SECURITY_DOCKER_BIN="${SECURITY_DOCKER_BIN:-docker}" # overridable: the test seam
CURL_BIN="${CURL_BIN:-curl}"                         # overridable: the test seam
# The ZAP image and the app to scan, the caller's choice.
DAST_ZAP_IMAGE="${DAST_ZAP_IMAGE:-$(cfg '.dast.zap_image')}"
DAST_TARGET_IMAGE="${DAST_TARGET_IMAGE:-}" # empty → the script says what to set
DAST_TARGET_URL="${DAST_TARGET_URL:-http://localhost:8000}"
# The readiness probe path (config.yaml dast.health_path: the endpoint the backend serves without the gateway).
DAST_HEALTH_PATH="${DAST_HEALTH_PATH:-$(cfg '.dast.health_path')}"
DAST_PORT="${DAST_PORT:-8000}"                     # on this machine
DAST_CONTAINER_PORT="${DAST_CONTAINER_PORT:-8000}" # the port the app listens on in its container
DAST_CONTAINER="${DAST_CONTAINER:-dast-target}"
# A target that is already running (the kind job's release behind a port-forward): no app container is
# started, only DAST_TARGET_URL is health-checked and scanned. Default false: start DAST_TARGET_IMAGE.
DAST_TARGET_RUNNING="${DAST_TARGET_RUNNING:-false}"
# A name for the ZAP container; empty: an unnamed one. Either way it is removed on every exit path.
DAST_ZAP_CONTAINER="${DAST_ZAP_CONTAINER:-}"
zap_name=()
[[ -z "${DAST_ZAP_CONTAINER}" ]] || zap_name=(--name "${DAST_ZAP_CONTAINER}")
# Bounded health-poll: never hang on a not-ready app. Overridable (small in tests).
DAST_HEALTH_RETRIES="${DAST_HEALTH_RETRIES:-30}"
SECURITY_DAST_HEALTH_DELAY_SECONDS="${SECURITY_DAST_HEALTH_DELAY_SECONDS:-2}"

lib_banner "scan-dast" "Dynamic app scan (OWASP ZAP baseline)"

need_scanner jq
[[ -n "${DAST_HEALTH_PATH}" ]] || die "no health path: set dast.health_path in infra/security/config.yaml or DAST_HEALTH_PATH"
[[ "${DAST_HEALTH_PATH}" =~ ^/[A-Za-z0-9._~/-]*$ ]] || die "the health path (dast.health_path) must be a plain path that starts with /"
[[ -n "${DAST_ZAP_IMAGE}" ]] || die "no ZAP image: set dast.zap_image in infra/security/config.yaml or DAST_ZAP_IMAGE"

# ---------- Always tear the app container down (EXIT trap) -------------------
# Registered before the app starts, so EVERY exit path — clean, finding, skip, or a mid-scan failure — removes the
# containers. Docker writes the id of a container it created to a --cidfile; removal goes by that id, never by name, so a
# container of the same name that was there before is not touched.
cids="$(mktemp -d)"
lib_cleanup_register "${cids}"
# shellcheck disable=SC2329  # invoked indirectly via the EXIT trap below
cleanup() {
  # shellcheck disable=SC2317  # reachable via the EXIT trap below (the older shellcheck in CI can't see the trap)
  if [[ -s "${cids}/app" ]]; then
    # shellcheck disable=SC2317  # reachable via the EXIT trap below (the teardown command)
    run "${SECURITY_DOCKER_BIN}" rm -f "$(<"${cids}/app")" >/dev/null 2>&1 || warn "failed to remove container ${DAST_CONTAINER}"
  fi
  # shellcheck disable=SC2317  # reachable via the EXIT trap below
  if [[ -s "${cids}/zap" ]]; then
    # shellcheck disable=SC2317  # reachable via the EXIT trap below (the teardown command)
    run "${SECURITY_DOCKER_BIN}" rm -f "$(<"${cids}/zap")" >/dev/null 2>&1 || true
  fi
}
# One EXIT trap runs the teardown, then the library's cleanup registry (_helpers.sh installs its own
# EXIT trap, which a bare `trap … EXIT` here would replace). INT/TERM exit so that trap runs at once.
trap 'cleanup; _lib_cleanup_run' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# ---------- Pre-flight: Docker daemon reachable? -----------------------------
# No daemon: nothing to start the app on, SKIPPED. Under --dry-run the daemon is not touched.
if [[ "${DRY_RUN}" != "true" ]] && ! "${SECURITY_DOCKER_BIN}" info >/dev/null 2>&1; then
  _skipped_scan "${OUT_DIR}" "OWASP ZAP" "Docker daemon unavailable — cannot start the target app for the DAST scan"
  scan_exit SKIPPED
fi

# A real run needs the app image to scan. Without it there is nothing to start —
# say so as an actionable SKIPPED rather than failing obscurely.
if [[ "${DRY_RUN}" != "true" && "${DAST_TARGET_RUNNING}" != "true" && -z "${DAST_TARGET_IMAGE}" ]]; then
  _skipped_scan "${OUT_DIR}" "OWASP ZAP" \
    "no DAST_TARGET_IMAGE set — point it at the built app image"
  scan_exit SKIPPED
fi

# ---------- Start the target app (ephemeral container) -----------------------
if [[ "${DAST_TARGET_RUNNING}" == "true" ]]; then
  log "DAST_TARGET_RUNNING=true: scanning the running ${DAST_TARGET_URL}; no app container is started"
else
  app=("${SECURITY_DOCKER_BIN}" run -d --cidfile "${cids}/app" --name "${DAST_CONTAINER}"
    -p "127.0.0.1:${DAST_PORT}:${DAST_CONTAINER_PORT}" "${DAST_TARGET_IMAGE}")
  _show_run "${app[@]}"
  # Ends here: whatever answers on that port is not the app.
  if ! run "${app[@]}" >/dev/null; then
    _skipped_scan "${OUT_DIR}" "OWASP ZAP" "the target app did not start (container ${DAST_CONTAINER}); Docker's message is above"
    scan_exit SKIPPED
  fi
fi

# ---------- Bounded health-poll (never hang on a not-ready app) --------------
# Poll the app's /health until it answers, capped at DAST_HEALTH_RETRIES. `run`
# makes each probe a no-op under --dry-run (returns 0 → "ready" immediately, so a
# preview never spins). A never-ready app falls through to SKIPPED below, where
# the EXIT trap tears the started container down.
# --noproxy replaces no_proxy, so this machine's names come first and the user's list follows.
user="${no_proxy:-${NO_PROXY:-}}"
np="127.0.0.1,localhost,::1${user:+,${user}}"
[[ "${user}" != '*' ]] || np='*'
ready=0
for ((i = 0; i < DAST_HEALTH_RETRIES; i++)); do
  if run "${CURL_BIN}" -g -fsS --noproxy "${np}" "${DAST_TARGET_URL%/}${DAST_HEALTH_PATH}" >/dev/null 2>&1; then
    ready=1
    break
  fi
  run sleep "${SECURITY_DAST_HEALTH_DELAY_SECONDS}" || true # wait a beat before retrying
done
if [[ "${ready}" -ne 1 ]]; then
  warn "target app not ready at ${DAST_TARGET_URL} after ${DAST_HEALTH_RETRIES} attempt(s)"
  _skipped_scan "${OUT_DIR}" "OWASP ZAP" "target app not ready at ${DAST_TARGET_URL} (health check failed)"
  scan_exit SKIPPED
fi

# ---------- Scan (ZAP baseline over the running app) -------------------------
# ZAP runs as the caller (zap_user_args below), so the 0750 OUT_DIR is writable by it with no world access.
# HOME=/tmp and -Duser.home=/tmp give that arbitrary uid a writable home inside the (--rm) container: a
# uid with no passwd entry makes Java's user.home "?", and ZAP then fails to create ~/.ZAP.
# ZAP writes its reports into the mounted /zap/wrk (→ the host OUT_DIR). A finding
# exits non-zero — capture it as the verdict, still write both reports, via an
# `if` so `set -e`/ERR does not abort before the teardown trap has a chance.
zap_json="${OUT_DIR}/zap.json"
# ZAP must reach the app it just started: --network host puts ZAP on the same
# network as the app's published port, so the target URL resolves the same way
# on a native daemon and on the CI runner's own Docker daemon (Linux; --network host is
# not portable to macOS/Windows Docker Desktop — a documented local caveat).
# Drop the previous run's ZAP outputs: files an older run left under another uid could block the write.
[[ "${DRY_RUN}" == "true" ]] || rm -f "${zap_json}" "${OUT_DIR}/zap.yaml"
# zap_user_args — fill zap_user with the --user flags for ZAP. A rootless daemon (Docker, Podman) maps
# container root to the caller, so root is the user that can write the caller-owned dir there; a
# userns-remap daemon needs --userns=host for the caller's uid to be the real one. A failed detection
# keeps the plain uid:gid. No daemon call under --dry-run.
zap_user_args() {
  zap_user=(--user "$(id -u):$(id -g)")
  [[ "${DRY_RUN}" != "true" ]] || return 0
  local v
  if v="$("${SECURITY_DOCKER_BIN}" info --format '{{.Host.Security.Rootless}}' 2>/dev/null)" && [[ "${v}" == "true" ]]; then
    zap_user=(--user 0:0)
    return 0
  fi
  if v="$("${SECURITY_DOCKER_BIN}" info --format '{{json .SecurityOptions}}' 2>/dev/null)"; then
    if [[ "${v}" == *name=rootless* ]]; then
      zap_user=(--user 0:0)
    elif [[ "${v}" == *name=userns* ]]; then
      zap_user+=(--userns=host)
    fi
  fi
  return 0
}
zap_user_args
zap=("${SECURITY_DOCKER_BIN}" run --rm --cidfile "${cids}/zap" "${zap_name[@]}" "${zap_user[@]}" -e HOME=/tmp -e JAVA_TOOL_OPTIONS=-Duser.home=/tmp
  --network host -v "${OUT_DIR}":/zap/wrk:rw "${DAST_ZAP_IMAGE}" zap-baseline.py -t "${DAST_TARGET_URL}" -J "$(basename "${zap_json}")")
_show_run "${zap[@]}"
if [[ "${DRY_RUN}" == "true" ]]; then
  run "${zap[@]}"
  success "dast-scan dry-run: nothing executed"
  exit 0
fi
zap_rc=0
run "${zap[@]}" 2>&1 | clean_log || zap_rc=$?
# A report without a site is one of a scan that reached nothing.
zap_ok=0
if [ "${zap_rc}" -le 2 ] && jq -e '.site | type == "array" and length > 0' "${zap_json}" >/dev/null 2>&1; then zap_ok=1; fi

# ---------- Convert ZAP's JSON report to SARIF 2.1.0 (jq) --------------------
# One result per rule id (alerts with the same id, such as several sites, merge; first
# appearance sets the order). ruleId = pluginid-<slug of the alert name>; the highest riskcode
# of a merged rule sets the level: 3 (High) -> error, 2 (Medium) -> warning, else note.
# Code scanning accepts only repository files as locations, and a running URL is not one: so
# every result points at DAST_SARIF_LOCATION, line 1, and the tested addresses go in the message
# text (the alert name, then the first 10 distinct instance URIs in sorted order and "and N more";
# an instance without a uri is ignored; an alert with none gets the target URL). The text is escaped for SARIF message text: \ [ ] as the
# embedded-link rule asks (a backslash before each), { and } doubled (the placeholder rule).
# No partialFingerprints: the upload action computes primaryLocationLineHash and warns when
# another is present, so a finding is identified by its rule id and the fixed location (and the
# first lines of that file: editing it reopens the alerts once).
# The JSON report is kept.
if [ "${zap_ok}" -eq 1 ]; then
  jq --arg target "${DAST_TARGET_URL}" --arg loc "${DAST_SARIF_LOCATION}" '
    def slug: ascii_downcase | gsub("[^a-z0-9]+"; "-") | sub("^-"; "") | sub("-$"; "");
    def rank: if (.riskcode | tostring) == "3" then 3 elif (.riskcode | tostring) == "2" then 2 else 0 end;
    def rid: "\(.pluginid // .alertRef // "0")-\((.alert // .name // "alert") | slug)";
    def esc: gsub("\\\\"; "\\\\") | gsub("\\["; "\\[") | gsub("\\]"; "\\]") | gsub("\\{"; "{{") | gsub("\\}"; "}}");
    [.site[]?.alerts[]?] as $alerts
    | (reduce $alerts[] as $a ({order: [], m: {}};
        ($a | rid) as $k
        | if .m[$k] then .m[$k].rank = ([.m[$k].rank, ($a | rank)] | max) | .m[$k].uris += [$a.instances[]?.uri | select(type == "string" and . != "")]
          else .order += [$k]
               | .m[$k] = {id: $k, name: ($a.alert // $a.name // "alert"), rank: ($a | rank), uris: [$a.instances[]?.uri | select(type == "string" and . != "")]}
          end)) as $g
    | [$g.order[] as $k | $g.m[$k]] as $rules
    | {version: "2.1.0",
       "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
       runs: [{
         tool: {driver: {name: "OWASP ZAP baseline",
                         rules: ($rules | map({id: .id, name: .name, shortDescription: {text: (.name | esc)}}))}},
         results: ($rules | map(
           (.uris | unique) as $all
           | (if ($all | length) == 0 then [$target] else $all end) as $u
           | {ruleId: .id,
              level: (if .rank == 3 then "error" elif .rank == 2 then "warning" else "note" end),
              message: {text: ((.name + ": " + ($u[:10] | join(", "))
                                + (if ($u | length) > 10 then " and \(($u | length) - 10) more" else "" end)) | esc)},
              locations: [{physicalLocation: {artifactLocation: {uri: $loc}, region: {startLine: 1}}}]}))
       }]}' "${zap_json}" >"${merged_sarif}" || {
    zap_ok=0
    echo '{"version":"2.1.0","runs":[]}' >"${merged_sarif}"
  }
fi

# ---------- Verdict ------------------------------------------------------------
# rc 0 clean, rc 1/2 findings, anything else (ZAP 3, docker 125-127, ...) or a zap.json that is missing, not readable or
# without a site is a tool error.
alerts=0
if [ "${zap_ok}" -ne 1 ]; then
  status="ERROR"
  error "ZAP baseline tool error (exit ${zap_rc}, report $([ -s "${zap_json}" ] && echo "not usable" || echo missing))"
elif [ "${zap_rc}" -ne 0 ]; then
  status="RED"
  warn "ZAP baseline reported findings (exit ${zap_rc})"
else
  status="GREEN"
  success "dast-scan clean"
fi
[ -s "${zap_json}" ] && alerts="$(jq '[.site[]?.alerts[]?] | length' "${zap_json}" 2>/dev/null || echo 0)"
jq -n --arg tool "OWASP ZAP baseline" --arg target "${DAST_TARGET_URL}" \
  --arg status "${status}" --argjson rc "${zap_rc}" --argjson alerts "${alerts}" \
  '{tool:$tool, target:$target, exit_code:$rc, status:$status, alerts:$alerts}' >"${report}"
success "dast reports written: ${report}, ${merged_sarif}"

scan_exit "${status}"
