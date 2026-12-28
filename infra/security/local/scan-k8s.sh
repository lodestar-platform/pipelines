#!/usr/bin/env bash
# -----------------------------------------------------------------------------
# scan-k8s.sh — Kubernetes workload and posture scan with Kubescape: the project's manifests and Helm charts against the
# NSA-CISA and MITRE ATT&CK frameworks. No cluster is asked.
#
# The verdict comes from the scan's reports, not from its exit code: Kubescape exits 0 for a scan that found
# misconfigurations, and exits 1, with 0-byte report files, for an error (YAML that cannot be parsed, no manifest found,
# no network and nothing cached). With a manifest it cannot parse beside good ones it exits 0 and scans the rest: its
# JSON then has a scanCoverage object that lists what was left out.
#   GREEN      both reports readable, no failed control, nothing left out
#   RED        at least one failed control in the JSON report
#   INCOMPLETE no failed control, but files or controls were left out; the SARIF is empty, so open alerts stay open
#   ERROR      an exit code other than 0, a report that is missing, empty or not valid, or exceptions that did not load
#   SKIPPED    no manifests, or none that holds a resource
# A run that stops early leaves report.json at ERROR, "the run did not finish", and an empty SARIF.
#
# A chart is rendered with the Helm on PATH, its ci/identity.yaml and ci/scan-iac.yaml (../../../scripts/lib/chart.sh); Kubescape reads a
# copy of the project with the rendered files at the templates' paths, and their findings are put at line 1. A chart that
# does not render, or no helm, leaves the scan INCOMPLETE.
#
# What a file of the project can do:
#   - exceptions.kubescape of infra/security/config.yaml: control ids, each with a reason, for every resource or for the
#     ones in its `resources` list (kind, name, namespace); ../run.sh checks and names them.
#   - a .kubescapeignore at its root (gitignore syntax): the files it names are not scanned; the log counts and names
#     the patterns. A link is refused.
#   - a kubescape.io/skip-controls annotation: nothing (--honor-inline-exceptions=false).
#   - a kustomization that names anything but a plain path of a file of the project: refused (kustomization_paths.py).
#     Behind that, Kubescape runs without a network: the frameworks are pinned files.
#   - a link out of its chart, or a manifest that is a link out of the project: refused, Kubescape would read it.
#
# Usage: scan-k8s.sh [SEC_OUTPUT_DIR]   (through ../run.sh)
# -----------------------------------------------------------------------------
set -Eeuo pipefail

# ---------- Shared runtime ----------
# shellcheck source=/dev/null
source "$(dirname "$(dirname "${BASH_SOURCE[0]}")")/_helpers.sh"
: "${DRY_RUN?set by _helpers.sh}"
trap 'trap_err' ERR

usage() {
  cat <<'USAGE'
Usage: scan-k8s.sh [SEC_OUTPUT_DIR]

Kubernetes workload and posture scan (Kubescape, NSA-CISA and MITRE) over the manifests and Helm charts of PROJECT_ROOT.
A file that is not a Kubernetes manifest can be left out with a .kubescapeignore file at the project's root.
KUBESCAPE_VERBOSE=1 shows the failed controls of each resource.

Status in report.json: GREEN; RED findings; ERROR no readable result; INCOMPLETE no finding, but files or controls were
left out; SKIPPED nothing to scan.

Exit codes: 0 GREEN; 1 RED (with SCAN_ADVISORY=1: 0, or 3 when something was left out) or ERROR; 2 misuse, a resource
outside the project in a kustomization, a link out of a chart or the project, or a .kubescapeignore that is a link; 3
INCOMPLETE or SKIPPED; 127 no kubescape,
jq, python3 or yq, or no framework files.

  SEC_OUTPUT_DIR  security output dir  (default: config.yaml output.base)
USAGE
  exit 0
}
case "${1:-}" in -h | --help) usage ;; esac
# shellcheck source=infra/security/local/scan-common.sh
source "$(dirname "${BASH_SOURCE[0]}")/scan-common.sh"
# shellcheck source=scripts/lib/sha256.sh
source "$(dirname "${BASH_SOURCE[0]}")/../../../scripts/lib/sha256.sh"
own="$(CDPATH='' cd -- "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
PINS="${PINS:-${own}/tools/pins.tsv}"
TOOLS_DIR="${TOOLS_DIR:-${own}/.tools}"

# ---------- Defaults ----------
SEC_OUTPUT_DIR="${1:-${SEC_OUTPUT_DIR:-}}"
resolve_sec_output_dir # env → config → output/security
OUT_DIR="${SEC_OUTPUT_DIR%/}/k8s"
merged_sarif="${OUT_DIR}/k8s.sarif"
report="${OUT_DIR}/report.json"
base="${OUT_DIR}/kubescape"
sarif="${base}.sarif"            # Kubescape v4 appends .sarif / .json to the --output base
KUBESCAPE_FRAMEWORKS="nsa,mitre" # NSA-CISA + MITRE ATT&CK
# ks_error_report RC REASON — report.json with the ERROR status, so a report of an earlier run is
# never taken for this one's. An empty RC is no exit code (the scan did not run).
ks_error_report() {
  jq -n --arg tool "Kubescape" --arg frameworks "${KUBESCAPE_FRAMEWORKS}" --arg rc "$1" --arg reason "$2" \
    '{tool:$tool, framework:$frameworks, status:"ERROR", reason:$reason}
     + (if $rc == "" then {} else {exit_code:($rc | tonumber)} end)' >"${report}"
}
# A dry run writes and deletes nothing. Otherwise: an empty merged SARIF, a report at ERROR and no
# raw report of an earlier run, so a run that stops before the verdict (a die, an error trap) leaves
# nothing that reads as a result. The scan and the SKIPPED exits overwrite them.
if [[ "${DRY_RUN}" != "true" ]]; then
  mkdir -p "${OUT_DIR}"
  echo '{"version":"2.1.0","runs":[]}' >"${merged_sarif}"
  rm -f "${sarif}" "${base}.json" "${OUT_DIR}/merged.tmp" "${report}.tmp" "${OUT_DIR}/jq.err"
  # printf, not jq: jq may be missing (need_scanner below says so), and the report must still be valid JSON.
  printf '{"tool":"Kubescape","framework":"%s","status":"ERROR","reason":"the run did not finish"}\n' "${KUBESCAPE_FRAMEWORKS}" >"${report}"
fi
# Verbose passthrough (off by default): KUBESCAPE_VERBOSE=1 appends Kubescape's -v,
# which prints the per-resource control failures the summary otherwise hides
# ("Run with --verbose/-v to see control failures for each resource"). An array, so
# it is a separate argv word when on and nothing when off — the invocation stays
# byte-identical to a plain run unless the flag is set. Honoured in both the
# _show_run banner and the real run, so what the banner previews is what runs.
if [[ "${KUBESCAPE_VERBOSE:-0}" == "1" ]]; then ks_verbose=(-v); else ks_verbose=(); fi
# Never scan vendored third-party deps or VCS metadata: they are not the repo's
# workload and only add parse noise (e.g. frontend-nextjs/node_modules tsconfig files).
KUBESCAPE_EXCLUDE=(--exclude-path node_modules --exclude-path .git)
# The project's exceptions; an empty list means none.
exceptions="$(mktemp)"
lib_cleanup_register "${exceptions}"

lib_banner "scan-k8s" "Kubernetes workload/posture scan (Kubescape)"

need_scanner jq
need_scanner yq
need_scanner python3
need_scanner kubescape
# run.sh checks the named resources; the same rules hold for a call without it.
refused="$(cfg '.exceptions.kubescape // [] | @json' | jq -r -L "$(dirname "${BASH_SOURCE[0]}")" 'include "kubescape-resources";
  if names_a_binding then binding_refused elif resources_are_exact then empty else resources_refused end')" ||
  die "exceptions.kubescape cannot be checked"
[[ -z "${refused}" ]] || die "${refused}"
# An entry without resources counts for every kind. With resources there is one policy for each, so that the report
# tells which of them excepted nothing. Kubescape reads each attribute as a regular expression: escaped and anchored.
cfg '.exceptions.kubescape // [] | @json' | jq -s '
  def exact: "^" + gsub("(?<c>[\\\\.+*?()|\\[\\]{}^$])"; "\\\(.c)") + "$";
  def policy($name; $id; $attributes): {name: $name, policyType: "postureExceptionPolicy", actions: ["disable"],
    resources: [{designatorType: "Attributes", attributes: $attributes}], posturePolicies: [{controlID: $id}]};
  [(.[0] // [])[] | .id as $id | "exceptions.kubescape \($id)" as $name
    | if has("resources") | not then policy($name; $id; {kind: ".*"})
      else .resources[]
        | policy("\($name) for \(.kind) " + (if has("namespace") then "\(.namespace)/" else "" end) + .name; $id;
          {kind: (.kind | exact), name: (.name | exact)} + (if has("namespace") then {namespace: (.namespace | exact)} else {} end))
      end]' >"${exceptions}"

# ---------- Enumerate inputs (K8s / Helm present?) ---------------------------
# Kubescape is a K8s/Helm scanner; a repo with no manifests has nothing for it to
# read. Detect that up front (cheap: a find + a grep) and say SKIPPED. Excludes node_modules + .git.
has_k8s=0
# A manifest: a YAML or JSON file with the keys apiVersion and kind, however written (quoted, indented, in a flow or a
# JSON object). A key written with escapes, or a NUL byte (UTF-16), could hide either: in doubt there is something.
# Code scanning closes its alerts when there is nothing, so this must not miss a manifest.
# The endings in any case: a manifest renamed to .YAML is something that was not scanned, not nothing.
_files=(\( -type f -o -type l \) \( -iname '*.yaml' -o -iname '*.yml' -o -iname '*.json' \)
  -not -path '*/node_modules/*' -not -path '*/.git/*')
# grep does not find a NUL byte in a binary file, not even with -P '\x00': count the bytes without them.
_has_nul() { [[ -f "$1" && "$(tr -d '\0' <"$1" | wc -c)" != "$(wc -c <"$1")" ]]; }
_key() { printf '(^|[{,[:space:]-])["'\'']?%s["'\'']?[[:space:]]*:' "$1"; }
# The shared CI's own list of parts has a key `kind`, which Kubescape takes for a broken manifest. It is left out, and
# named, while it has no apiVersion, however written (an escaped key or a NUL byte could hide one).
_parts=.github/changes.yml
_leave=()
if [[ -f "${REPO_ROOT}/${_parts}" && ! -L "${REPO_ROOT}/${_parts}" ]] &&
  ! grep -qE -e "$(_key apiVersion)" -e '\\[xuU][0-9a-fA-F]{2}[^":]*"[[:space:]]*:' "${REPO_ROOT}/${_parts}" &&
  ! _has_nul "${REPO_ROOT}/${_parts}"; then
  _leave=(-not -path "./${_parts}")
  _files+=(-not -samefile "${REPO_ROOT}/${_parts}")
  log "kubescape: ${_parts} is the shared CI's list of parts, no manifest: left out"
fi
if [[ -n "$(find "${REPO_ROOT}" \( -name 'Chart.yaml' -o -name 'kustomization.yaml' -o -name 'kustomization.yml' -o -name 'Kustomization' \) \
  -not -path '*/node_modules/*' -not -path '*/.git/*' -print -quit 2>/dev/null)" ]]; then
  has_k8s=1
elif [[ -n "$(find "${REPO_ROOT}" "${_files[@]}" -exec grep -lE -e '^kind:' -e '\\[xuU][0-9a-fA-F]{2}[^":]*"[[:space:]]*:' {} + 2>/dev/null)" ]]; then
  has_k8s=1
else
  while IFS= read -r -d '' _f; do
    if _has_nul "${_f}"; then has_k8s=1; fi
  done < <(find "${REPO_ROOT}" "${_files[@]}" -print0)
  while IFS= read -r -d '' _f; do
    if grep -qE "$(_key kind)" "${_f}" 2>/dev/null; then has_k8s=1; fi
  done < <(find "${REPO_ROOT}" "${_files[@]}" -exec grep -lZE "$(_key apiVersion)" {} + 2>/dev/null)
fi
if [[ "${has_k8s}" -eq 0 ]]; then
  [[ "${DRY_RUN}" != "true" ]] || {
    warn "dry run: no manifests under ${REPO_ROOT}, nothing scanned"; exit 0
  }
  # Files that git tracks in node_modules are not read, so nobody can say that there is no manifest: not marked.
  vendored="$(vendored_files)" # on its own: a git that fails ends the run
  if [[ "${vendored}" != '[]' ]]; then
    _skipped_scan "${OUT_DIR}" "Kubescape" "not scanned: $(jq -r '.[0] | "\(.path): \(.reason)"' <<<"${vendored}")"
    scan_exit SKIPPED
  fi
  _skipped_scan "${OUT_DIR}" "Kubescape" "no K8s/Helm manifests found under ${REPO_ROOT}"
  # Neither chart nor manifest, the one case that is no gap: marked for the caller, and a complete run without findings,
  # whose upload closes the alerts of manifests that are gone.
  jq '. + {nothing: true}' "${report}" >"${report}.tmp"
  mv "${report}.tmp" "${report}"
  echo '{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"kubescape"}},"results":[]}]}' >"${merged_sarif}"
  scan_exit SKIPPED
fi
# Kubescape reads what a link leads to.
while IFS= read -r -d '' _l; do
  _real="$(realpath -- "${_l}" 2>/dev/null)" || _real=""
  [[ -z "${_real}" || "${_real}" == "${REPO_ROOT%/}"/* ]] ||
    die "$(clean_log <<<"${_l#"${REPO_ROOT}"/}") is a link out of the project: Kubescape would read what it leads to"
done < <(find "${REPO_ROOT}" -type l \( -name '*.yaml' -o -name '*.yml' -o -name '*.json' \) \
  -not -path '*/node_modules/*' -not -path '*/.git/*' -print0)
while IFS= read -r -d '' _c; do refuse_chart_links "${_c%/*}"; done < <(find "${REPO_ROOT}" -name Chart.yaml \
  -not -path '*/node_modules/*' -not -path '*/.git/*' -print0)
# What a kustomization may load. Kubescape renders each one it finds, and Kustomize fetches without a word.
if ! _why="$(python3 -I "$(dirname "${BASH_SOURCE[0]}")/kustomization_paths.py" "${REPO_ROOT}")"; then
  die "refused, Kubescape would fetch or read something else than the project's files: $(clean_log <<<"${_why:-the kustomizations cannot be checked}")"
fi

# ---------- The frameworks ---------------------------------------------------
# Pinned files (tools/pins.tsv, scripts/tools.sh kubescape), so that the scan needs no network.
artifacts="$(mktemp -d)"
lib_cleanup_register "${artifacts}"
for _n in nsa mitre inputs; do
  read -r _version _sha < <(awk -F'\t' -v n="kubescape-${_n}" '$1 == n {print $2, $5; exit}' "${PINS}") || true
  _file="${TOOLS_DIR}/opt/kubescape-${_n}-${_version:-}/kubescape-${_n}"
  [[ -f "${_file}" ]] || {
    error "Kubescape's framework file ${_file} is missing (bash scripts/tools.sh kubescape): nothing was scanned"
    exit 127
  }
  [[ "$(sha256::hash "${_file}")" == "${_sha:-}" ]] || die "${_file} does not match its pin: install it again (bash scripts/tools.sh kubescape)"
  cp "${_file}" "${artifacts}/${_n}.json"
done
jq -e '.settings.postureControlInputs | objects' "${artifacts}/inputs.json" >"${artifacts}/controls-inputs.json" ||
  die "the pinned kubescape-inputs has no control inputs"

jq_clean='def clean: tostring | gsub("[\u0000-\u001f\u007f-\u009f]"; "") | gsub("::"; " ") | gsub("##\\["; " ");'

# ---------- The charts -------------------------------------------------------
# A chart is scanned as it renders (lib/chart.sh, as scan-iac.sh does), not by Kubescape's own Helm with the default
# values. With charts, or with a list of parts to leave out, Kubescape reads a copy of the project. In it, each chart's
# Chart.yaml and templates/ are gone and the rendered files lie at the templates' paths, so that a finding names the
# template.
scan_root="${REPO_ROOT}"
charts=()
rendered='[]' # the rendered files, as paths of the project
chart_skips='[]'
while IFS= read -r -d '' _c; do
  # A chart without templates and subcharts has nothing to render.
  [[ -d "${_c%/*}/templates" || -d "${_c%/*}/charts" ]] || continue
  _c="${_c#"${REPO_ROOT}"/}"
  charts+=("${_c%Chart.yaml}")
done < <(find "${REPO_ROOT}" -name Chart.yaml -not -path '*/node_modules/*' -not -path '*/.git/*' -print0 | LC_ALL=C sort -z)
if [[ $((${#charts[@]} + ${#_leave[@]})) -gt 0 && "${DRY_RUN}" != "true" ]]; then
  stage="$(mktemp -d)"
  lib_cleanup_register "${stage}"
  scan_root="${stage}/project"
  mkdir -p "${scan_root}" "${stage}/home"
  # Regular files, and the manifests behind a link (those lead into the project: checked above). No other link.
  (CDPATH='' cd -- "${REPO_ROOT}" && find . \( -name node_modules -o -name .git \) -prune -o -type f ${_leave[@]+"${_leave[@]}"} -print0 |
    xargs -0 -r cp --parents -t "${scan_root}")
  while IFS= read -r -d '' _l; do
    [[ -f "${REPO_ROOT}/${_l}" ]] || continue
    mkdir -p "$(dirname "${scan_root}/${_l}")"
    cp -L -- "${REPO_ROOT}/${_l}" "${scan_root}/${_l}"
  done < <(CDPATH='' cd -- "${REPO_ROOT}" && find . -type l \( -name '*.yaml' -o -name '*.yml' -o -name '*.json' \) \
    -not -path '*/node_modules/*' -not -path '*/.git/*' -print0)
fi
if [[ "${#charts[@]}" -gt 0 && "${DRY_RUN}" != "true" ]]; then
  # Every chart's sources first, then the renders: a chart can lie inside another one.
  for _c in "${charts[@]}"; do
    rm -rf -- "${scan_root:?}/${_c}templates" "${scan_root:?}/${_c}Chart.yaml"
  done
  declare -A CHART_COVERED=()
  roots=()
  failed=()
  while IFS= read -r -d '' _c; do roots+=("${_c}"); done < <(chart::roots "${REPO_ROOT}" "${charts[@]}")
  : >"${stage}/skips" # path and reason, each ended by a NUL
  _i=0
  for _c in ${roots[@]+"${roots[@]}"}; do
    _i=$((_i + 1))
    _out="${stage}/render/${_i}"
    mkdir -p "${_out}"
    _why=""
    if ! command -v helm >/dev/null 2>&1; then
      _why="there is no helm to render it"
    elif ! chart::render kubescape "${REPO_ROOT}" "${_c}" "${_out}" "${stage}/home"; then
      _why="it does not render, so it was not scanned"
    fi
    if [[ -n "${_why}" ]]; then
      failed+=("${_c}")
      _p="${_c%/}"
      printf '%s\0%s\0' "${_p:-.}" "${_why}" >>"${stage}/skips"
      continue
    fi
    chart::cover "${REPO_ROOT}" "${_c}" "${_out}" "${stage}/pack/${_i}" "${stage}/home"
    # What Kubescape would not read, and a rendered Chart.yaml, which would make it render again, is named and does not
    # go into the folder that it reads.
    declare -A _not=()
    while IFS= read -r -d '' _f; do _not["${_f}"]=1; done < <(
      chart::unread "${_out}"
      CDPATH='' cd -- "${_out}" && find . \( -name Chart.yaml -o -path '*/node_modules/*' \) -type f -print0 | sed -z 's|^\./||'
    )
    _took=()
    while IFS= read -r -d '' _f; do
      _f="${_f#./}" # the chart's name, then the path below the chart
      if [[ -n "${_not["${_f}"]:-}" ]]; then
        printf '%s\0%s\0' "${_c}${_f#*/}" "a rendered file that Kubescape does not read" >>"${stage}/skips"
      else
        _took+=("${_c}${_f#*/}")
        mkdir -p "$(dirname "${scan_root}/${_c}${_f#*/}")"
        cp -- "${_out}/${_f}" "${scan_root}/${_c}${_f#*/}"
      fi
    done < <(CDPATH='' cd -- "${_out}" && find . -type f -print0)
    rendered="$(jq -nc --argjson have "${rendered}" '$have + $ARGS.positional' --args -- ${_took[@]+"${_took[@]}"})"
  done
  # The templates that were taken out and that no render has (a chart that did not render is named already).
  _left=()
  for _c in "${charts[@]}"; do
    _sub=0
    for _o in ${failed[@]+"${failed[@]}"}; do [[ "${_c}" != "${_o}" && "${_c}" != "${_o}charts/"* ]] || _sub=1; done
    ((_sub)) || _left+=("${_c}")
  done
  while IFS= read -r -d '' _f; do
    printf '%s\0%s\0' "${_f}" "no render has this template, so it was not scanned" >>"${stage}/skips"
  done < <(chart::missed "${REPO_ROOT}" ${_left[@]+"${_left[@]}"})
  chart_skips="$(jq -Rsc "${jq_clean}"'split("\u0000")[:-1] | [range(0; length; 2) as $i | {path: (.[$i] | clean), reason: .[$i + 1]}]
    | unique_by(.path)' "${stage}/skips")"
  while IFS= read -r _p; do warn "kubescape: ${_p}"; done < <(jq -r '.[] | "\(.path): \(.reason)"' <<<"${chart_skips}")
  # A rendered file can be a kustomization too.
  if ! _why="$(python3 -I "$(dirname "${BASH_SOURCE[0]}")/kustomization_paths.py" "${scan_root}")"; then
    die "refused, a rendered chart holds a kustomization that leads out: $(clean_log <<<"${_why:-the kustomizations cannot be checked}")"
  fi
fi

# ---------- Scan (offline workload scan, NSA + MITRE frameworks) -------------
# The second layer behind the check above: Kubescape runs without a working network. The programs that Kustomize could
# call are stand-ins that fail and leave a mark, and every proxy is a closed port. Go asks no proxy for an address of
# this machine itself: that one only the check above refuses. One call is no sign of a fetch: Kubescape asks git whether
# the project is a checkout, for the last commit's data. It gets no answer, and its findings are the same without.
standins="$(mktemp -d)"
lib_cleanup_register "${standins}"
for _t in git ssh curl wget hg helm; do
  # shellcheck disable=SC2016 # the stand-in expands it
  printf '%s\n' '#!/bin/sh' '[ "${0##*/} $*" != "git rev-parse --is-inside-work-tree" ] || exit 1' 'echo "${0##*/}" >>"${0%/*}/called"' 'echo "${0##*/} was called: this scan has no network" >&2' 'exit 1' >"${standins}/${_t}"
  chmod +x "${standins}/${_t}"
done
no_network=(env "PATH=${standins}:${PATH}" NO_PROXY="" no_proxy="")
for _v in HTTP_PROXY HTTPS_PROXY ALL_PROXY http_proxy https_proxy all_proxy; do no_network+=("${_v}=http://127.0.0.1:9"); done
# One invocation writes both the SARIF and the JSON. Kubescape exits 0 whether or not it
# found anything; the exit code is captured (an `if`, so `set -e`/ERR does not abort first)
# and only a code other than 0 is an error.
# ks_error RC MESSAGE — the ERROR verdict: an empty merged SARIF (nothing that says "clean" is
# uploaded), a report that carries the status and the exit code (an earlier report is never
# taken for this run's), one line saying what to do, exit 1. _helpers.sh's die exits 2: not used.
ks_error() {
  rm -f "${OUT_DIR}/merged.tmp" "${OUT_DIR}/jq.err" "${report}.tmp"
  echo '{"version":"2.1.0","runs":[]}' >"${merged_sarif}"
  ks_error_report "$1" "$2"
  error "❌ k8s-scan ERROR: $2"
  exit 1
}
# Kubescape writes one file per --format, appending the extension to the single
# --output base (e.g. `--format sarif,json --output base` -> base.sarif + base.json),
# and takes the scan path positionally.
# A .kubescapeignore at the scanned root hides files from the scan: say how many patterns it has,
# before the scan, so a pattern that breaks the scan (a `*`) is seen with its error.
ignore_patterns=null
[[ ! -L "${REPO_ROOT%/}/.kubescapeignore" ]] || die ".kubescapeignore is a link: it must be a file of the project"
if [ -f "${REPO_ROOT%/}/.kubescapeignore" ]; then
  ignore_patterns="$(grep -cvE '^[[:space:]]*(#|$)' "${REPO_ROOT%/}/.kubescapeignore" || true)"
  warn "kubescape: .kubescapeignore at the repository root, ${ignore_patterns} pattern(s): the files they name are not scanned:"
  while IFS= read -r _p; do warn "kubescape: not scanned: ${_p}"; done < <(grep -vE '^[[:space:]]*(#|$)' "${REPO_ROOT%/}/.kubescapeignore" | clean_log)
fi
# shellcheck disable=SC2054 # sarif,json is one word
scan=(kubescape scan framework "${KUBESCAPE_FRAMEWORKS}" "${scan_root}" "${ks_verbose[@]}" "${KUBESCAPE_EXCLUDE[@]}"
  --use-artifacts-from "${artifacts}" --keep-local --honor-inline-exceptions=false --exceptions "${exceptions}" --format sarif,json --output "${base}")
_show_run "${scan[@]}"
if [[ "${DRY_RUN}" == "true" ]]; then
  run "${scan[@]}"
  warn "dry run: nothing scanned"
  exit 0
fi
ks_rc=0
ks_log="$(mktemp)"
lib_cleanup_register "${ks_log}"
run "${no_network[@]}" "${scan[@]}" 2>&1 | tee "${ks_log}" | clean_log || ks_rc=$?
[[ ! -e "${standins}/called" ]] ||
  die "Kubescape called $(sort -u "${standins}/called" | xargs), which reaches the network, for a file of the project: refused, this result does not count"

# ---------- Errors: a tool error is never a verdict ---------------------------
[ "${ks_rc}" -eq 0 ] || ks_error "${ks_rc}" "kubescape exited ${ks_rc}: its own error is above. Fix what it names. A file that is not a Kubernetes manifest can be left out with a .kubescapeignore file at the repository root (gitignore syntax; Kubescape reads it by itself)."
# The SARIF needs a run and every run a results list; the JSON a results list, and a scanCoverage
# that is an object when it is there.
if ! { [ -s "${sarif}" ] && jq -e '.runs | type == "array" and length > 0 and all(.[]; type == "object" and (.results | type) == "array")' "${sarif}" >/dev/null 2>&1; }; then
  ks_error "${ks_rc}" "kubescape exited 0 but its SARIF report is missing, empty or not valid (it needs a run with a results list): ${sarif}. Run it again, with KUBESCAPE_VERBOSE=1 for more."
fi
if ! { [ -s "${base}.json" ] && jq -e 'type == "object" and (.results | type) == "array" and ((has("scanCoverage") | not) or (.scanCoverage | type) == "object")' "${base}.json" >/dev/null 2>&1; }; then
  ks_error "${ks_rc}" "kubescape exited 0 but its JSON report is missing, empty or not valid (it needs a results list, and a scanCoverage that is an object): ${base}.json. Run it again, with KUBESCAPE_VERBOSE=1 for more."
fi

# ---------- Read the reports ---------------------------------------------------
# Text that comes from scanned files (paths, reasons) is cleaned before it reaches the log or the
# report: control characters are removed, and the sequences GitHub Actions reads as a command are
# replaced by a space (removing one could join its neighbours into a new one). A path
# is shown relative to the scanned root, a reason cut to 120 characters.
# What the JSON report says: failed controls, excepted ones, and what the scan left out.
if ! facts="$(jq -c --arg root "${scan_root%/}/" "${jq_clean}"'
  def ctl: .results[]?.controls[]?;
  (.scanCoverage // {}) as $c
  | ($c.skippedManifests // []) as $sk
  | ($c.policyDegradations // []) as $pd
  | (if ($pd | type) == "array" then $pd else ["policyDegradations is not a list"] end) as $pdl
  | {
      failed: [ctl | select(.status.status == "failed") | (.controlID // "unknown" | clean)],
      excepted: ([ctl | select(.status.subStatus == "w/exceptions")] | length),
      used: ([ctl | .rules[]?.exception[]?.name] | unique),
      bad: [$pdl[] | select((type != "object") or ((.component | type) != "string") or .component == "exceptions")
            | (if type == "string" then . elif type == "object" and (.reason | type) == "string" then .reason else tojson end) | clean[0:120]],
      exceptions_bad: ([$pdl[] | select(type == "object" and .component == "exceptions")] | length > 0),
      degradations: [$pdl[] | select(type == "object" and (.component | type) == "string" and .component != "exceptions")
                     | {component: (.component | clean[0:60]), reason: ((.reason // "") | clean[0:120])}],
      skipped: (if ($sk | type) == "array"
                then [$sk[] | {path: ((.path // "?") | tostring | ltrimstr($root) | clean), reason: ((.reason // "") | clean[0:120])}]
                else error("skippedManifests is not a list") end),
      short: (($c.evaluatedControls // 0) < ($c.totalControls // 0)),
      evaluated: $c.evaluatedControls, total: $c.totalControls,
      degraded: ($c.degraded == true)
    }' "${base}.json" 2>"${OUT_DIR}/jq.err")"; then
  ks_error "${ks_rc}" "kubescape's JSON report cannot be read ($(tr -d '[:cntrl:]' <"${OUT_DIR}/jq.err" | sed 's/::/ /g; s/##\[/ /g' | cut -c1-120)): ${base}.json."
fi
rm -f "${OUT_DIR}/jq.err"
# Only the exceptions (or an entry of a kind not known here) make the run an error: Kubescape then
# scanned without them. Other components (the control settings) only make the scan incomplete.
if [ "$(jq '.exceptions_bad' <<<"${facts}")" = "true" ]; then
  ks_error "${ks_rc}" "kubescape did not load the exceptions ($(jq -r '.bad[0]' <<<"${facts}")): it scanned without them. See exceptions.kubescape in infra/security/config.yaml."
elif [ "$(jq '.bad | length' <<<"${facts}")" -gt 0 ]; then
  ks_error "${ks_rc}" "kubescape reported a policy degradation of a kind this script does not know ($(jq -r '.bad[0]' <<<"${facts}")). Look at scanCoverage in ${base}.json."
fi
# A resource of an exception that excepted nothing is stale, or misspelt.
while IFS= read -r _p; do
  warn "kubescape: ${_p} excepted no finding: remove it, or correct its kind, name or namespace"
done < <(jq -r --argjson used "$(jq '.used' <<<"${facts}")" "${jq_clean}"'
  [.[].name | select(contains(" for "))] - $used | .[] | clean' "${exceptions}")
# A chart or a nested kustomization that does not render is left out with exit 0. Kubescape's report names the raw
# templates of such a chart, but nothing when it has none (its packaged subchart failed), and never a kustomization: only
# its log does.
not_rendered="$(jq -Rnc --arg root "${scan_root%/}/" "${jq_clean}"'
  [inputs | select(test("Skipping .*that failed to render"))
   | (fromjson? // {msg: .}) as $l
   | {path: ($l.path // (($l.error // "") | capture(" at \"(?<p>[^\"]+)\"")? | .p) // "(a chart or kustomization, see the log)" | ltrimstr($root) | clean),
      reason: "it does not render, so Kubescape left it out"}] | unique' "${ks_log}")"
vendored="$(vendored_files)" # on its own: a git that fails ends the run
facts="$(jq -c --argjson n "${not_rendered}" --argjson v "${vendored}" --argjson c "${chart_skips}" '.skipped = $c + .skipped + $n + $v' <<<"${facts}")"
results="$(jq '.failed | length' <<<"${facts}")"
excepted="$(jq '.excepted' <<<"${facts}")"
unscanned_count="$(jq '.skipped | length' <<<"${facts}")"
resources="$(jq '[.results[]? | .resourceID] | unique | length' "${base}.json")"
incomplete=0
if [ "${unscanned_count}" -gt 0 ] || [ "$(jq '.short or .degraded or (.degradations | length > 0)' <<<"${facts}")" = "true" ]; then incomplete=1; fi

# ---------- Merge SARIF into one SARIF report (grype/osv pattern) --------
# Overwrite the empty Merged SARIF (written up-front, so it also exists on the
# SKIPPED paths) with the scan's SARIF.
# A result an exception disabled stays in Kubescape's own SARIF and JSON, marked with an accepted
# suppression. Code scanning is not documented to honour result suppressions, so the merged SARIF
# drops those results (the JSON report keeps them, the audit trail).
accepted='any(.suppressions[]?; .status == "accepted")'
if ! jq -s "{version:\"2.1.0\", runs: (map(.runs[]) | map(.results |= map(select((${accepted}) | not))))}" \
  "${sarif}" >"${OUT_DIR}/merged.tmp" 2>/dev/null; then
  rm -f "${OUT_DIR}/merged.tmp"
  ks_error "${ks_rc}" "kubescape's SARIF report cannot be merged: ${sarif}."
fi
merged_tmp="${OUT_DIR}/merged.tmp" # moved into place as the very last step
sarif_results="$(jq '[.runs[].results[]?] | length' "${merged_tmp}")"
if [ "${excepted}" -gt 0 ]; then
  warn "kubescape: ${excepted} result(s) excepted by exceptions.kubescape (kept in the JSON report, not in the SARIF)"
fi
# Kubescape leaves a finding out of its SARIF when it has no file path, without a word: the JSON
# counts them. A SARIF with more results than the JSON has findings means the two do not belong together.
not_in_sarif=$((results - sarif_results))
not_in_sarif_controls='[]'
if [ "${not_in_sarif}" -lt 0 ]; then
  ks_error "${ks_rc}" "the SARIF has ${sarif_results} result(s), the JSON report ${results} failed control(s): the two reports do not belong together."
elif [ "${not_in_sarif}" -gt 0 ]; then
  not_in_sarif_controls="$(jq -n -c --slurpfile f <(printf '%s' "${facts}") --slurpfile s "${merged_tmp}" \
    "${jq_clean}"'($f[0].failed | group_by(.) | map({key: .[0], value: length})) as $jc
     | ([$s[0].runs[].results[]? | (.ruleId // "unknown" | clean)] | group_by(.) | map({key: .[0], value: length}) | from_entries) as $sc
     | [$jc[] | select(.value > ($sc[.key] // 0)) | .key] | sort')"
  warn "kubescape: ${not_in_sarif} finding(s) are in the JSON report and not in the SARIF (no file path): $(jq -r 'join(", ")' <<<"${not_in_sarif_controls}")"
fi

# A rendered file's lines are not the template's: its findings are put at line 1, one for each rule and file, as
# scan-iac.sh does; a file with several objects has one for each rule and resource. A packaged subchart's file is not
# one of the project's: its findings are at the Chart.yaml that depends on it, at that line (else 1). Per-resource
# results carry the resource as their fingerprint. Any other file that the project does not have is left out.
if [[ "${scan_root}" != "${REPO_ROOT}" && "${rendered}" != '[]' ]]; then
  prefix="${scan_root#/}/"
  have="$(jq -j --arg p "${prefix}" '[.runs[].results[]?.locations[0].physicalLocation.artifactLocation.uri // empty
    | ltrimstr("file://") | ltrimstr("/") | ltrimstr($p)] | unique | .[] | ., "\u0000"' "${merged_tmp}" |
    while IFS= read -r -d '' _u; do [[ ! -f "${REPO_ROOT}/${_u}" ]] || printf '%s\0' "${_u}"; done | jq -Rsc 'split("\u0000")[:-1]')"
  before="$(jq '[.runs[].results[]?] | length' "${merged_tmp}")"
  jq -j '.[] | . + "\u0000"' <<<"${rendered}" | chart_objects "${scan_root}" >"${stage}/objects.json"
  for _c in ${roots[@]+"${roots[@]}"}; do
    chart_dep_lines "${REPO_ROOT}/${_c}Chart.yaml" "${_c}charts/"
  done | jq -Rn '[inputs | split("\t") | {(.[0]): (.[1] | tonumber)}] | add // {}' >"${stage}/deplines.json"
  jq --arg p "${prefix}" --argjson have "${have}" --argjson r "${rendered}" \
    --argjson roots "$(jq -nc '$ARGS.positional' --args -- ${roots[@]+"${roots[@]}"})" '
    def uri: .locations[0].physicalLocation.artifactLocation.uri // "" | ltrimstr("file://") | ltrimstr("/") | ltrimstr($p);
    def at($u; $line): .locations = [{physicalLocation: {artifactLocation: {uri: $u}, region: {startLine: $line}}}] | del(.fixes, .partialFingerprints);
    .runs |= map(.results |= map(uri as $u
      | ([$roots[] | . as $c | select($u | startswith($c + "charts/"))] | first) as $c
      | if $u == "" or ($have | index($u)) != null then (if ($r | index($u)) != null then at($u; 1) else . end)
        elif ($r | index($u)) != null and $c != null then at($u; 1) + {_dep: {root: $c, name: ($u | ltrimstr($c + "charts/") | split("/")[0])}}
        else empty end))' "${merged_tmp}" >"${merged_tmp}.all"
  dropped=$((before - $(jq '[.runs[].results[]?] | length' "${merged_tmp}.all")))
  [[ "${dropped}" -eq 0 ]] || warn "kubescape: dropped ${dropped} result(s) in files the project does not have"
  jq --argjson r "${rendered}" --slurpfile objs "${stage}/objects.json" --slurpfile lines "${stage}/deplines.json" \
    --slurpfile j "${base}.json" '
    def uri: .locations[0].physicalLocation.artifactLocation.uri // "";
    ($j[0].resources // [] | map({key: (.resourceID // ""), value: {path: .source.relativePath,
       id: "\(.object.kind)/\(.object.metadata.namespace // "default")/\(.object.metadata.name)"}}) | from_entries) as $res
    | [$j[0].results[]? | .resourceID as $i | .controls[]? | select(.status.status == "failed") | ($res[$i // ""] // empty) + {control: .controlID}] as $failed
    | def ids($rule; $u): [$failed[] | select(.control == $rule and .path == $u) | .id] | unique;
      def one($id; $fp; $tail): .message.text = (((.message.text // "") | split("\n\nAffected fields:")[0]) + "\n\nResource: " + $id + $tail)
        | .partialFingerprints = {primaryLocationLineHash: $fp};
    .runs |= map(.results |= ((map(select(._dep | not)) | to_entries
        | group_by(.value as $v | ($v | uri) as $u | if ($r | index($u)) != null then [$v.ruleId, $u] else [.key] end)
        | map(.[0].value | . as $x | uri as $u
            | if ($r | index($u)) != null and (($objs[0][$u] // []) | length) > 1 and (ids($x.ruleId; $u) | length) > 0
              then ids($x.ruleId; $u)[] as $id | $x | one($id; $id; "") else . end))
      + (map(select(._dep)) | group_by([.ruleId, uri]) | map(.[0] | . as $x | uri as $u | $x._dep as $d
          | (ids($x.ruleId; $u) | if length == 0 then [null] else . end)[] as $id | $x
          | .locations[0].physicalLocation = {artifactLocation: {uri: ($d.root + "Chart.yaml")},
              region: {startLine: ($lines[0][$d.root + "charts/" + $d.name] // 1)}}
          | one($id // $u; $d.name + ":" + ($id // $u); ", of the packaged chart " + $d.name) | del(._dep, .ruleIndex))
        | unique_by([.ruleId, .locations, .partialFingerprints]))))' "${merged_tmp}.all" >"${merged_tmp}"
  rm -f "${merged_tmp}.all"
fi

# What the scan left out: a warning with the number and the first three, and the way out.
if [ "${incomplete}" -eq 1 ]; then
  warn "⚠ $(jq -r '"kubescape did not scan everything as asked"
    + (if (.skipped | length) > 0 then ": \(.skipped | length) file(s) not scanned (first three: " + ([.skipped[:3][] | "\(.path) (\(.reason))"] | join("; ")) + "). Repair the file, or leave it out with a .kubescapeignore file at the repository root (gitignore syntax; Kubescape reads it by itself)" else "" end)
    + (if .short then "; \(.evaluated) of \(.total) controls evaluated" else "" end)
    + (if (.degradations | length) > 0 then "; not loaded: " + ([.degradations[] | "\(.component) (\(.reason))"] | join("; ")) + ". Fix that input (for controlInputs, the control settings file), or run it again if the download failed" else "" end)
    + "."' <<<"${facts}")"
fi

# ---------- Verdict -----------------------------------------------
# The failed controls in the JSON report decide, then what the scan left out; the exit code is 0 here.
if [ "${results}" -gt 0 ]; then
  status="RED"
  warn "⚠ kubescape reported ${results} result(s)"
elif [ "${incomplete}" -eq 1 ]; then
  status="INCOMPLETE"
elif [ "${resources}" -eq 0 ]; then
  rm -f "${merged_tmp}"
  _skipped_scan "${OUT_DIR}" "Kubescape" "no resource in the manifests that it could check"
  scan_exit SKIPPED
else
  status="GREEN"
  success "k8s-scan clean"
fi
# Something not scanned: write the SARIF without runs, so nothing is uploaded and open alerts stay open. The findings are
# in the JSON report and the log.
if [ "${incomplete}" -eq 1 ]; then
  echo '{"version":"2.1.0","runs":[]}' >"${merged_tmp}"
fi
jq -n --arg tool "Kubescape" --arg frameworks "${KUBESCAPE_FRAMEWORKS}" \
  --arg status "${status}" --argjson rc "${ks_rc}" --argjson results "${results}" --argjson excepted "${excepted}" \
  --argjson not_in_sarif "${not_in_sarif}" --argjson controls "${not_in_sarif_controls}" \
  --argjson unscanned "$(jq -c '.skipped[:50]' <<<"${facts}")" --argjson unscanned_count "${unscanned_count}" \
  --argjson evaluated "$(jq -c '.evaluated' <<<"${facts}")" --argjson total "$(jq -c '.total' <<<"${facts}")" \
  --argjson ignore "${ignore_patterns}" --argjson degradations "$(jq -c '.degradations' <<<"${facts}")" \
  '{tool:$tool, framework:$frameworks, exit_code:$rc, status:$status, results:$results,
    unscanned:$unscanned, unscanned_count:$unscanned_count, degradations:$degradations}
   + (if $excepted > 0 then {excepted_results:$excepted} else {} end)
   + (if $not_in_sarif > 0 then {not_in_sarif:$not_in_sarif, not_in_sarif_controls:$controls} else {} end)
   + (if $evaluated != null and $total != null then {evaluated_controls:$evaluated, total_controls:$total} else {} end)
   + (if $ignore != null then {ignore_patterns:$ignore} else {} end)' >"${report}.tmp"
mv "${report}.tmp" "${report}"
mv "${merged_tmp}" "${merged_sarif}"
success "k8s reports written: ${report}, ${merged_sarif}"

scan_exit "${status}" "${incomplete}"
