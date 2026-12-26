#!/usr/bin/env bash
# -----------------------------------------------------------------------------
# scan-osv.sh — known vulnerabilities and known malicious packages in the project's lockfiles (OSV-Scanner, OSV.dev).
#
# It reads resolved lockfiles (pnpm-lock.yaml, uv.lock, requirements.txt, ...); it does not read the dependencies of a
# pyproject.toml. The database is downloaded first, the match is local.
#
# What a file of the project can do: nothing but be scanned. Its osv-scanner.toml is refused and, with --config, never
# read; exceptions are the ids in exceptions.osv of infra/security/config.yaml. A .gitignore hides no lockfile. The
# registries that a pom.xml names are not asked (--no-resolve), so only what a file lists is scanned.
#
# Usage: scan-osv.sh [SEC_OUTPUT_DIR]   (through ../run.sh)
# -----------------------------------------------------------------------------
set -Eeuo pipefail

# ---------- Shared runtime ----------
# shellcheck source=/dev/null
source "$(dirname "$(dirname "${BASH_SOURCE[0]}")")/_helpers.sh"
: "${DRY_RUN?set by _helpers.sh}"
trap 'trap_err' ERR

usage() {
  cat <<'USAGE'
Usage: scan-osv.sh [SEC_OUTPUT_DIR]

Known vulnerabilities and malicious packages in the lockfiles of PROJECT_ROOT (OSV-Scanner).

Exit codes: 0 clean; 1 findings (with SCAN_ADVISORY=1: 0, or 3 when a file was not read) or a tool error; 2 misuse or an
osv-scanner.toml in the project; 3 no lockfile, or no finding but a file that was not read (a link, node_modules); 127
no osv-scanner or jq.

  SEC_OUTPUT_DIR  security output dir  (default: config.yaml output.base)
USAGE
  exit 0
}
case "${1:-}" in -h | --help) usage ;; esac
# shellcheck source=infra/security/local/scan-common.sh
source "$(dirname "${BASH_SOURCE[0]}")/scan-common.sh"

SEC_OUTPUT_DIR="${1:-${SEC_OUTPUT_DIR:-}}"
resolve_sec_output_dir # env → config → output/security
OUT_DIR="${SEC_OUTPUT_DIR%/}/osv"
sarif="${OUT_DIR}/osv.sarif.json"
json="${OUT_DIR}/report.json"
merged_sarif="${OUT_DIR}/osv.sarif"

lib_banner "scan-osv" "Source-level SCA + malicious (OSV-Scanner)"
need_scanner jq
need_scanner osv-scanner

work="$(mktemp -d)"
lib_cleanup_register "${work}"

# --config below replaces every osv-scanner.toml; one in the project is refused, so nobody relies on it.
found="$(find "${REPO_ROOT}" -name osv-scanner.toml -not -path '*/node_modules/*' -not -path '*/.git/*' -print -quit)"
[[ -z "${found}" ]] ||
  die "the project has an osv-scanner.toml, which could switch the scan off: list its ids and reasons in exceptions.osv of infra/security/config.yaml"
cfg '.exceptions.osv // [] | .[] | "[[IgnoredVulns]]\nid = " + (.id | @json) + "\nreason = " + (.reason | @json)' >"${work}/osv.toml"

# The names of the files it reads, and a few near ones (tried against 2.7.1): a link with such a name is not scanned.
LOCKFILE_NAMES='\.(lock|locked|lockfile|freeze|resolved)$ | lock.*\.(json|ya?ml|toml)$ | shrinkwrap | requirements.*\.txt$
  | ^(go\.mod|pom\.xml|packages\.config|verification-metadata\.xml|bom\.(json|xml))$ | \.deps\.json$ | \.(cdx|spdx)(\.|$)'

# ---------- Scan --------------------------------------------------------------
# One format per run, so two runs over the same database.
scan=(osv-scanner scan source --config "${work}/osv.toml" --download-offline-databases --offline-vulnerabilities
  --no-ignore --no-resolve -r --x-exclude 'g:**/node_modules/**' --x-exclude 'g:**/.git/**')
if [[ "${DRY_RUN}" == "true" ]]; then
  run "${scan[@]}" "${REPO_ROOT}"
  warn "dry run: nothing scanned"
  exit 0
fi
# The empty SARIF exists on every path, so an upload always has a file. An old record must never be taken for this
# run's: empty it in place where it cannot be removed.
mkdir -p "${OUT_DIR}"
echo '{"version":"2.1.0","runs":[]}' >"${merged_sarif}"
rm -f -- "${json}" "${sarif}" 2>/dev/null || { : >"${json}" && : >"${sarif}"; }

_scan() { "${scan[@]}" -f "$1" --output-file "$2" "${REPO_ROOT}" 2>&1 | tee "${work}/$1.log" | clean_log; }
sarif_rc=0 json_rc=0
_scan sarif "${sarif}" || sarif_rc=$?
_scan json "${json}" || json_rc=$?

# ---------- Verdict -----------------------------------------------------------
# osv-scanner exits 0 (clean), 1 (findings) or 128 (no lockfile); anything else is a tool error. A file it cannot read
# is only a line in its log.
_status() { # STATUS [REASON]: the report of a run without a usable record
  jq -n --arg s "$1" --arg r "${2:-}" --argjson u "${unscanned}" '{tool:"OSV-Scanner", status:$s, reason:$r, unscanned:$u}' >"${json}"
}
_warn_unscanned() {
  warn "⚠ osv-scanner did not read ${unscanned_count} file(s) or folder(s): $(jq -r '.[:3] | join("; ")' <<<"${unscanned}")"
}
unscanned="$(jq -Rnc --arg root "${REPO_ROOT#/}/" '[inputs | select(contains("Error during extraction")) | split($root) | join("")
  | gsub("[\u0000-\u001f\u007f-\u009f]"; "") | gsub("::+"; " ") | gsub("##+\\["; " ") | .[0:200]] | unique' "${work}/json.log")"
# It does not follow a link, and says nothing.
links="$(find "${REPO_ROOT}" -type l -not -path '*/node_modules/*' -not -path '*/.git/*' -print0 | jq -Rsc --arg root "${REPO_ROOT%/}/" '
  split("\u0000")[:-1] | map(ltrimstr($root) | select(split("/")[-1] | test($names; "ix"))
    | gsub("[\u0000-\u001f\u007f-\u009f]"; " ") | gsub("::+"; " ") | gsub("##+\\["; " ") | "\(.): a link, which is not followed")' --arg names "${LOCKFILE_NAMES}")"
vendored="$(vendored_files)" # on its own: a git that fails ends the run
unscanned="$(jq -c --argjson l "${links}" --argjson v "${vendored}" '. + $l + ($v | map("\(.path): \(.reason)"))' <<<"${unscanned}")"
unscanned_count="$(jq 'length' <<<"${unscanned}")"
if ((sarif_rc == 128 && json_rc == 128)); then
  reason="no lockfile that OSV-Scanner can read"
  if ((unscanned_count > 0)); then
    _status INCOMPLETE "${reason}"
    _warn_unscanned
    scan_exit INCOMPLETE
  fi
  _status SKIPPED "${reason}"
  warn "⚠ OSV-Scanner: scan SKIPPED: ${reason}"
  scan_exit SKIPPED
fi
if ((sarif_rc > 1 || json_rc > 1 || sarif_rc != json_rc)); then
  _status ERROR "osv-scanner exited ${sarif_rc} and ${json_rc}"
  error "osv-scanner failed with a tool error (exit ${sarif_rc} and ${json_rc})"
  scan_exit ERROR
fi
if ! jq -e '.results | type == "array"' "${json}" >/dev/null 2>&1 ||
  ! jq -e '.runs | type == "array" and length > 0' "${sarif}" >/dev/null 2>&1; then
  _status ERROR "a report is missing or not valid"
  error "osv-scanner exited ${json_rc} but a report is missing or not valid"
  scan_exit ERROR
fi
status=GREEN
if ((json_rc == 1)); then status=RED; elif ((unscanned_count > 0)); then status=INCOMPLETE; fi
# A scan that left something out uploads nothing, so open alerts stay open.
((unscanned_count > 0)) || jq '{version:"2.1.0", runs}' "${sarif}" >"${merged_sarif}"
jq --arg s "${status}" --argjson u "${unscanned}" '. + {status: $s, unscanned: $u}' "${json}" >"${work}/report.json"
cat "${work}/report.json" >"${json}"
((unscanned_count == 0)) || _warn_unscanned
case "${status}" in
  GREEN) success "osv-scan clean" ;;
  RED) warn "osv-scan reported findings" ;;
  *) ;;
esac
success "osv reports written: ${json}, ${merged_sarif}"
scan_exit "${status}" "${unscanned_count}"
