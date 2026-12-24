#!/usr/bin/env bats
# -----------------------------------------------------------------------------
# scan-osv.bats — unit tests for the OSV-Scanner source-level scan
# (infra/security/local/scan-osv.sh), the single source shared by the CI
# `osv_scan` job and `devsec.sh osv`. A stub osv-scanner goes on PATH: it records
# its argv, writes the requested format to --output-file, and exits ${OSV_EXIT:-0}.
# So the scan logic — the invocation, the offline snapshot flags, the SARIF merge,
# and the advisory (exit-0-on-finding) contract — is tested without the ~200MB DB
# or a network. Each case runs in its own shell, so no state bleeds.
# -----------------------------------------------------------------------------

setup() {
  export SCAN_ADVISORY=1 # findings exit 0; without it they exit 1, see the end of this file
  SCRIPT="$(dirname "${BATS_TEST_DIRNAME}")/scan-osv.sh"
  # Preserve the real PATH (it carries yq, which the script's cfg() reads the pin
  # from) and just prepend the stub dir, so the stub resolves first but yq/python3/jq
  # are still found.
  BASE_PATH="${PATH}"
}

# _stub_osv EXIT — a stub osv-scanner: append its argv to $OSV_ARGV, write a
# minimal SARIF/JSON record to the --output-file path (parsed from -f/--output-file),
# and exit $1. Lets a test drive the "finding" path with OSV_EXIT=1.
_stub_osv() {
  local bindir="${BATS_TEST_TMPDIR}/bin"
  mkdir -p "${bindir}"
  cat >"${bindir}/osv-scanner" <<'EOF'
#!/usr/bin/env bash
printf '%s\n' "$*" >> "$OSV_ARGV"
fmt=""; out=""
args=("$@")
for ((i=0; i<${#args[@]}; i++)); do
  case "${args[$i]}" in
    -f) fmt="${args[$((i+1))]}" ;;
    --output-file) out="${args[$((i+1))]}" ;;
  esac
done
case "$fmt" in
  sarif) printf '%s' '{"version":"2.1.0","runs":[{"results":[]}]}' > "$out" ;;
  json)  printf '%s' '{"results":[],"experimental_config":{}}' > "$out" ;;
esac
exit "${OSV_EXIT:-0}"
EOF
  chmod +x "${bindir}/osv-scanner"
  export OSV_EXIT="${1:-0}" # the finding path: _stub_osv 1 makes the scan exit 1
  export OSV_ARGV="${BATS_TEST_TMPDIR}/osv.argv"
  : >"${OSV_ARGV}"
  export PATH="${bindir}:${BASE_PATH}"
}

# _repo — a fixture repo root with a pnpm lockfile (something OSV can read).
_repo() {
  local root="${BATS_TEST_TMPDIR}/repo"
  mkdir -p "${root}/frontend-nextjs" "${BATS_TEST_TMPDIR}/out"
  cat >"${root}/frontend-nextjs/pnpm-lock.yaml" <<'EOF'
lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      lodash:
        specifier: ^4.0.0
        version: 4.17.21
packages:
  lodash@4.17.21:
    resolution: {integrity: sha512-v2kDEe57lecTulaDIuNTPy3Ry4gLGJ6Z1O3vE1krgXZNrsQ+LFTGHVxVjcXPs17LhbZVGedAJv8XZ1tvj5FvSg==}
snapshots:
  lodash@4.17.21: {}
EOF
  printf '%s' "${root}"
}

@test "osv scans source in offline-snapshot mode, writes a merged SARIF + JSON record, exits 0" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  _stub_osv 0
  root="$(_repo)"
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "${status}" -eq 0 ]
  # V2 CLI, offline snapshot over the repo root, node_modules excluded.
  grep -qF 'scan source' "${OSV_ARGV}"
  grep -qF -- '--offline-vulnerabilities' "${OSV_ARGV}"
  [ "$(grep -cF -- '--no-ignore --no-resolve' "${OSV_ARGV}")" -eq 2 ]
  grep -qF 'g:**/node_modules/**' "${OSV_ARGV}"
  # both records written; the merged SARIF is a 2.1.0 SARIF doc.
  [ -s "${SEC_OUTPUT_DIR}/osv/report.json" ]
  [ "$(yq -r '.version' "${SEC_OUTPUT_DIR}/osv/osv.sarif")" = "2.1.0" ]
  [[ "${output}" == *"osv-scan clean"* ]]
}

@test "a finding (scan exits non-zero) still writes the reports and exits 0 — advisory, not a gate" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  _stub_osv 1
  root="$(_repo)"
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "${status}" -eq 0 ]                      # advisory: a finding never blocks
  [ -s "${SEC_OUTPUT_DIR}/osv/report.json" ] # report written despite the finding
  [ -s "${SEC_OUTPUT_DIR}/osv/osv.sarif" ]
  [ "$(jq -r .status "${SEC_OUTPUT_DIR}/osv/report.json")" = RED ]
}

@test "a dry run does not stamp an old report" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  _stub_osv 1
  root="$(_repo)"
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "$(jq -r '.status' "${SEC_OUTPUT_DIR}/osv/report.json")" = RED ]
  run env DRY_RUN=true PROJECT_ROOT="${root}" bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "$(jq -r '.status' "${SEC_OUTPUT_DIR}/osv/report.json")" = RED ]
}

@test "an old report is not taken for this run's: a scan that writes none is ERROR" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  _stub_osv 0
  root="$(_repo)"
  mkdir -p "${SEC_OUTPUT_DIR}/osv"
  printf '%s' '{"status":"RED"}' >"${SEC_OUTPUT_DIR}/osv/report.json"
  printf '#!/usr/bin/env bash\nexit 0\n' >"${BATS_TEST_TMPDIR}/bin/osv-scanner"
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "${status}" -eq 1 ]
  [ "$(jq -r .status "${SEC_OUTPUT_DIR}/osv/report.json")" = ERROR ]
}

@test "an old report in a folder that is not writable is emptied, the script does not die" {
  [ "$(id -u)" -ne 0 ] || skip "root can remove it"
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  _stub_osv 0
  root="$(_repo)"
  mkdir -p "${SEC_OUTPUT_DIR}/osv"
  printf '%s' '{"status":"RED"}' >"${SEC_OUTPUT_DIR}/osv/report.json"
  : >"${SEC_OUTPUT_DIR}/osv/osv.sarif.json"
  : >"${SEC_OUTPUT_DIR}/osv/osv.sarif"
  chmod a-w "${SEC_OUTPUT_DIR}/osv"
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  chmod u+w "${SEC_OUTPUT_DIR}/osv"
  [ "${status}" -eq 0 ]
  [ "$(jq -r '.status' "${SEC_OUTPUT_DIR}/osv/report.json")" = GREEN ]
}
