#!/usr/bin/env bash
# kind-dast.sh — the ZAP baseline against the app in the kind cluster.
#
# The project's make target ci-kind-dast runs this script (the variable DAST_SCAN holds its path) while the app is
# reachable on this machine, with DAST_TARGET_URL set to that address. What is scanned with, and how, is this
# repository's: infra/security/local/scan-dast.sh. Of the project it reads only dast.health_path.
#
# Usage: kind-dast.sh
# Env: DAST_TARGET_URL (http://127.0.0.1:PORT or http://localhost:PORT), DAST_OUTPUT_DIR (the report goes to dast/ in it).
# Exit codes: 2 no such address or folder; else those of scan-dast.sh: 0 no finding, 1 findings or a ZAP error, 3 nothing
# scanned.
set -Eeuo pipefail

own="$(CDPATH='' cd -- "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
[[ "${DAST_TARGET_URL:-}" =~ ^http://(127\.0\.0\.1|localhost):[0-9]{1,5}/?$ ]] || {
  echo "::error::ci-kind-dast must set DAST_TARGET_URL to the app's address on this machine, http://127.0.0.1:PORT"
  exit 2
}
[[ -n "${DAST_OUTPUT_DIR:-}" ]] || {
  echo "::error::DAST_OUTPUT_DIR is empty: run this script through the shared workflow"
  exit 2
}
unset SCAN_ADVISORY DAST_ZAP_IMAGE DAST_TARGET_IMAGE DAST_SARIF_LOCATION
DAST_TARGET_RUNNING=true exec bash "${own}/infra/security/run.sh" scan-dast.sh "${DAST_OUTPUT_DIR}"
