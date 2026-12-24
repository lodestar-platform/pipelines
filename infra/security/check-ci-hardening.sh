#!/usr/bin/env bash
# check-ci-hardening.sh — CI's-own-supply-chain hardening self-check.
#
# Statically lints THIS repo's GitHub workflows and composite actions (.github/workflows/*.yml,
# .github/actions/*/action.yml) against the table-stakes: actions pinned to a commit SHA, top-level
# permissions, no pull_request_target, no inline secrets, digest-pinned images, environment-scoped
# secrets, job timeouts and an osv-scanner job. Provenance: a workflow that calls reusable-build.yml
# must cosign sign and verify the image and attest its build provenance and SBOM. Exits non-zero
# (RED) if any finding is reported.
# The grading logic lives in ci_hardening_lint.py; this is the thin wrapper the
# CI job runs. Source-level (reads committed YAML, no build / image), so it runs
# on pull requests for fast feedback AND on protected refs.
#
#   usage: check-ci-hardening.sh [REPO_ROOT] [SEC_OUTPUT_DIR]
# NOTE: intentionally `set -uo pipefail` with NO `-e` and NO ERR trap — a RED
# verdict (the linter exiting 1) is a real result we must propagate, not a script
# error to abort on; aborting would skip writing the JSON report below.
set -uo pipefail

# ---------- Shared runtime ----------
# Only the logging / guard helpers are used here (no trap_err: see the note above).
# shellcheck source=/dev/null
source "$(dirname "$0")/_helpers.sh"

# ---------- Usage ----------
usage() {
  cat <<'USAGE'
Usage: check-ci-hardening.sh [REPO_ROOT] [SEC_OUTPUT_DIR]

Statically lint this repo's GitHub workflows and actions against the supply-chain
table-stakes (SHA-pinned actions, permissions, digest-pinned images, environment-scoped
secrets, timeouts, osv coverage) and, for what reusable-build.yml builds, cosign sign, verify
and attestation. Exit non-zero (RED) if any check reports a finding.

  REPO_ROOT       repo root            (default: this script's ../..)
  SEC_OUTPUT_DIR  security output dir  (default: output/security)
USAGE
  exit 0
}

# --help short-circuit (usage() is defined above); any other option, or a third word, is a usage error.
for _arg in "$@"; do
  case "${_arg}" in -h|--help) usage ;; esac
done
for _arg in "$@"; do
  case "${_arg}" in -*) error "unknown option: ${_arg} (usage: check-ci-hardening.sh [REPO_ROOT] [SEC_OUTPUT_DIR])"; exit 2 ;; esac
done
if [ "$#" -gt 2 ]; then
  error "too many arguments (usage: check-ci-hardening.sh [REPO_ROOT] [SEC_OUTPUT_DIR])"
  exit 2
fi

# ---------- Defaults ----------
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="${1:-$(cd "${SCRIPT_DIR}/../.." && pwd)}"
SEC_OUTPUT_DIR="${2:-${SEC_OUTPUT_DIR:-output/security}}"
OUT_DIR="${SEC_OUTPUT_DIR}/ci-hardening"
OUT="${OUT_DIR}/report.json"
[[ -d "${ROOT}" ]] || { error "REPO_ROOT is not a directory: ${ROOT}"; exit 2; }

lib_banner "check-ci-hardening" "CI's-own supply-chain hardening self-check"

# ---------- Pre-flight ----------
need_cmd python3
[[ -f "${SCRIPT_DIR}/ci_hardening_lint.py" ]] || die "ci_hardening_lint.py not found: ${SCRIPT_DIR}/ci_hardening_lint.py"
mkdir -p "${OUT_DIR}"

log "Linting committed workflows in: ${ROOT}"

# One linter run: it prints the human report and writes the JSON report to ${OUT}, so the
# printed result and the JSON come from the same run. The linter exits non-zero on a RED
# gate, which is a *verdict* we propagate via $rc below (see the header note) — not a
# write error. So only a genuine linter failure (exit >=2) or a missing/empty report
# file is fatal here; a RED verdict (exit 1) must still write and pass.
# A report left by an earlier run must never stand in for this one (a linter crash exits 1 too).
rm -f -- "${OUT}"
python3 "${SCRIPT_DIR}/ci_hardening_lint.py" --json-file "${OUT}" "${ROOT}"; rc=$?
{ [ "${rc}" -le 1 ] && [ -s "${OUT}" ]; } || die "failed to write report: ${OUT} (linter exit ${rc})"

success "ci-hardening report written: ${OUT}"

if [ "${rc}" -ne 0 ]; then
  error "CI hardening gate RED — one or more workflow checks reported a finding"
fi
exit "${rc}"
