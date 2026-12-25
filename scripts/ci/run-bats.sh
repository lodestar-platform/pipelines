#!/usr/bin/env bash
# run-bats.sh — run bats files side by side, one bats process per file, and print each file's result in one piece.
# In one process the suites outgrew the time limit of their CI job on a slow runner.
#
# Usage: scripts/ci/run-bats.sh [-h|--help] [-j JOBS] PATH...
#   PATH     a *.bats file, or a folder (its own *.bats files, as bats reads a folder)
#   -j JOBS  how many run at the same time, 1 to 99 (default: the number of processors)
# Files that share something outside their temp folders carry the same line "# bats-group: NAME" near the top;
# they run in one process, one after the other. Needs bats on PATH. PATH arguments count from
# the current folder.
# Exit codes: 0 every test passed; 1 a test failed, a bats process ended early, or no test ran; 2 misuse, or no bats
# file at PATH; 127 bats is missing; 130, 143 or 129 after INT, TERM or HUP (Ctrl-C also stops the files that
# are running; a signal to this process alone takes effect when they are done).
set -Eeuo pipefail

own="$(CDPATH='' cd -- "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck source=/dev/null
source "${own}/scripts/lib/common.sh"
trap 'lib_err_trap "run-bats" "${LINENO}" "${BASH_COMMAND}" "$?"' ERR

jobs=""
paths=()
while [[ $# -gt 0 ]]; do
  case "$1" in
    -h | --help)
      sed -n '2,/^set -/p' "${BASH_SOURCE[0]}" | sed -e '/^set -/d' -e 's/^# \{0,1\}//'; exit 0
      ;;
    -j)
      [[ "${2:-}" =~ ^[1-9][0-9]?$ ]] || {
        fail "-j needs a number from 1 to 99"; exit 2
      }
      jobs="$2"; shift 2
      ;;
    -*)
      fail "unknown option: $1; run scripts/ci/run-bats.sh --help"; exit 2
      ;;
    *)
      paths+=("$1"); shift
      ;;
  esac
done
[[ ${#paths[@]} -gt 0 ]] || {
  fail "name a bats file or a folder; run scripts/ci/run-bats.sh --help"; exit 2
}
need_tool bats
[[ -n "${jobs}" ]] || jobs="$(nproc 2>/dev/null || getconf _NPROCESSORS_ONLN)"

files=()
declare -A seen=()
for p in "${paths[@]}"; do
  found=()
  if [[ -d "${p}" ]]; then
    for f in "${p%/}"/*.bats; do [[ ! -f "${f}" ]] || found+=("${f}"); done
  elif [[ -f "${p}" ]]; then
    found=("${p}")
  fi
  [[ ${#found[@]} -gt 0 ]] || {
    fail "no bats file at: ${p}"; exit 2
  }
  # A file named twice, by itself and by its folder, runs once.
  for f in "${found[@]}"; do
    key="$(realpath -- "${f}")"
    [[ -z "${seen[${key}]:-}" ]] || continue
    seen[${key}]=1
    files+=("${f}")
  done
done

# A unit is what one bats process runs: one file, or every file of a group. N.files, N.out and N.rc belong to unit N.
work="$(mktemp -d)"
exit_hook_add rm -rf -- "${work}"
declare -A unit_of=()
units=0
for f in "${files[@]}"; do
  group="$(awk 'NR > 20 { exit } /^# bats-group: / { print $3; exit }' <"${f}")"
  unit="${group:+${unit_of[${group}]:-}}"
  if [[ -z "${unit}" ]]; then
    units=$((units + 1))
    unit="${units}"
    [[ -z "${group}" ]] || unit_of[${group}]="${unit}"
  fi
  printf '%s\n' "${f}" >>"${work}/${unit}.files"
done

# The units with the most tests start first, so that no long one is left running alone at the end.
for ((i = 1; i <= units; i++)); do
  mapfile -t unit_files <"${work}/${i}.files"
  printf '%s %s\n' "$(cat -- "${unit_files[@]}" | grep -c '^@test ' || true)" "${i}"
done | sort -rn | cut -d' ' -f2 >"${work}/order"

log_info "run-bats: ${#files[@]} files, ${jobs} at the same time"
# The worker runs one unit and says its number when it is done; the loop prints what it wrote, one unit after the
# other. All of it is one foreground pipeline: bats started with "&" would inherit an ignored INT.
# shellcheck disable=SC2016 # the worker's own variables
worker='mapfile -t files < "$1/$2.files"
rc=0; bats --tap "${files[@]}" > "$1/$2.out" 2>&1 || rc=$?
echo "$rc" > "$1/$2.rc"; echo "$2"'
xargs -P "${jobs}" -n 1 bash -c "${worker}" _ "${work}" <"${work}/order" | while read -r i; do
  printf '# %s\n' "$(paste -sd' ' "${work}/${i}.files")"
  cat -- "${work}/${i}.out"
  : >"${work}/${i}.shown"
done || log_err "run-bats: a worker ended early"

tests=0 skipped=0 bad=()
for ((i = 1; i <= units; i++)); do
  out="${work}/${i}.out"
  [[ -f "${out}" ]] || : >"${out}"
  tests=$((tests + $(grep -cE '^(not )?ok ' "${out}" || true)))
  skipped=$((skipped + $(grep -cE '^ok .* # skip' "${out}" || true)))
  [[ "$(cat -- "${work}/${i}.rc" 2>/dev/null || true)" == 0 ]] || bad+=("${i}")
done
if [[ ${#bad[@]} -gt 0 ]]; then
  for i in "${bad[@]}"; do
    log_err "failed (bats exit $(cat -- "${work}/${i}.rc" 2>/dev/null || echo unknown)): $(paste -sd' ' "${work}/${i}.files")"
    [[ -f "${work}/${i}.shown" ]] || cat -- "${work}/${i}.out" # its worker died before the loop above printed it
    grep -E '^not ok ' "${work}/${i}.out" | sed 's/^/  /' >&2 || true
  done
  fail "run-bats: ${#bad[@]} of ${units} bats processes failed"; exit 1
fi
[[ "${tests}" -gt 0 ]] || die "run-bats: no test ran"
log_ok "run-bats: ${tests} tests in ${#files[@]} files passed, ${skipped} skipped, ${SECONDS} s"
