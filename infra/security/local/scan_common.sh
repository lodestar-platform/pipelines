# shellcheck shell=bash
# scan_common.sh — sourced by the five scanners beside it, after ../_helpers.sh: the project, the scanner, the log and the
# exit code. Call the scanners through ../run.sh, which checks the project's settings and the scanner's version.
#
# Exit codes of the five:
#   0    GREEN: scanned, nothing found. RED too, when the caller sets SCAN_ADVISORY=1. A dry run, --help.
#   1    RED: findings. ERROR: the tool failed, left no readable result or could not reach its database.
#   2    misuse, or a file of the project that would steer the scanner
#   3    SKIPPED or INCOMPLETE: nothing was scanned, or no finding but not everything was read. Never a pass.
#   127  the scanner is missing
# shellcheck disable=SC2034 # REPO_ROOT is for the script that sources this

[[ $# -le 1 ]] || die "one argument at most, the output folder: the project is PROJECT_ROOT"
[[ -d "${PROJECT_ROOT:-.}" ]] || die "PROJECT_ROOT is not a folder"
REPO_ROOT="$(CDPATH='' cd -- "${PROJECT_ROOT:-.}" && pwd -P)"
case "${CONFIG_FILE}" in /*) ;; *) CONFIG_FILE="$(CDPATH='' cd -- "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/config.yaml" ;; esac
case "${SCAN_ADVISORY:-}" in
  1 | true | yes | on) SCAN_ADVISORY=1 ;;
  "" | 0 | false | no | off) SCAN_ADVISORY=0 ;;
  *) die "SCAN_ADVISORY must be 1 or 0" ;;
esac

# need_scanner NAME: exit 127 when it is not on PATH.
need_scanner() {
  command -v "$1" >/dev/null 2>&1 || {
    error "$1 is not installed (docs/README.md, The scanner scripts): nothing was scanned"
    exit 127
  }
}

# clean_log: a scanner's own output holds text of the project. Control characters and the sequences that GitHub Actions
# reads as a command become spaces.
clean_log() { LC_ALL=C sed -e 's/[[:cntrl:]]/ /g' -e 's/:::*/ /g' -e 's/###*\[/ /g'; }

# scan_exit STATUS: end the script with the status's exit code.
scan_exit() {
  case "$1" in
    GREEN) exit 0 ;;
    RED)
      [[ "${SCAN_ADVISORY}" != 1 ]] || exit 0
      exit 1
      ;;
    SKIPPED | INCOMPLETE)
      error "$1 is not a pass: exit 3"
      exit 3
      ;;
    *) exit 1 ;;
  esac
}
