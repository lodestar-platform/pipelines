#!/usr/bin/env bash
# render-floor.sh — fail when a render holds fewer resources than a floor (a render that produced
# nothing validates clean, so the schema check alone would pass it).
#
# Reads the rendered YAML on stdin and counts its top-level `kind:` lines, one per document.
# Usage: helm template ... | render-floor.sh MIN [NAME]
# MIN is a whole number from 1, at most four digits, read as decimal (08 is 8). Anything else, and
# more than two arguments, is exit 2 before stdin is read.
# Exit codes: 0 the render holds MIN resources or more; 1 it holds fewer; 2 misuse, or the render could not be read.
set -Eeuo pipefail
# shellcheck source=/dev/null
source "$(dirname "${BASH_SOURCE[0]}")/../lib/common.sh"
trap 'lib_err_trap "render-floor" "${LINENO}" "${BASH_COMMAND}" "$?"' ERR

usage() { echo "usage: render-floor.sh MIN [NAME]"; }

case "${1:-}" in -h | --help)
  usage; exit 0
  ;;
esac
(($# >= 1 && $# <= 2)) || {
  usage >&2; exit 2
}
[[ "$1" =~ ^[0-9]{1,4}$ ]] || {
  echo "render-floor: MIN must be a whole number from 1 to 9999, got '$1'" >&2
  usage >&2; exit 2
}
min=$((10#$1))
((min >= 1)) || {
  echo "render-floor: MIN must be a whole number from 1 to 9999, got '$1'" >&2
  usage >&2; exit 2
}
name="${2:-the render}"
rc=0
count="$(grep -c '^kind:')" || rc=$?
# grep exits 1 for "no line matched" (count is 0 then); 2 or more is a read error, not an empty render.
if ((rc > 1)); then
  echo "render-floor: could not read the render (grep exit ${rc})" >&2
  exit 2
fi
if ((count < min)); then
  echo "render-floor: ${name} has ${count} resources, below the floor of ${min}: the render lost objects (or the floor needs lowering on purpose)" >&2
  exit 1
fi
echo "render-floor: ${name} has ${count} resources (floor ${min})"
