#!/usr/bin/env bash
# release-name.sh — the release name of this run: the variable SERVICE_NAME when it is set (in the workflows: the
# repository variable), else the name in the project's project.yaml. It is printed.
#
# Usage: release-name.sh [-h|--help]
# Env: PROJECT_ROOT (default: the current folder), SERVICE_NAME.
# A name from the file is refused when it is the template's placeholder in an adopted tree (lib_release_from_project).
# The variable is what runs today, so it is refused only when it cannot work: not a DNS label, or longer than
# Helm's 53. Past 41 characters, or starting with a digit, it goes on with a ::warning::.
# Exit codes: 0 done; 2 an argument, a project.yaml that is refused, or a variable that cannot work.
set -Eeuo pipefail
set -o errtrace

own="$(CDPATH='' cd -- "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck source=/dev/null
source "${own}/scripts/lib/common.sh"
trap 'lib_err_trap "release-name" "${LINENO}" "${BASH_COMMAND}" "$?"' ERR

usage() { sed -n '2,/^[^#]/{/^#/s/^# \{0,1\}//p}' "${BASH_SOURCE[0]}"; }
case "${1:-}" in -h | --help)
  usage; exit 0
  ;;
esac
[[ $# -eq 0 ]] || {
  usage >&2; exit 2
}

name="${SERVICE_NAME:-}"
if [[ -n "${name}" ]]; then
  # The value is never printed.
  [[ "${name}" =~ ^[a-z0-9]([-a-z0-9]{0,51}[a-z0-9])?$ ]] || {
    fail "the variable SERVICE_NAME is not a release name: lowercase letters, digits and -, not starting or ending with -, at most 53 characters (Helm's limit)"
    exit 2
  }
  if ((${#name} > 41)); then
    echo "::warning::the variable SERVICE_NAME is longer than 41 characters: <name>-postgresql names a StatefulSet, which may have 52, so a release with the in-cluster database fails" >&2
  fi
  if [[ "${name}" == [0-9]* ]]; then
    echo "::warning::the variable SERVICE_NAME does not start with a letter: a Service named <name>-backend is refused unless fullnameOverride names the objects" >&2
  fi
else
  name="$(lib_release_from_project "${PROJECT_ROOT:-.}/project.yaml")" || exit 2
fi
printf '%s\n' "${name}"
