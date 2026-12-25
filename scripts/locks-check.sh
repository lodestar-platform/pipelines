#!/usr/bin/env bash
# Every hashed lock in tools/requirements/ must still resolve: a version that its package's other rows do not allow
# installs in no job here, so nothing else would see it. uv resolves each lock with its hashes into an empty venv for
# the Python its tool runs on. Nothing is installed and no code of a package runs (wheels only). It needs the network.
#
# Usage: scripts/locks-check.sh
# The locks are those of PROJECT_ROOT (default: this repository), with its python row of tools/pins.tsv when it has
# one. No uv configuration file is read.
# Exit codes: 0 every lock resolves; 1 one does not, there is no lock, or no Python pin; 2 misuse; 127 a missing tool.
set -Eeuo pipefail

own="$(CDPATH='' cd -- "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
export PATH="${own}/.tools/bin:${PATH}"
project="$(CDPATH='' cd -- "${PROJECT_ROOT:-${own}}" && pwd)"
# Also installed with the machine's python3 (yaml-venv.sh, the chart gate), so resolved for that too.
ON_PYTHON3="pyyaml.txt yamale.txt yamllint.txt"

(($# == 0)) || {
  echo "usage: locks-check.sh" >&2
  exit 2
}
for tool in uv python3 awk grep mktemp; do
  command -v "${tool}" >/dev/null || {
    echo "locks-check: ${tool} is missing" >&2
    exit 127
  }
done
# As in tools.sh: uv takes no setting from the caller's environment.
for v in $(compgen -e | grep -E '^(UV|PIP)_' || true); do unset "${v}"; done
pinned=""
for pins in "${project}/tools/pins.tsv" "${own}/tools/pins.tsv"; do
  [[ -n "${pinned}" || ! -f "${pins}" ]] || pinned="$(awk '$1 == "python" { print $2; exit }' "${pins}")"
done
[[ -n "${pinned}" ]] || {
  echo "locks-check: no pin for python in tools/pins.tsv" >&2
  exit 1
}
# The row is the project's, and uv would start a path as the interpreter.
[[ "${pinned}" =~ ^3\.[0-9]+(\.[0-9]+)?$ ]] || {
  echo "locks-check: the python row of tools/pins.tsv is no version like 3.13" >&2
  exit 1
}
shopt -s nullglob
locks=("${project}"/tools/requirements/*.txt)
((${#locks[@]} > 0)) || {
  echo "locks-check: no lock in tools/requirements" >&2
  exit 1
}

work="$(mktemp -d)"
trap 'rm -rf "${work}"' EXIT
cd "${work}" # uv reads nothing of the folder it was called in
status=0 count=0
for lock in "${locks[@]}"; do
  # Without a pinned row uv resolves nothing and succeeds.
  grep -Eq '^[A-Za-z0-9][^#]*==' "${lock}" || {
    echo "locks-check: ${lock##*/} has no '==' row" >&2
    status=1
    continue
  }
  versions=("${pinned}")
  if [[ " ${ON_PYTHON3} " == *" ${lock##*/} "* ]]; then
    versions+=("$(python3 -I -c 'import sys; print("%d.%d" % sys.version_info[:2])')")
  fi
  for version in "${versions[@]}"; do
    count=$((count + 1))
    venv="${work}/${count}"
    uv venv --no-config --quiet --python "${version}" "${venv}"
    echo "==> ${lock##*/} on Python ${version}"
    uv pip install --no-config --dry-run --require-hashes --only-binary :all: --python "${venv}/bin/python" -r "${lock}" || {
      echo "locks-check: ${lock##*/} does not resolve on Python ${version}" >&2
      status=1
    }
  done
done
exit "${status}"
