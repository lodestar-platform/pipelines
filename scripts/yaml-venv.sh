#!/usr/bin/env bash
# A Python with the hash-pinned PyYAML, for the planner and the final check in a job.
#
# Usage: scripts/yaml-venv.sh DIR   (prints nothing; the Python is DIR/bin/python)
# Python runs isolated (-I): the current folder may be a project's, and no file of it is imported.
set -Eeuo pipefail

own="$(CDPATH='' cd -- "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
(($# == 1)) || {
  echo "usage: yaml-venv.sh DIR" >&2
  exit 2
}
python3 -I -m venv "$1"
"$1/bin/python" -I -m pip install --quiet --require-hashes --no-deps -r "${own}/tools/requirements/pyyaml.txt"
