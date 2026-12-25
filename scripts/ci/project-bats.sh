#!/usr/bin/env bash
# project-bats.sh — run the bats files of the project's test folders with run-bats.sh, one folder after the other.
#
# Usage: project-bats.sh FOLDER...   (from PROJECT_ROOT, default: the current folder; each folder's own *.bats files)
# A folder without a bats file is named; with none at all, a warning says that no test ran (a bats file outside the
# listed folders is refused by the planning job). infra/security/local/tests runs with LIB_TS=0, as its tests expect.
# Exit codes: 0 every test passed or there is none; 2 no argument or a PROJECT_ROOT that is no folder; otherwise the
# status of run-bats.sh.
set -Eeuo pipefail

own="$(CDPATH='' cd -- "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
PROJECT_ROOT="${PROJECT_ROOT:-.}"
if (($# == 0)) || [[ ! -d "${PROJECT_ROOT}" ]]; then
  echo "usage: project-bats.sh FOLDER... (in a PROJECT_ROOT that is a folder)" >&2
  exit 2
fi
CDPATH='' cd -- "${PROJECT_ROOT}"
shopt -s nullglob
ran=0
for folder in "$@"; do
  files=("${folder}"/*.bats)
  if ((${#files[@]} == 0)); then
    echo "project-bats: no bats file in ${folder}"
    continue
  fi
  ran=$((ran + 1))
  if [[ "${folder}" == infra/security/local/tests ]]; then
    LIB_TS=0 bash "${own}/scripts/ci/run-bats.sh" "${folder}"
  else
    bash "${own}/scripts/ci/run-bats.sh" "${folder}"
  fi
done
((ran)) || echo "::warning::project-bats: no bats test ran: no listed folder holds a bats file"
