#!/usr/bin/env bash
# The final check. NEEDS holds the JSON of toJSON(needs). It passes only if there is at least one job and every
# result is exactly "success". Exit 0 passed, 1 not passed.
set -Eeuo pipefail
# shellcheck source-path=SCRIPTDIR source=lib/common.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib/common.sh"

# shellcheck disable=SC2016  # a jq program, not shell
filter='if length != 1 or (.[0] | type) != "object" or (.[0] | length) == 0 then error("no jobs") else .[0] end
  | [to_entries[]
    | select((.value | type) != "object" or .value.result != "success")
    | "\(.key)=\(if (.value | type) == "object" then .value.result // "no result" else "unreadable" end)"]
  | join(", ")'
bad="$(jq -rs "${filter}" <<<"${NEEDS:-}" 2>/dev/null)" || die "no job results to read (NEEDS is empty or not the JSON of needs)"
[[ -z "${bad}" ]] || die "jobs did not pass: ${bad}"
echo "All jobs passed."
