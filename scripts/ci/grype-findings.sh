#!/usr/bin/env bash
# grype-findings.sh — print a Grype report as Markdown: the severity counts and the table of the findings
# the gate blocks on, for the job log and the run's Summary page. It is a summary, not a gate: it exits 0
# whatever the findings are; the scan itself (scan-vulnerabilities.sh) decides.
#
# Usage: grype-findings.sh [-h|--help] REPORT CONFIG TITLE
#   REPORT  a Grype JSON report (<id>.image.vuln.grype.json); a missing file prints "no report produced"
#   CONFIG  the Grype config the scan used: fail-on and only-fixed are read from it
#   TITLE   the heading text, e.g. "backend (linux-amd64)"
# Env: PROJECT_ROOT (default: the current folder); relative paths count from it.
# Needs jq and yq. Only the Markdown goes to stdout (the job summary); every message goes to stderr.
# Exit codes: 0 on success or a missing report; 1 for a report that is not a JSON object or is
# without a `matches` array, or a config that cannot be read;
# 2 wrong arguments or a PROJECT_ROOT that is no folder; 127 jq or yq is missing.
set -Eeuo pipefail

own="$(CDPATH='' cd -- "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck source=scripts/lib/common.sh
source "${own}/scripts/lib/common.sh"
trap 'lib_err_trap "grype-findings" "${LINENO}" "${BASH_COMMAND}" "$?"' ERR

case "${1:-}" in
  -h | --help)
    sed -n '2,/^set -/p' "${BASH_SOURCE[0]}" | sed -e '/^set -/d' -e 's/^# \{0,1\}//'; exit 0
    ;;
esac
if (($# != 3)); then
  echo "usage: grype-findings.sh REPORT CONFIG TITLE" >&2
  exit 2
fi
report="$1" config="$2" title="$3"
PROJECT_ROOT="${PROJECT_ROOT:-.}"
if [[ ! -d "${PROJECT_ROOT}" ]]; then
  echo "grype-findings: PROJECT_ROOT is not a folder: ${PROJECT_ROOT}" >&2
  exit 2
fi
export PATH="${own}/.tools/bin:${PATH}"
CDPATH='' cd -- "${PROJECT_ROOT}"

title="$(printf '%s' "${title}" | tr '[:cntrl:]' ' ')" # the job log reads a line starting with :: as a command
echo "### Grype: ${title}"
if [[ ! -f "${report}" ]]; then
  echo "- no report produced"
  exit 0
fi
need_tool jq yq
# An object with a `matches` array: anything else is no Grype report, not an empty one.
if ! jq -e 'type == "object" and (.matches | type == "array")' "${report}" >/dev/null 2>&1; then
  die "grype-findings: ${report} is not a JSON Grype report"
fi

fail_on="$(yq -r '.["fail-on"]' "${config}")" || die "grype-findings: cannot read ${config}"
only_fixed="$(yq -r '.["only-fixed"] // false' "${config}")" || die "grype-findings: cannot read ${config}"
case "${fail_on,,}" in
  negligible | low | medium | high | critical) ;;
  *) die "grype-findings: no valid fail-on in ${config}: '${fail_on}'" ;;
esac

jq -r --arg failon "${fail_on}" --arg onlyfixed "${only_fixed}" '
  def rank: {negligible: 0, low: 1, medium: 2, high: 3, critical: 4}[ascii_downcase] // -1;
  def esc: gsub("[\u0000-\u001f\u007f]"; " ") | gsub("\\|"; "\\|");
  (.matches // []) as $m
  | ($m | map(.vulnerability.severity) | group_by(.) | map({s: .[0], n: length})
      | sort_by(-(.s | rank), .s)) as $counts
  | ($m | map(select((.vulnerability.severity | rank) >= ($failon | rank)
        and ($onlyfixed != "true" or .vulnerability.fix.state == "fixed")))
      | map({r: (.vulnerability.severity | rank), s: .vulnerability.severity, id: .vulnerability.id,
             p: .artifact.name, v: .artifact.version, f: ((.vulnerability.fix.versions // []) | join(", "))})
      | unique | sort_by(-.r, .id, .p)) as $rows
  | ($counts[] | "- \(.s | esc): \(.n)"),
    "- total: \($m | length)",
    "",
    "**Blocking findings** (fail-on: \($failon), only-fixed: \($onlyfixed)): \(if ($rows | length) == 0 then "none" else ($rows | length) end)",
    (if ($rows | length) == 0 then empty else
      "",
      "| Advisory | Severity | Package | Installed | Fixed in |",
      "|---|---|---|---|---|",
      ($rows[] | "| \(.id | esc) | \(.s | esc) | \(.p | esc) | \(.v | esc) | \(.f | esc) |")
    end)
' "${report}"
