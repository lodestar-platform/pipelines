# shellcheck shell=bash
# scan-common.sh — sourced by the five scanners beside it, after ../_helpers.sh: the project, the scanner, the log and the
# exit code. Call the scanners through ../run.sh, which checks the project's settings and the scanner's version.
#
# Exit codes of the five:
#   0    GREEN: scanned, nothing found. RED too, when everything was read and the caller sets SCAN_ADVISORY=1.
#        A dry run, --help.
#   1    RED: findings. ERROR: the tool failed, left no readable result or could not reach its database.
#   2    misuse, or a file of the project that would steer the scanner
#   3    SKIPPED or INCOMPLETE: nothing was scanned, or no finding but not everything was read. Never a pass. RED too,
#        when SCAN_ADVISORY=1 and not everything was read.
#   127  the scanner is missing
#
# SCAN_ADVISORY=1 is about findings only: with something not scanned the exit code is 3 all the same. A scan that left
# something out writes a merged SARIF without runs: an upload from it would close the open alerts of what it did not read.
# shellcheck disable=SC2034 # REPO_ROOT is for the script that sources this

# shellcheck source=scripts/lib/chart.sh
source "$(dirname "${BASH_SOURCE[0]}")/../../../scripts/lib/chart.sh"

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
    error "$1 is not installed (docs/scanner-scripts.md, The scanner scripts): nothing was scanned"
    exit 127
  }
}

# clean_log: a scanner's own output holds text of the project. Control characters and the sequences that GitHub Actions
# reads as a command become spaces.
clean_log() { LC_ALL=C sed -e 's/[[:cntrl:]]/ /g' -e 's/:::*/ /g' -e 's/###*\[/ /g'; }

# refuse_chart_links DIR: stop when the chart DIR holds a link that leaves it, or its Chart.yaml is one.
refuse_chart_links() {
  local link
  link="$(chart::link_out "$1")"
  [[ -z "${link}" ]] || die "$(clean_log <<<"${link#"${REPO_ROOT}"/}") is a link out of its chart, or a linked Chart.yaml: Helm would read what it leads to. Put the file in the chart"
}

# vendored_files: a JSON list of {path, reason}, one for each node_modules folder with files that git tracks. No scanner
# reads them. Without a git checkout nothing is tracked.
vendored_files() {
  local at="${REPO_ROOT}"
  until [[ -e "${at}/.git" ]]; do
    [[ "${at}" != / ]] || {
      echo '[]'; return 0
    }
    at="$(dirname "${at}")"
  done
  git -c "safe.directory=${at}" -c core.fsmonitor=false -C "${REPO_ROOT}" ls-files -z | jq -Rsc '
    def clean: gsub("[\u0000-\u001f\u007f-\u009f]"; " ") | gsub("::+"; " ") | gsub("##+\\["; " ");
    def folder: split("/") as $s | ($s | index("node_modules")) as $i | if $i then $s[:$i + 1] | join("/") else empty end;
    split("\u0000") | map({f: ., d: folder}) | group_by(.d) | map(map(.f) | {path: (.[0] | folder | clean),
           reason: "\(length) tracked file(s) in node_modules, which is not scanned: \(.[:3] | join(", ") | clean)"})' || {
    error "git cannot list the project's files"
    return 1
  }
}

# scan_exit STATUS [UNSCANNED]: end the script with the status's exit code. UNSCANNED above 0: something was not read.
scan_exit() {
  case "$1" in
    GREEN) exit 0 ;;
    RED)
      [[ "${SCAN_ADVISORY}" == 1 ]] || exit 1
      ((${2:-0} == 0)) || {
        error "findings, and not everything was scanned: exit 3, also with SCAN_ADVISORY=1"
        exit 3
      }
      exit 0
      ;;
    SKIPPED | INCOMPLETE)
      error "$1 is not a pass: exit 3"
      exit 3
      ;;
    *) exit 1 ;;
  esac
}

# chart_objects DIR: for the rendered files of DIR, named NUL-ended on stdin, one JSON object: file -> its objects, as
# {kind, ns, name, id} (the items of a List are objects); id is Checkov's name of it, "" when it leaves the object out:
# an empty namespace is None, and an object without a name has its labels. A file that yq cannot read has none.
chart_objects() {
  local f
  while IFS= read -r -d '' f; do
    "${YQ_BIN:-yq}" -o=json -I=0 'explode(.)' "$1/${f}" 2>/dev/null | jq -sc --arg f "${f}" '{($f): [.[] | objects
      | if .kind == "List" then (.items // [])[] | objects else . end | select(has("apiVersion") and has("kind"))
      | (.metadata | objects // {}) as $m | {kind, ns: ($m.namespace // "default" | tostring), name: ($m.name // "" | tostring)}
      | .id = ((if ($m | has("namespace")) and $m.namespace == null then "None" else .ns end) as $ns
          | (if .name != "" then .name else [$m.labels | objects | to_entries[] | "\(.key)-\(.value // "None")"] | join(".") end)
          | if . == "" then "" else "\($ns).\(.)" end) | if .id != "" then .id = "\(.kind).\(.id)" else . end]}' 2>/dev/null ||
      jq -nc --arg f "${f}" '{($f): []}'
  done | jq -sc 'add // {}'
}
# chart_dep_lines FILE KEY: for each dependency of the Chart.yaml FILE, "KEY<its folder under charts/> TAB its line".
chart_dep_lines() {
  local name line
  while IFS=$'\t' read -r name line; do [[ -z "${line}" ]] || printf '%s%s\t%s\n' "$2" "${name}" "${line}"; done < <(
    "${YQ_BIN:-yq}" -r '(.dependencies // [])[] | [(.alias // .name), (. | line)] | @tsv' "$1" 2>/dev/null || true
  )
}
