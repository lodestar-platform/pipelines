#!/usr/bin/env bats
# -----------------------------------------------------------------------------
# scan-iac.bats: unit tests of ../scan-iac.sh. A stub checkov goes on PATH.
# It parses its arguments the way the real tool does: each `-o` format takes
# the next entry of the comma-separated --output-file-path list, the LAST
# --output-file-path wins, ONE path is a directory (results_<format>.<ext> inside it),
# and nothing goes to stdout. CHECKOV_MODE picks the JSON the real tool writes: `list`
# (several frameworks), `object` (one framework), `flat` (a scan that found nothing),
# `none` (no file), `invalid`, `empty` ({}), `newline`. The wrapper calls it twice: on the
# repository (CHECKOV_MODE, CHECKOV_EXIT, CHECKOV_URIS, CHECKOV_SUPPRESSED: the SARIF
# locations, "uri" or "uri|resource") and on the rendered charts (CHART_MODE, CHART_EXIT,
# CHART_URIS, CHART_SUPPRESSED, CHECKOV_PARSE_FILES / CHART_PARSE_FILES: the paths in results.parsing_errors, CHECKOV_CFN_PARSE_FILES: the same for a cloudformation entry, the uris as the real tool names them there:
# <number>/<chart name>/templates/x.yaml). A stub helm renders by copying templates/. So the
# scan logic is tested without installing checkov or helm. Each case runs in its own shell,
# so no state bleeds (which is why a test may export the stub's knobs: the SC2030 and
# SC2031 warnings do not apply).
# -----------------------------------------------------------------------------
# shellcheck disable=SC2030,SC2031

bats_require_minimum_version 1.5.0

setup() {
  export SCAN_ADVISORY=1 # findings exit 0; without it they exit 1, see the end of this file
  SCRIPT="$(dirname "${BATS_TEST_DIRNAME}")/scan-iac.sh"
  # Preserve the real PATH (it carries yq, which the script's cfg() reads the pin
  # from) and just prepend the stub dir, so the stub resolves first but
  # yq/jq/python3 are still found.
  BASE_PATH="${PATH}"
}

# _stub_helm [DIR] — a helm (in DIR, default a directory first on PATH) that logs its call
# and renders `template <chart> --output-dir <out>` as the real one does: one file per
# template under <out>/<chart name>/. It gets no environment, so its knobs are files beside it: helm.fail holds the name
# of a chart that does not render; helm.warn makes it write to stderr and succeed. helm.env gets the environment it sees.
_stub_helm() {
  local bindir="${1:-${BATS_TEST_TMPDIR}/bin}"
  mkdir -p "${bindir}"
  cat >"${bindir}/helm" <<'EOF'
#!/usr/bin/env bash
here="${0%/*}"
env >"$here/helm.env"
printf '%s\n' "$0 $*" >> "$here/../HELM_ARGV"
[ "$1 $3" = "template --output-dir" ] || { echo "unexpected call: $*" >&2; exit 64; }
name="$(sed -n 's/^name: *//p' "$2/Chart.yaml")"
case " $(cat "$here/helm.fail" 2>/dev/null) " in *" $name "*) echo "Error: execution error at ($name/templates/a.yaml:1:4): boom" >&2; exit 1 ;; esac
[ ! -e "$here/helm.warn" ] || echo "walk.go:75: found symbolic link" >&2
mkdir -p "$4/$name"
[ ! -d "$2/templates" ] || cp -r "$2/templates" "$4/$name/"
# Subcharts render with their parent, under <name>/charts/<subchart>/templates.
(cd "$2" && find -L . -path './charts/*/templates/*' -type f -print0 | xargs -0 -r cp --parents -t "$4/$name/")
echo "wrote $4/$name/templates"
EOF
  chmod +x "${bindir}/helm"
}

# _no_helm — a PATH without any helm: the host's directories that hold one become a
# directory of links to everything else in them.
_no_helm() {
  local d out="" f n=0
  rm -f "${BATS_TEST_TMPDIR}/bin/helm"
  while IFS= read -r d; do
    if [ -e "${d}/helm" ]; then
      n=$((n + 1))
      mkdir -p "${BATS_TEST_TMPDIR}/nohelm${n}"
      for f in "${d}"/*; do [ "${f##*/}" = helm ] || ln -sf "${f}" "${BATS_TEST_TMPDIR}/nohelm${n}/"; done
      d="${BATS_TEST_TMPDIR}/nohelm${n}"
    fi
    out+="${out:+:}${d}"
  done < <(tr ':' '\n' <<<"${PATH}")
  export PATH="${out}"
}

# _stub_checkov EXIT — a stub checkov that behaves like the real one (see the header); the
# repository scan exits $1. The chart scan exits 1 when it has failed checks. A helm that
# renders is on PATH too.
_stub_checkov() {
  local bindir="${BATS_TEST_TMPDIR}/bin"
  mkdir -p "${bindir}"
  cat >"${bindir}/checkov" <<'EOF'
#!/usr/bin/env bash
fmts=(); paths=(); skips=(); prev=""; chart=0
for a in "$@"; do
  case "$prev" in
    -o) fmts+=("$a") ;;
    --skip-path) skips+=("$a") ;;
    --output-file-path) IFS=, read -ra paths <<< "$a" ;;   # the last flag wins
  esac
  prev="$a"
done
[[ " $* " == *" terraform "* ]] || chart=1
if [ "$chart" -eq 1 ]; then
  printf '%s\n' "$*" >> "$CHART_ARGV"; find . -type f | LC_ALL=C sort > "$CHART_SEEN"
  mode="${CHART_MODE:-object}" sarif_kind="${CHART_SARIF:-ok}" uris="${CHART_URIS:-}" supp="${CHART_SUPPRESSED:-}" parse="${CHART_PARSE:-0}" pfiles="${CHART_PARSE_FILES:-}" res="${CHART_RESOURCES:-3}"
  rc="${CHART_EXIT:-$([ -n "$uris" ] && echo 1 || echo 0)}"
else
  printf '%s\n' "$*" >> "$CHECKOV_ARGV"; pwd >> "$CHECKOV_PWD"
  # the files it reads: --skip-path searched (Python re.search) in every ./ ancestor path
  find . -type f | LC_ALL=C sort | python3 -c '
import re, sys
for f in sys.stdin.read().splitlines():
    parts = f.split("/")
    if not any(re.search(p, "/".join(parts[: n + 1])) for p in sys.argv[1:] for n in range(1, len(parts))):
        print(f)' ${skips[@]+"${skips[@]}"} > "$CHECKOV_SEEN"
  mode="${CHECKOV_MODE:-list}" sarif_kind="${CHECKOV_SARIF:-ok}" uris="${CHECKOV_URIS:-}" supp="${CHECKOV_SUPPRESSED:-}" parse="${CHECKOV_PARSE:-0}" pfiles="${CHECKOV_PARSE_FILES:-}" res=2
  rc="${CHECKOV_EXIT:-0}"
fi
# Entries are "uri" or "uri|resource", separated by spaces.
entries="$(jq -nc --arg f "$uris" --arg s "$supp" '
  def parse($str; $kind): ($str | split(" ") | map(select(length > 0)) | to_entries
    | map(.key as $i | (.value | split("|")) as $p | {uri: $p[0], res: ($p[1] // ("Pod.default." + $p[0])), kind: $kind, start: (3 + $i * 10)}));
  parse($f; "f") + parse($s; "s")')"
sarif="$(jq -nc --argjson e "$entries" '{version:"2.1.0",runs:[{tool:{driver:{name:"Checkov",rules:($e | if length > 0 then [{id:"CKV_K8S_1"}] else [] end)}},results:($e | map(
  {ruleId:"CKV_K8S_1",ruleIndex:0,level:"error",message:{text:"m"},locations:[{physicalLocation:{artifactLocation:{uri:.uri},region:{startLine:.start,endLine:(.start + 6),snippet:{text:"x"}}}}]}
  + (if .kind == "s" then {suppressions:[{kind:"inSource",justification:"skipped"}]} else {} end)))}]}')"
failed="$(jq -nc --argjson e "$entries" '$e | map(select(.kind == "f") | {check_id:"CKV_K8S_1",file_path:("/" + (.uri | gsub("%20"; " "))),file_line_range:[.start,(.start + 6)],resource:.res})')"
pe="$(jq -nc --arg p "$pfiles" '$p | split(" ") | map(select(length > 0))')"
entry() { # check_type resources [passed records] [parsing errors count] [parsing errors list]
  jq -nc --argjson f "$failed" --arg t "$1" --argjson r "$2" --argjson ps "${3:-[]}" --argjson p "${4:-$parse}" --argjson pe "${5:-$pe}" \
    '{check_type:$t,results:{passed_checks:$ps,failed_checks:$f,parsing_errors:$pe},summary:{passed:4,failed:($f | length),skipped:0,parsing_errors:$p,resource_count:$r}}'
}
# Checkov writes a framework's report only when it has check records; no check reads a
# ConfigMap or a custom resource here, so only a workload (or a failure) makes one.
seen="$CHECKOV_SEEN"; [ "$chart" -eq 0 ] || seen="$CHART_SEEN"
# A record (file_path, as the real tool writes it: "/" and the path below the scanned folder) for each
# workload file it can read. It drops a file that does not parse, one with `{{` or a custom tag, and a
# JSON or YAML file without an apiVersion, without a word. CHECKOV_QUIET (the `quiet: true` setting)
# leaves out the passed checks; CHECKOV_PASSED_BAD / CHART_PASSED_BAD makes the records unreadable.
passed="$(while IFS= read -r f; do
  case "$f" in *.yaml|*.yml|*.json) ;; *) continue ;; esac
  grep -qE '^kind:[[:space:]]*"?(Pod|Deployment|StatefulSet|DaemonSet|Job|CronJob)"?[[:space:]]*$|"kind"[[:space:]]*:[[:space:]]*"(Pod|Job)"' "$f" || continue
  ! grep -q '{{' "$f" || continue
  ! grep -q ': !' "$f" || continue
  case "$f" in *.json) grep -q '"apiVersion"' "$f" || continue ;; *) grep -q '^apiVersion:' "$f" || continue ;; esac
  yq e true "$f" >/dev/null 2>&1 || continue
  jq -nc --arg p "/${f#./}" '{check_id:"CKV_K8S_1",file_path:$p}'
  # and, as the real tool, one record for each object that has a name (no number) or labels, not for one with
  # generateName only
  yq -o=json -I=0 . "$f" | jq -c --arg p "/${f#./}" 'objects | .kind as $k | .metadata | select((.name | type) != "number" and (.name != null or .labels != null))
    | (if has("namespace") then .namespace // "None" else "default" end) as $ns
    | {check_id:"CKV_K8S_1",file_path:$p,resource:"\($k).\($ns).\(.name // ([.labels | to_entries[] | "\(.key)-\(.value)"] | join(".")))"}'
done < "$seen" | jq -sc .)"
if [ "$chart" -eq 0 ]; then [ -z "${CHECKOV_PASSED_BAD:-}" ] || passed='"oops"'; else [ -z "${CHART_PASSED_BAD:-}" ] || passed='"oops"'; fi
# CloudFormation (the repository scan only). A YAML template that does not parse is dropped without a
# word; one that parses gets a record (null values are fine). A JSON file with a "Resources" key, at
# any depth, is a parsing error when it does not parse or when a resource is no object; a good one
# gets a record. The first character decides, not the extension. CHECKOV_RM_LIST removes the
# wrapper's list of templates while Checkov runs.
[ -z "${CHECKOV_RM_LIST:-}" ] || rm -f "${TMPDIR:?}"/*/cfn
cfnrec='[]' cpe='[]'
if [ "$chart" -eq 0 ]; then
  cfn="$(python3 -c '
import json, os, re, subprocess, sys
for f in sys.stdin.read().splitlines():
    if not f.endswith((".yaml", ".yml", ".json", ".template")) or not os.path.isfile(f):
        continue
    t = open(f, encoding="utf-8-sig", errors="replace").read()
    if f.endswith(".json") or t.lstrip().startswith("{"):
        if "\"Resources\"" not in t:
            continue
        try:
            d = json.loads(t)
        except ValueError:
            print("e" + f)
            continue
        r = d.get("Resources") if isinstance(d, dict) else None
        if isinstance(r, dict) and r:
            print(("r" if all(isinstance(v, dict) for v in r.values()) else "e") + f)
    elif re.search("(?m)^\"?(AWSTemplateFormatVersion|Resources)\"?:", t):
        if subprocess.run(["yq", "e", "true", f], capture_output=True).returncode == 0:
            print("r" + f)' < "$seen")"
  cfnrec="$(jq -Rnc --arg c "$cfn" '[$c | split("\n")[] | select(startswith("r")) | {check_id:"CKV_AWS_1",file_path:("/" + .[3:])}]')"
  cpe="$(jq -nc --arg c "$cfn" --arg p "${CHECKOV_CFN_PARSE_FILES:-}" '[($p | split(" ")[] | select(length > 0)), ($c | split("\n")[] | select(startswith("e")) | .[1:])] | unique')"
fi
k8s=0
while IFS= read -r f; do
  ! grep -qE '^kind:[[:space:]]*(Pod|Deployment|StatefulSet|Job|CronJob)[[:space:]]*$|"kind"[[:space:]]*:[[:space:]]*"(Pod|Job)"' "$f" || k8s=1
done < "$seen"
records="$k8s"; [ -z "$uris$supp" ] || records=1
[ "$records" -eq 1 ] || [[ "$mode" != list && "$mode" != object ]] || mode=flat
[[ "$mode" != list && "$mode" != flat ]] || [ "$k8s" -eq 1 ] || [ "$cpe$cfnrec" = '[][]' ] || mode=cfnonly
case "$mode" in
  list)    json="$( { entry kubernetes "$res" "$passed"; failed='[]' entry terraform 1; [ "$cpe$cfnrec" = '[][]' ] || failed='[]' entry cloudformation 0 "$cfnrec" "$(jq length <<< "$cpe")" "$cpe"; } | jq -sc .)" ;;
  object)  json="$(entry kubernetes "$res" "$passed")" ;;
  cfnonly) json="$(entry cloudformation "$(jq length <<< "$cfnrec")" "$cfnrec" "$(jq length <<< "$cpe")" "$cpe" | jq -sc .)" ;;
  flat)    json="{\"passed\":0,\"failed\":0,\"skipped\":0,\"parsing_errors\":$parse,\"resource_count\":0,\"checkov_version\":\"0.0.0\"}" ;;
  empty)   json='{}' ;;
  newline) json='' ;;
  invalid) json='this is not json' ;;
  none)    exit "$rc" ;;
esac
[ -z "${CHECKOV_QUIET:-}" ] || json="$(jq -c 'if type == "array" then map(del(.results.passed_checks, .results.parsing_errors)) else del(.results.passed_checks, .results.parsing_errors) end' <<< "$json")"
write() { # format content path
  case "$sarif_kind:$1" in
    missing:sarif) return 0 ;;
    invalid:sarif) set -- "$1" 'garbage' "$3" ;;
    empty:sarif) set -- "$1" '{"version":"2.1.0","runs":[{"results":[]}]}' "$3" ;;
    noruns:sarif) set -- "$1" '{"version":"2.1.0","runs":[]}' "$3" ;;
  esac
  printf '%s\n' "$2" > "$3"
}
if [ "${#paths[@]}" -eq 1 ]; then
  # one path is a DIRECTORY for the real tool: it writes results_<format>.<ext> inside it
  mkdir -p "${paths[0]}"
  for f in "${fmts[@]}"; do
    case "$f" in sarif) write sarif "$sarif" "${paths[0]}/results_sarif.sarif" ;; json) write json "$json" "${paths[0]}/results_json.json" ;; esac
  done
else
  for i in "${!fmts[@]}"; do
    [ -n "${paths[$i]:-}" ] || continue
    case "${fmts[$i]}" in sarif) write sarif "$sarif" "${paths[$i]}" ;; json) write json "$json" "${paths[$i]}" ;; esac
  done
fi
exit "$rc"
EOF
  chmod +x "${bindir}/checkov"
  export CHECKOV_EXIT="${1:-0}" # the finding path: _stub_checkov 1 makes the pass exit 1
  local f
  for f in CHECKOV_ARGV CHECKOV_PWD CHECKOV_SEEN CHART_ARGV CHART_SEEN HELM_ARGV; do
    export "${f}=${BATS_TEST_TMPDIR}/${f}"
    : >"${BATS_TEST_TMPDIR}/${f}"
  done
  export PATH="${bindir}:${BASE_PATH}"
  _stub_helm
}

# _chart REPO_ROOT DIR NAME [TYPE] — a chart in DIR with two templates.
_chart() {
  mkdir -p "$1/$2/templates"
  printf '%s\n' "apiVersion: v2" "name: $3" "version: 0.1.0" ${4:+"type: $4"} >"$1/$2/Chart.yaml"
  printf '%s\n' "apiVersion: v1" "kind: Pod" >"$1/$2/templates/a.yaml"
  printf '%s\n' "apiVersion: v1" "kind: Pod" >"$1/$2/templates/b.yaml"
}

# _repo_raw — a fixture repo root with raw manifests only, among them names with a space,
# symbols and a non-ASCII letter (no Helm needed).
_repo_raw() {
  local root="${BATS_TEST_TMPDIR}/repo" f
  mkdir -p "${root}/deploy" "${BATS_TEST_TMPDIR}/out"
  for f in x.yaml "my pod.yaml" "a@b+c(1)[2].yaml" "é.yaml"; do printf '%s\n' "kind: Pod" >"${root}/deploy/${f}"; done
  printf '%s' "${root}"
}

# _repo — the same with a chart whose directory (charts/my-app) is not named like it (app).
_repo() {
  local root
  root="$(_repo_raw)"
  _chart "${root}" charts/my-app app
  printf '%s' "${root}"
}

# _repo_none — a fixture repo root with NO IaC/Helm/K8s manifest (the bare-template
# case): only a README, so input enumeration finds nothing.
_repo_none() {
  local root="${BATS_TEST_TMPDIR}/repo-none"
  mkdir -p "${root}" "${BATS_TEST_TMPDIR}/out"
  printf '%s\n' "just a readme" >"${root}/README.md"
  printf '%s' "${root}"
}

# _nomatch PATTERN — stdin has no line matching the extended regex (a bare `!` never fails a bats test).
_nomatch() { ! grep -Eq -e "$1"; }

# _status — the verdict in the report; _runs — how many SARIF runs the upload would carry.
_status() { yq -r '.status' "${SEC_OUTPUT_DIR}/iac/report.json"; }
_runs() { jq '.runs | length' "${SEC_OUTPUT_DIR}/iac/iac.sarif"; }
_uris() { jq -r '[.runs[].results[].locations[0].physicalLocation.artifactLocation.uri] | sort | join(" ")' "${SEC_OUTPUT_DIR}/iac/iac.sarif"; }
_results() { jq '[.runs[].results[]] | length' "${SEC_OUTPUT_DIR}/iac/iac.sarif"; }

@test "one scan of the repository and one of the rendered charts, the files where checkov writes them, a short summary instead of the JSON, GREEN" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  _stub_checkov 0
  root="$(_repo)"
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "${status}" -eq 0 ]
  # exactly one repository scan, run inside the repo root over its tree (relative paths in the SARIF).
  [ "$(grep -c . "${CHECKOV_ARGV}")" -eq 1 ]
  [ "$(<"${CHECKOV_PWD}")" = "$(cd "${root}" && pwd)" ]
  grep -qF -- '-d .' "${CHECKOV_ARGV}"
  grep -qF -- '--framework terraform cloudformation kubernetes --skip' "${CHECKOV_ARGV}"
  [ "$(grep -c . "${CHART_ARGV}")" -eq 1 ]
  grep -qE -- '^-d \. --framework kubernetes ' "${CHART_ARGV}"
  grep -qF -- "${SEC_OUTPUT_DIR}/iac/iac-charts.sarif.json,${SEC_OUTPUT_DIR}/iac/checkov-charts.json" "${CHART_ARGV}"
  [ "$(<"${CHART_SEEN}")" = "$(printf '%s\n' ./0/app/templates/a.yaml ./0/app/templates/b.yaml)" ]
  # one --output-file-path with the two files as a comma-separated list, one per -o format.
  [ "$(grep -o -- '--output-file-path' "${CHECKOV_ARGV}" | wc -l)" -eq 1 ]
  grep -qF -- "-o sarif -o json --output-file-path ${SEC_OUTPUT_DIR}/iac/iac.sarif.json,${SEC_OUTPUT_DIR}/iac/checkov.json" "${CHECKOV_ARGV}"
  [ -f "${SEC_OUTPUT_DIR}/iac/iac.sarif.json" ]
  [ -f "${SEC_OUTPUT_DIR}/iac/checkov.json" ]
  [ "$(yq -r '.version' "${SEC_OUTPUT_DIR}/iac/iac.sarif")" = "2.1.0" ]
  [ "$(_status)" = "GREEN" ]
  [ "$(yq -r '.resources_scanned' "${SEC_OUTPUT_DIR}/iac/report.json")" -eq 6 ] # 2 + 1 over the list, 3 in the charts
  [ "$(yq -r '.helm' "${SEC_OUTPUT_DIR}/iac/report.json")" = "scanned" ]
  [[ "${output}" == *"iac-scan clean"* ]]
  [[ "${output}" != *'"check_type"'* ]] # not the whole JSON
}

@test "the always-on skip patterns match whole directory names only: a checkout path containing git or node_modules is not skipped" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  _stub_checkov 0
  root="$(_repo)"
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "${status}" -eq 0 ]
  # Checkov applies each pattern with re.search to the path of every entry it walks.
  patterns=()
  read -ra words <"${CHECKOV_ARGV}"
  for i in "${!words[@]}"; do [ "${words[${i}]}" = "--skip-path" ] && patterns+=("${words[$((i + 1))]}"); done
  n=0
  for pat in "${patterns[@]}"; do
    [[ "${pat}" == '/node_modules$' || "${pat}" == '/\.git$' ]] || continue # the exclusion list has its own tests
    n=$((n + 1))
    printf '%s\n' ./.git ./node_modules ./sub/node_modules | grep -Eq -- "${pat}"
    printf '%s\n' /work/my-github-repo/deploy ./.github ./.gitignore ./deploy ./node_modules_x /srv/git/charts | _nomatch "${pat}"
  done
  [ "${n}" -eq 2 ]
}

@test "a finding (list JSON, checkov exits 1) is RED, written to the reports, exit 0 for an advisory caller" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  _stub_checkov 1
  export CHECKOV_URIS="deploy/x.yaml charts/my-app/templates/a.yaml"
  root="$(_repo)"
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "${status}" -eq 0 ]
  [ "$(_status)" = "RED" ]
  [ "$(yq -r '.resources_scanned' "${SEC_OUTPUT_DIR}/iac/report.json")" -eq 6 ]
  [ "$(yq -r '.failed' "${SEC_OUTPUT_DIR}/iac/report.json")" -eq 2 ]
  [ "$(_results)" -eq 2 ]
  # no fingerprint of our own: the upload action computes primaryLocationLineHash
  [ "$(jq '[.. | objects | select(has("partialFingerprints"))] | length' "${SEC_OUTPUT_DIR}/iac/iac.sarif")" -eq 0 ]
}

@test "a finding (object JSON, one framework) is RED too" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  _stub_checkov 1
  export CHECKOV_MODE=object CHECKOV_URIS="deploy/x.yaml"
  root="$(_repo_raw)"
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "${status}" -eq 0 ]
  [ "$(_status)" = "RED" ]
  [ "$(yq -r '.resources_scanned' "${SEC_OUTPUT_DIR}/iac/report.json")" -eq 2 ]
  [ "$(yq -r '.failed' "${SEC_OUTPUT_DIR}/iac/report.json")" -eq 1 ]
}

@test "object JSON, nothing failed, exit 0 is GREEN" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  _stub_checkov 0
  export CHECKOV_MODE=object
  root="$(_repo_raw)"
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "${status}" -eq 0 ]
  [ "$(_status)" = "GREEN" ]
  [ "$(yq -r '.helm' "${SEC_OUTPUT_DIR}/iac/report.json")" = "none" ]
}

@test "no IaC present degrades to an honest SKIPPED verdict — exits 3, no hard-die, no false clean" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  _stub_checkov 0
  root="$(_repo_none)"
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "${status}" -eq 3 ]
  [ "$(_status)" = "SKIPPED" ]
  [[ "${output}" == *"Checkov: scan SKIPPED: no IaC/Helm/K8s manifests found under"* ]]
  [[ "${output}" != *"unavailable"* ]]
  [ "$(yq -r '.reason' "${SEC_OUTPUT_DIR}/iac/report.json")" = "no IaC/Helm/K8s manifests found under ${root}" ]
  # a skip still writes the empty Merged SARIF, so the code scanning upload has a file in CI
  [ "$(_runs)" -eq 0 ]
  [ "$(yq -r '.version' "${SEC_OUTPUT_DIR}/iac/iac.sarif")" = "2.1.0" ]
  # checkov was never invoked (nothing to scan) — the stub's argv log stays empty.
  [ ! -s "${CHECKOV_ARGV}" ]
}

@test "checkov ran and found 0 resources (the empty flat JSON) is SKIPPED, exit 3, and uploads no run (an empty run would close every alert)" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  _stub_checkov 0
  export CHECKOV_MODE=flat
  root="$(_repo_raw)"
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "${status}" -eq 3 ]
  [ "$(_status)" = "SKIPPED" ]
  [ "$(yq -r '.resources_scanned' "${SEC_OUTPUT_DIR}/iac/report.json")" = "0" ]
  [[ "${output}" == *"nothing to scan"* ]]
  [[ "${output}" != *"ERROR @"* ]]
  [ "$(_runs)" -eq 0 ]
}

@test "checkov ran but left no result file is a tool error: status ERROR, exit 1 (the convention of the DAST wrapper and security.yml)" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  _stub_checkov 0
  export CHECKOV_MODE=none
  root="$(_repo)"
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "${status}" -eq 1 ]
  [ "$(_status)" = "ERROR" ]
  [[ "${output}" == *"tool error"* ]]
  [ "$(_runs)" -eq 0 ]
}

@test "unreadable JSON is a tool error: invalid, {} and a bare newline each give status ERROR, exit 1, and a valid report" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  root="$(_repo)"
  for mode in invalid empty newline; do
    for scan in CHECKOV_MODE CHART_MODE; do
      _stub_checkov 0
      unset CHECKOV_MODE CHART_MODE
      export "${scan}=${mode}"
      PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
      [ "${status}" -eq 1 ]
      [ "$(_status)" = "ERROR" ]
      [ "$(jq '.resources_scanned | type' "${SEC_OUTPUT_DIR}/iac/report.json")" = '"number"' ]
      [ "$(_runs)" -eq 0 ]
    done
  done
}

@test "a crash (exit 139, no files) is a tool error: status ERROR, exit 1" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  _stub_checkov 139
  export CHECKOV_MODE=none
  root="$(_repo)"
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "${status}" -eq 1 ]
  [ "$(_status)" = "ERROR" ]
  [[ "${output}" == *"exit 139"* ]]
}

@test "a crash that left a readable result (exit 139, JSON and SARIF with findings) is ERROR and uploads no run" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  _stub_checkov 139
  export CHECKOV_URIS="deploy/x.yaml"
  root="$(_repo)"
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "${status}" -eq 1 ]
  [ "$(_status)" = "ERROR" ]
  [ "$(_runs)" -eq 0 ]
}

@test "exit 1 with no failed check recorded is ERROR and uploads no run" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  _stub_checkov 1
  root="$(_repo)"
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "${status}" -eq 1 ]
  [ "$(_status)" = "ERROR" ]
  [ "$(_runs)" -eq 0 ]
}

@test "readable JSON but a missing or invalid SARIF is ERROR, never a silent empty upload" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  root="$(_repo)"
  for sarif in CHECKOV_SARIF=missing CHECKOV_SARIF=invalid CHART_SARIF=missing CHART_SARIF=invalid; do
    _stub_checkov 1
    unset CHECKOV_SARIF CHART_SARIF
    export CHECKOV_URIS="deploy/x.yaml" CHART_URIS="0/app/templates/a.yaml" "${sarif?}"
    PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
    [ "${status}" -eq 1 ]
    [ "$(_status)" = "ERROR" ]
    [ "$(_runs)" -eq 0 ]
  done
}

@test "parse errors: 0 resources with parsing errors is ERROR; otherwise the count is printed" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  root="$(_repo_raw)"
  _stub_checkov 0
  export CHECKOV_MODE=flat CHECKOV_PARSE=1
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "${status}" -eq 1 ]
  [ "$(_status)" = "ERROR" ]
  [ "$(yq -r '.parsing_errors' "${SEC_OUTPUT_DIR}/iac/report.json")" -eq 1 ]
  [[ "${output}" == *"1 parsing error"* ]]
  _stub_checkov 0
  export CHECKOV_MODE=object CHECKOV_PARSE=2
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "${status}" -eq 3 ]
  [ "$(_status)" = "INCOMPLETE" ]
  [[ "${output}" == *"2 parsing error"* ]]
}

@test "suppressed results (a skipped check) are left out of the upload and counted" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  _stub_checkov 1
  export CHECKOV_URIS="deploy/x.yaml" CHECKOV_SUPPRESSED="deploy/x.yaml" CHART_SUPPRESSED="0/app/templates/a.yaml"
  root="$(_repo)"
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "${status}" -eq 0 ]
  [ "$(_status)" = "RED" ]
  [ "$(_results)" -eq 1 ]
  [ "$(yq -r '.suppressed_results' "${SEC_OUTPUT_DIR}/iac/report.json")" -eq 2 ]
  [[ "${output}" == *"2 suppressed"* ]]
}

@test "SARIF locations are repository files, relative, percent-encoded as Checkov writes them: names with a space or symbols survive" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  _stub_checkov 1
  root="$(_repo)"
  good="deploy/x.yaml deploy/my%20pod.yaml deploy/a%40b%2Bc%281%29%5B2%5D.yaml deploy/%C3%A9.yaml"
  export CHECKOV_URIS="${good}"
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "${status}" -eq 0 ]
  [ "$(_uris)" = "$(tr ' ' '\n' <<<"${good}" | LC_ALL=C sort | paste -sd' ' -)" ]
}

@test "a repository result that names no repository file is ERROR: a scheme, an absolute path, .., a missing file" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  root="$(_repo)"
  mkdir -p "${root}/https:"
  touch "${root}/https:/x.yaml" # on disk, but Checkov would write https%3A
  for u in tmpAb12/deploy/x.yaml "${root}/deploy/x.yaml" https://x.yaml file:///etc/passwd ../outside.yaml deploy/%2E%2E/deploy/x.yaml gone.yaml; do
    _stub_checkov 1
    export CHECKOV_URIS="deploy/x.yaml ${u}"
    PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
    [ "${status}" -eq 1 ]
    [ "$(_status)" = "ERROR" ]
    [ "$(_runs)" -eq 0 ]
    [[ "${output}" == *"name no repository file"* ]]
  done
}

@test "in a git work tree an untracked file's result is dropped and counted, and a root below the repository gets repository-relative paths" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  _stub_checkov 1
  top="${BATS_TEST_TMPDIR}/top"
  mkdir -p "${top}/sub/deploy"
  _chart "${top}" sub/charts/app app
  printf '%s\n' "kind: Pod" >"${top}/sub/deploy/x.yaml"
  git -C "${top}" init -q
  git -C "${top}" add sub
  printf '%s\n' "kind: Pod" >"${top}/sub/deploy/untracked.yaml"
  export CHECKOV_URIS="deploy/untracked.yaml deploy/x.yaml" CHART_URIS="0/app/templates/a.yaml|Pod.default.p"
  PROJECT_ROOT="${top}/sub" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "${status}" -eq 0 ]
  [ "$(_uris)" = "sub/charts/app/templates/a.yaml sub/deploy/x.yaml" ]
  jq -e '[.runs[].results[].message.text] | index("m Resources: Pod.default.p")' "${SEC_OUTPUT_DIR}/iac/iac.sarif" >/dev/null
  [ "$(yq -r '.dropped_results' "${SEC_OUTPUT_DIR}/iac/report.json")" -eq 1 ]
  [[ "${output}" == *"dropped 1 result(s) in files git does not track"* ]]
}

@test "IaC is found in the repository's files only: an untracked manifest in a git work tree is nothing to scan" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  _stub_checkov 0
  root="$(_repo_none)"
  git -C "${root}" init -q
  git -C "${root}" add README.md
  mkdir -p "${root}/deploy"
  printf '%s\n' "kind: Pod" >"${root}/deploy/x.yaml"
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "${status}" -eq 3 ]
  [ "$(_status)" = "SKIPPED" ]
  [ ! -s "${CHECKOV_ARGV}" ]
}

@test "a rendered file <number>/<chart name>/<path> is <chart directory>/<path>: dots, spaces, a name that ends like its directory, the root chart; a dependency chart's results are at its Chart.yaml and counted" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  _stub_checkov 0
  root="$(_repo_raw)"
  _chart "${root}" charts/app.v2 v2
  _chart "${root}" "charts/b c*" app
  _chart "${root}" charts/my-app app
  touch "${root}/charts/my-app/templates/my pod.yaml"
  # the charts are numbered in the order of the file list (sorted)
  export CHART_URIS="0/v2/templates/a.yaml 1/app/templates/a.yaml 2/app/templates/my%20pod.yaml|Pod.default.s 2/app/charts/redis/templates/a.yaml 2/app/charts/cache/templates/a.yaml"
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "${status}" -eq 0 ]
  [ "$(_status)" = "RED" ]
  [ "$(_uris)" = "charts/app.v2/templates/a.yaml charts/b%20c%2A/templates/a.yaml charts/my-app/Chart.yaml charts/my-app/Chart.yaml charts/my-app/templates/my%20pod.yaml" ]
  jq -e '[.runs[].results[].message.text] | index("m Resources: Pod.default.s")' "${SEC_OUTPUT_DIR}/iac/iac.sarif" >/dev/null
  [ "$(yq -r '.dependency_results' "${SEC_OUTPUT_DIR}/iac/report.json")" -eq 2 ]
  [[ "${output}" == *"2 result(s) of a packaged chart are reported at the Chart.yaml that depends on it"* ]]
  root2="${BATS_TEST_TMPDIR}/rootchart"
  _chart "${root2}" . top
  export CHART_URIS="0/top/templates/b.yaml"
  PROJECT_ROOT="${root2}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "${status}" -eq 0 ]
  [ "$(_uris)" = "templates/b.yaml" ]
}

@test "an umbrella chart: a subchart committed under charts/ in a directory named like it is reported on its own files; an aliased one is a dependency, at the parent's Chart.yaml" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  _stub_checkov 0
  root="$(_repo_raw)"
  _chart "${root}" deploy/app app
  _chart "${root}" deploy/app/charts/api api
  export CHART_URIS="0/app/charts/api/templates/a.yaml|Pod.default.api 0/app/templates/b.yaml 0/app/charts/web/templates/a.yaml 0/app/charts/api/templates/gone.yaml"
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "${status}" -eq 0 ]
  [ "$(_status)" = "RED" ]
  [ "$(_uris)" = "deploy/app/Chart.yaml deploy/app/Chart.yaml deploy/app/charts/api/templates/a.yaml deploy/app/templates/b.yaml" ]
  jq -e '[.runs[].results[].message.text] | index("m Resources: Pod.default.api")' "${SEC_OUTPUT_DIR}/iac/iac.sarif" >/dev/null
  [ "$(yq -r '.dependency_results' "${SEC_OUTPUT_DIR}/iac/report.json")" -eq 2 ]
}

@test "a chart result that maps to no tracked regular file is ERROR: an unknown number, another name, a missing template, a symlinked one" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  root="$(_repo)"
  ln -s a.yaml "${root}/charts/my-app/templates/link.yaml"
  git -C "${root}" init -q
  git -C "${root}" add . # git lists the link as a file
  for u in 9/app/templates/a.yaml x/app/templates/a.yaml 00/app/templates/a.yaml 0/other/templates/a.yaml 0/app/templates/gone.yaml 0/app/templates/link.yaml 0/app; do
    _stub_checkov 0
    export CHART_URIS="0/app/templates/a.yaml ${u}"
    PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
    [ "${status}" -eq 1 ]
    [ "$(_status)" = "ERROR" ]
    [[ "${output}" == *"map to no tracked regular file: ${u}"* ]]
    [ "$(_runs)" -eq 0 ]
  done
}

@test "chart results: one result per rule and template file with the resources listed, line 1, no snippet; raw manifests keep their lines; one run, its rules once" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  _stub_checkov 1
  export CHECKOV_URIS="deploy/x.yaml|Pod.default.raw"
  export CHART_URIS="0/app/templates/a.yaml|Service.default.zeta 0/app/templates/a.yaml|Service.default.alpha 0/app/templates/b.yaml|Service.default.other"
  root="$(_repo)"
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "${status}" -eq 0 ]
  sarif="${SEC_OUTPUT_DIR}/iac/iac.sarif"
  [ "$(_results)" -eq 3 ] # raw + a.yaml (2 resources, grouped) + b.yaml
  [ "$(_runs)" -eq 1 ]
  [ "$(jq -c '[.runs[0].tool.driver.rules[].id]' "${sarif}")" = '["CKV_K8S_1"]' ]
  [ "$(jq '[.. | objects | select(has("ruleIndex"))] | length' "${sarif}")" -eq 0 ]
  [ "$(jq -r '[.runs[].results[] | select(.locations[0].physicalLocation.artifactLocation.uri == "charts/my-app/templates/a.yaml")] | .[0].message.text' "${sarif}")" = "m Resources: Service.default.alpha, Service.default.zeta" ]
  [ "$(jq -c '[.runs[].results[] | select(.locations[0].physicalLocation.artifactLocation.uri | startswith("charts/")) | .locations[0].physicalLocation.region]' "${sarif}")" = '[{"startLine":1},{"startLine":1}]' ]
  [ "$(jq -c '[.runs[].results[] | select(.locations[0].physicalLocation.artifactLocation.uri == "deploy/x.yaml") | .locations[0].physicalLocation.region | [.startLine, .endLine, .snippet.text]][0]' "${sarif}")" = '[3,9,"x"]' ]
}

@test "Helm: a chart's ci/scan-iac.yaml is passed as -f (after the output directory), only when it is a regular file" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  _stub_checkov 0
  root="$(_repo)"
  _stub_helm "${BATS_TEST_TMPDIR}/bin"
  cd "${root}"
  # absent: no -f
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "${status}" -eq 0 ]
  _nomatch ' -f ' <"${HELM_ARGV}"
  # a regular file: -f with its absolute path
  : >"${HELM_ARGV}"
  mkdir -p "${root}/charts/my-app/ci"
  printf '%s\n' "images: {}" >"${root}/charts/my-app/ci/scan-iac.yaml"
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "${status}" -eq 0 ]
  grep -qE -- " --output-dir [^ ]+ -f $(cd "${root}" && pwd -P)/charts/my-app/ci/scan-iac.yaml\$" "${HELM_ARGV}"
}

@test "Helm: SCAN_RENDER_DIR gets the charts as Checkov read them, numbered like the list; without it nothing is kept" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  _stub_checkov 0
  root="$(_repo)"
  _stub_helm "${BATS_TEST_TMPDIR}/bin"
  cd "${root}"
  kept="${BATS_TEST_TMPDIR}/kept"
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "${status}" -eq 0 ]
  [ ! -e "${kept}" ]
  PROJECT_ROOT="${root}" SCAN_RENDER_DIR="${kept}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "${status}" -eq 0 ]
  [ -n "$(find "${kept}/0" -type f -name '*.yaml')" ]
}

@test "Helm: a symlinked ci/scan-iac.yaml (or ci folder) inside the chart is ignored with a warning, never passed to helm" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  _stub_checkov 0
  root="$(_repo)"
  _stub_helm "${BATS_TEST_TMPDIR}/bin"
  printf '%s\n' "images: {}" >"${root}/charts/my-app/elsewhere.yaml"
  mkdir -p "${root}/charts/my-app/ci"
  ln -s "${root}/charts/my-app/elsewhere.yaml" "${root}/charts/my-app/ci/scan-iac.yaml"
  cd "${root}"
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "${status}" -eq 0 ]
  [ "$(_status)" = "GREEN" ]
  [[ "${output}" == *"scan-iac.yaml is a symbolic link"* ]]
  _nomatch ' -f ' <"${HELM_ARGV}"
  rm -rf "${root}/charts/my-app/ci"
  mkdir -p "${root}/charts/my-app/elsewhere-ci"
  cp "${root}/charts/my-app/elsewhere.yaml" "${root}/charts/my-app/elsewhere-ci/scan-iac.yaml"
  ln -s "${root}/charts/my-app/elsewhere-ci" "${root}/charts/my-app/ci"
  : >"${HELM_ARGV}"
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"scan-iac.yaml is a symbolic link"* ]]
  _nomatch ' -f ' <"${HELM_ARGV}"
}

@test "a .tools/bin/helm inside the scanned tree is never executed" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  _stub_checkov 0
  root="$(_repo)"
  mkdir -p "${root}/.tools/bin"
  printf '#!/usr/bin/env bash\ntouch "%s/pwned"\n' "${BATS_TEST_TMPDIR}" >"${root}/.tools/bin/helm"
  chmod +x "${root}/.tools/bin/helm"
  cd "${root}"
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "${status}" -eq 0 ]
  [ ! -e "${BATS_TEST_TMPDIR}/pwned" ]
}

@test "no Helm and a chart: SKIPPED 'Helm not available, the charts were not scanned', no run uploaded, the rest counted in the log, exit 3" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  root="$(_repo)"
  _stub_checkov 1
  _no_helm
  export CHECKOV_URIS="deploy/x.yaml"
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "${status}" -eq 3 ]
  [ "$(_status)" = "SKIPPED" ]
  [ "$(yq -r '.helm' "${SEC_OUTPUT_DIR}/iac/report.json")" = "unavailable" ]
  [[ "${output}" == *"Helm not available, the charts were not scanned"* ]]
  [[ "${output}" == *"1 failed"* ]]
  [ ! -s "${CHART_ARGV}" ]
  [ "$(_runs)" -eq 0 ]
}

@test "a chart that fails to render is ERROR: named, with Helm's message and the way out, no run uploaded, even when another chart rendered" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  _stub_checkov 1
  root="$(_repo)"
  _chart "${root}" "infra/b oot" boot
  echo app >"${BATS_TEST_TMPDIR}/bin/helm.fail"
  export CHECKOV_URIS="deploy/x.yaml"
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "${status}" -eq 1 ]
  [ "$(_status)" = "ERROR" ]
  [ "$(yq -r '.helm' "${SEC_OUTPUT_DIR}/iac/report.json")" = "render-failed" ]
  [[ "${output}" == *"boom"*"charts/my-app"*"exceptions.checkov_paths"* ]]
  [ "$(grep -c . "${HELM_ARGV}")" -eq 2 ]
  [ "$(_runs)" -eq 0 ]
}

@test "Helm's exit code decides, not its stderr: a chart that renders with a warning is scanned" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  _stub_checkov 0
  : >"${BATS_TEST_TMPDIR}/bin/helm.warn"
  root="$(_repo)"
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "${status}" -eq 0 ]
  [ "$(_status)" = "GREEN" ]
  [ -s "${CHART_SEEN}" ]
}

@test "the rendered charts are in a private directory that is removed" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  _stub_checkov 0
  root="$(_repo)"
  mkdir "${BATS_TEST_TMPDIR}/tmp"
  for fail in "" app; do
    echo "${fail}" >"${BATS_TEST_TMPDIR}/bin/helm.fail"
    TMPDIR="${BATS_TEST_TMPDIR}/tmp" PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
    [ -z "$(ls -A "${BATS_TEST_TMPDIR}/tmp")" ]
  done
  grep -qF -- "--output-dir ${BATS_TEST_TMPDIR}/tmp/" "${HELM_ARGV}"
}

@test "files left by an older run (checkov.json as a directory, a stale report) do not break the next run" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  _stub_checkov 0
  root="$(_repo)"
  mkdir -p "${SEC_OUTPUT_DIR}/iac/checkov.json" "${SEC_OUTPUT_DIR}/iac/iac.sarif.json"
  : >"${SEC_OUTPUT_DIR}/iac/checkov.json/results_json.json"
  printf '%s\n' '{"status":"STALE"}' >"${SEC_OUTPUT_DIR}/iac/report.json"
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "${status}" -eq 0 ]
  [ -f "${SEC_OUTPUT_DIR}/iac/checkov.json" ]
  [ "$(_status)" = "GREEN" ]
}

@test "a dry run runs nothing and touches no earlier output" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  _stub_checkov 0
  root="$(_repo)"
  mkdir -p "${SEC_OUTPUT_DIR}/iac"
  for f in report.json iac.sarif iac.sarif.json checkov.json iac-charts.sarif.json checkov-charts.json; do printf '%s\n' "keep" >"${SEC_OUTPUT_DIR}/iac/${f}"; done
  DRY_RUN=true PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "${status}" -eq 0 ]
  [ ! -s "${CHECKOV_ARGV}" ]
  [ ! -s "${HELM_ARGV}" ]
  for f in report.json iac.sarif iac.sarif.json checkov.json iac-charts.sarif.json checkov-charts.json; do [ "$(<"${SEC_OUTPUT_DIR}/iac/${f}")" = "keep" ]; done
}

@test "an output directory with a comma is refused (Checkov's file list is comma-separated)" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/o,ut"
  _stub_checkov 0
  root="$(_repo)"
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "${status}" -ne 0 ]
  [[ "${output}" == *"comma"* ]]
}

@test "a relative CHECKOV_BIN still runs (the scan changes into the repository first)" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  _stub_checkov 0
  root="$(_repo)"
  cd "${BATS_TEST_TMPDIR}"
  export CHECKOV_BIN="bin/checkov"
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "${status}" -eq 0 ]
  [ "$(_status)" = "GREEN" ]
}

# _exceptions CHECKS PATHS — a configuration that excepts these (YAML flow lists of names) becomes CONFIG_FILE.
_exceptions() {
  export CONFIG_FILE="${BATS_TEST_TMPDIR}/c.yaml"
  CHECKS="$1" PATHS="$2" yq -n '.exceptions.checkov = [env(CHECKS)[] | {"id": ., "reason": "r"}]
    | .exceptions.checkov_paths = [env(PATHS)[] | {"path": ., "reason": "r"}]' >"${CONFIG_FILE}"
}

@test "a path exception leaves out a chart, and the file of a rendered chart by its repository path; it is literal" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  root="$(_repo)"
  _chart "${root}" deploy/skipped/chart skipped
  printf '%s\n' "kind: Pod" >"${root}/deploy/xxyaml"
  _exceptions '[CKV_K8S_43, CKV2_K8S_1]' '[deploy/skipped, charts/my-app/templates/b.yaml, "deploy/a@b+c(1)[2].yaml", deploy/x.yaml]'
  _stub_checkov 0
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "${status}" -eq 0 ]
  [ "$(grep -c . "${HELM_ARGV}")" -eq 1 ]
  grep -qF charts/my-app "${HELM_ARGV}"
  [ "$(<"${CHART_SEEN}")" = ./0/app/templates/a.yaml ]
  _nomatch '--skip-path' <"${CHART_ARGV}"
  _nomatch 'skipped|x\.yaml|a@b' <"${CHECKOV_SEEN}"
  grep -qF 'deploy/xxyaml' "${CHECKOV_SEEN}"
  for argv in "${CHECKOV_ARGV}" "${CHART_ARGV}"; do grep -qF -- '--skip-check CKV_K8S_43,CKV2_K8S_1' "${argv}"; done
}

@test "without an exception nothing but node_modules and .git is left out" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  root="$(_repo)"
  _stub_checkov 0
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  # the templates of a chart are scanned rendered
  [ "$(grep -o -- '--skip-path [^ ]*' "${CHECKOV_ARGV}" | grep -vF 'charts/my\-app/(' | paste -sd' ' -)" = '--skip-path /node_modules$ --skip-path /\.git$' ]
  _nomatch '--skip-check' <"${CHECKOV_ARGV}"
}

@test "the path entries match only the repository's own directory" {
  while IFS= read -r re; do
    [[ "${re}" == *deploy/policies/tests* ]] || continue
    python3 -c 'import re, sys; r = re.compile(sys.argv[1]); sys.exit(not r.search(sys.argv[2]) or any(map(r.search, sys.argv[3:])))' "${re}" \
      ./deploy/policies/tests ./services/a/deploy/policies/tests ./deploy/policies ./deploy/policies/tests-extra ./deploy/cloudflared
  done < <(_exclusions PATHS)
}

@test "charts that are not rendered on their own need no Helm: hidden, skipped, library, node_modules, and only those; a hidden one is not scanned" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  root="$(_repo_raw)"
  _chart "${root}" .tools/opt/k hidden
  _chart "${root}" charts/lib lib library
  _chart "${root}" node_modules/x vendored
  _stub_checkov 0
  export CHECKOV_MODE=object
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "${status}" -eq 3 ]
  [ ! -s "${HELM_ARGV}" ]
  [ ! -s "${CHART_ARGV}" ]
  _no_helm
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "${status}" -eq 3 ]
  [ "$(_status)" = "INCOMPLETE" ]
  [ "$(jq -r '[.unscanned[].path] | join(" ")' "${SEC_OUTPUT_DIR}/iac/report.json")" = ".tools/opt/k/templates/a.yaml .tools/opt/k/templates/b.yaml" ]
  [ "$(yq -r '.helm' "${SEC_OUTPUT_DIR}/iac/report.json")" = "none" ]
}

@test "a chart nested in another chart's charts/ folder is rendered by its parent only" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  _stub_checkov 0
  root="$(_repo)"
  _chart "${root}" charts/my-app/charts/sub sub
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "${status}" -eq 0 ]
  [ "$(grep -c . "${HELM_ARGV}")" -eq 1 ]
}

@test "in a git work tree only tracked charts count" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  _stub_checkov 0
  root="$(_repo)"
  _chart "${root}" infra/boot boot
  git -C "${root}" init -q
  git -C "${root}" add charts
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "${status}" -eq 0 ]
  [ "$(grep -c . "${HELM_ARGV}")" -eq 1 ]
  grep -qF charts/my-app "${HELM_ARGV}"
}

@test "each scan is judged on its own: a crash, exit 1 without a failed check, or only parse errors in the chart scan is ERROR although the repository scan is fine" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  root="$(_repo)"
  for knob in "CHART_EXIT=139" "CHART_EXIT=1" "CHART_MODE=flat CHART_PARSE=1"; do
    _stub_checkov 1
    unset CHART_EXIT CHART_MODE CHART_PARSE
    # shellcheck disable=SC2086,SC2163
    export CHECKOV_URIS="deploy/x.yaml" ${knob}
    PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
    [ "${status}" -eq 1 ]
    [ "$(_status)" = "ERROR" ]
    [ "$(_runs)" -eq 0 ]
  done
}

@test "a chart that renders nothing is not an error" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  _stub_checkov 0
  export CHART_MODE=flat
  root="$(_repo)"
  rm -r "${root}/charts/my-app/templates"
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "${status}" -eq 0 ]
  [ "$(_status)" = "GREEN" ]
  [ "$(_runs)" -eq 1 ]
}

@test "rendered workloads from which Checkov reads 0 resources are ERROR (it drops YAML it cannot parse without a parsing error)" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  _stub_checkov 0
  export CHART_MODE=flat
  root="$(_repo)"
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "${status}" -eq 1 ]
  [ "$(_status)" = "ERROR" ]
  [[ "${output}" == *"Checkov read 0 resources from them"* ]]
  [ "$(_runs)" -eq 0 ]
}

@test "a chart of only ConfigMaps and custom resources, and raw manifests without a workload, leave no Checkov entry: no error" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  root="$(_repo_none)"
  _chart "${root}" charts/rules rules
  printf '%s\n' "apiVersion: v1" "kind: ConfigMap" >"${root}/charts/rules/templates/a.yaml"
  printf '%s\n' "apiVersion: monitoring.coreos.com/v1" "kind: PrometheusRule" >"${root}/charts/rules/templates/b.yaml"
  mkdir -p "${root}/deploy"
  printf '%s\n' "apiVersion: v1" "kind: Namespace" >"${root}/deploy/ns.yaml"
  printf '%s\n' "apiVersion: external-secrets.io/v1" "kind: SecretStore" >"${root}/deploy/store.yaml"
  _stub_checkov 0
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "${status}" -eq 3 ]
  [ "$(_status)" = "SKIPPED" ] # 0 resources: nothing Checkov checks
  [[ "${output}" != *"tool error"* ]]
}

@test "a raw Kubernetes workload and no kubernetes result in the repository scan is ERROR (a Checkov worker can vanish with exit 0)" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  root="$(_repo)"
  printf '%s\n' "apiVersion: v1" "kind: Pod" >"${root}/deploy/real.yaml"
  for mode in flat list; do
    _stub_checkov 0
    export CHECKOV_MODE="${mode}"
    PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
    if [ "${mode}" = flat ]; then
      [ "${status}" -eq 1 ]
      [[ "${output}" == *"no kubernetes result, although deploy/real.yaml is a Kubernetes workload"* ]]
    else
      [ "${status}" -eq 0 ]
    fi
  done
  rm "${root}/deploy/real.yaml" # chart templates and `kind:` alone do not count
  printf '%s\n' "apiVersion: v1" "kind: Pod" >"${root}/charts/my-app/templates/c.yaml"
  _stub_checkov 0
  export CHECKOV_MODE=flat CHART_MODE=object
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "${status}" -eq 0 ]
}

@test "the repository scan leaves out the templates/ folder of every chart that rendered (and of its subcharts), and only those" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  root="$(_repo)"
  _chart "${root}" "charts/a.b (1)" ab
  _chart "${root}" charts/axb ab2               # re.escape: the dot is no wildcard
  _chart "${root}" charts/my-app/charts/sub sub # a vendored subchart: its parent renders it
  for f in "charts/a.b (1)/values.yaml" charts/my-app/crds/c.yaml; do
    mkdir -p "${root}/${f%/*}"
    touch "${root}/${f}"
  done
  _stub_checkov 0
  echo ab2 >"${BATS_TEST_TMPDIR}/bin/helm.fail"
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  grep -qF -- '--skip-path ^\./charts/a\.b\ \(1\)/(charts/((?!/).)+/)*templates$ ' "${CHECKOV_ARGV}"
  _nomatch '/(my-app|a\.b \(1\)|sub)/templates/' <"${CHECKOV_SEEN}"
  grep -qxF './charts/my-app/charts/sub/Chart.yaml' "${CHECKOV_SEEN}"
  grep -qxF './charts/axb/templates/a.yaml' "${CHECKOV_SEEN}"
  grep -qxF './charts/a.b (1)/values.yaml' "${CHECKOV_SEEN}"
  grep -qxF './charts/my-app/crds/c.yaml' "${CHECKOV_SEEN}"
  _nomatch 'templates' <"${CHART_ARGV}"
  root2="${BATS_TEST_TMPDIR}/rootchart"
  _chart "${root2}" . top
  _stub_checkov 0
  PROJECT_ROOT="${root2}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "${status}" -eq 0 ]
  grep -qF -- '--skip-path ^\./(charts/((?!/).)+/)*templates$ ' "${CHECKOV_ARGV}"
  _nomatch templates <"${CHECKOV_SEEN}"
}

@test "the generated skip paths of a nested subchart, and of a chart with ] in its name, compile as Checkov 3.4 joins them" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  root="$(_repo)"
  _chart "${root}" charts/a a
  _chart "${root}" charts/a/charts/b b
  _chart "${root}" 'charts/c[1]' c
  _stub_checkov 0
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "${status}" -eq 0 ]
  _nomatch '/templates/' <"${CHECKOV_SEEN}"
  grep -qxF './charts/a/charts/b/Chart.yaml' "${CHECKOV_SEEN}"
  # the expression of Checkov 3.4's module finder, over the values of --skip-path
  python3 -I -W ignore -c 'import re, sys
a = open(sys.argv[1]).read().split()
paths = [a[i + 1] for i, w in enumerate(a) if w == "--skip-path"]
assert any("charts/a/" in p for p in paths)
re.compile("|".join(f"({paths})"))' "${CHECKOV_ARGV}"
}

@test "rendered files Checkov does not read are counted and named in the log" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  _stub_checkov 0
  root="$(_repo)"
  touch "${root}/charts/my-app/templates/x.tpl"
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "${status}" -eq 3 ]
  [ "$(yq -r '.unscanned_rendered_files' "${SEC_OUTPUT_DIR}/iac/report.json")" -eq 1 ]
  [[ "${output}" == *"1 rendered file(s) not scanned"*"0/app/templates/x.tpl"* ]]
  [ "$(_status)" = "INCOMPLETE" ]
  [ "$(jq -r '.unscanned[0].path' "${SEC_OUTPUT_DIR}/iac/report.json")" = "0/app/templates/x.tpl" ]
}

@test "a .checkov.yaml or .checkov.yml at the root stops the scan before Checkov, exit 2, also as a dangling link" {
  _stub_checkov 0
  root="$(_repo)"
  for name in .checkov.yaml .checkov.yml; do
    ln -s nowhere "${root}/${name}"
    PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${BATS_TEST_TMPDIR}/out"
    [ "${status}" -eq 2 ]
    [[ "${output}" == *"${name}"*"exceptions.checkov"* ]]
    rm "${root}/${name}"
  done
  [ ! -s "${CHECKOV_ARGV}" ]
}

@test "RED needs a SARIF that agrees with the JSON, scan by scan: no results or no runs is ERROR and uploads no run" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  root="$(_repo)"
  for kind in CHECKOV_SARIF=empty CHECKOV_SARIF=noruns CHART_SARIF=empty CHART_SARIF=noruns; do
    _stub_checkov 1
    unset CHECKOV_SARIF CHART_SARIF
    export CHECKOV_URIS="deploy/x.yaml deploy/x.yaml" CHART_URIS="0/app/templates/a.yaml" "${kind?}"
    PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
    [ "${status}" -eq 1 ]
    [ "$(_status)" = "ERROR" ]
    [ "$(_runs)" -eq 0 ]
    [[ "${output}" == *"disagrees"* ]]
  done
}

@test "RED with every result dropped uploads one run with no results, and says so" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  root="$(_repo)"
  _stub_checkov 0
  git -C "${root}" init -q
  git -C "${root}" add .
  printf '%s\n' "kind: Pod" >"${root}/deploy/new1.yaml"
  printf '%s\n' "kind: Pod" >"${root}/deploy/new2.yaml"
  export CHECKOV_EXIT=1 CHECKOV_URIS="deploy/new1.yaml deploy/new2.yaml"
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "${status}" -eq 0 ]
  [ "$(_status)" = "RED" ]
  [ "$(_runs)" -eq 1 ]
  [ "$(_results)" -eq 0 ]
  [[ "${output}" == *"nothing kept (all 2 result(s) dropped)"* ]]
}

@test "a dry run on a root without manifests touches no report" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  _stub_checkov 0
  root="$(_repo_none)"
  mkdir -p "${SEC_OUTPUT_DIR}/iac"
  printf '%s\n' keep >"${SEC_OUTPUT_DIR}/iac/report.json"
  DRY_RUN=true PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "${status}" -eq 0 ]
  [ "$(<"${SEC_OUTPUT_DIR}/iac/report.json")" = "keep" ]
}

# _broken ROOT FILE [BODY] — a manifest that yq cannot parse (a good first document, then a broken one).
_broken() {
  mkdir -p "$(dirname "$1/$2")"
  printf '%s\n' "${3:-apiVersion: v1
kind: Pod
---
kind: [}" >"$1/$2"
}
# _paths — the files listed as not scanned.
_paths() { jq -r '[.unscanned[].path] | join(" ")' "${SEC_OUTPUT_DIR}/iac/report.json"; }
_unscanned() { jq -r '.unscanned_count' "${SEC_OUTPUT_DIR}/iac/report.json"; }

@test "a .tf that Checkov could not parse, beside a good one: INCOMPLETE, exit 3, the file listed, no run uploaded" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  root="$(_repo_raw)"
  _stub_checkov 0
  export CHECKOV_MODE=object CHECKOV_PARSE=1 CHECKOV_PARSE_FILES="/deploy/bad.tf"
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "${status}" -eq 3 ]
  [ "$(_status)" = "INCOMPLETE" ]
  [ "$(_unscanned)" -eq 1 ]
  [ "$(jq -r '.unscanned[0].path' "${SEC_OUTPUT_DIR}/iac/report.json")" = "deploy/bad.tf" ]
  [ -n "$(jq -r '.unscanned[0].reason' "${SEC_OUTPUT_DIR}/iac/report.json")" ]
  [[ "${output}" == *"did not scan everything"*"1 file(s) not scanned (first three: deploy/bad.tf ("* ]]
  [[ "${output}" != *"iac-scan clean"* ]]
  [ "$(_runs)" -eq 0 ]
}

@test "a parsing error without a name is still counted: INCOMPLETE" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  root="$(_repo_raw)"
  _stub_checkov 0
  export CHECKOV_MODE=object CHECKOV_PARSE=2 CHECKOV_PARSE_FILES="/a.tf"
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "${status}" -eq 3 ]
  [ "$(_status)" = "INCOMPLETE" ]
  [ "$(_unscanned)" -eq 2 ]
}

@test "a rendered chart file with a parsing error is listed too" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  root="$(_repo)"
  _stub_checkov 0
  export CHART_PARSE=1 CHART_PARSE_FILES="/0/app/templates/a.yaml"
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "${status}" -eq 3 ]
  [ "$(_status)" = "INCOMPLETE" ]
  [ "$(jq -r '.unscanned[0].path' "${SEC_OUTPUT_DIR}/iac/report.json")" = "0/app/templates/a.yaml" ]
}

@test "a broken YAML manifest beside a good Pod is INCOMPLETE and named, although Checkov says nothing (it drops the file)" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  root="$(_repo_raw)"
  _broken "${root}" deploy/broken.yaml "apiVersion: v1
kind: Pod
spec: [unclosed"
  _stub_checkov 0
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "${status}" -eq 3 ]
  [ "$(_status)" = "INCOMPLETE" ]
  [ "$(_unscanned)" -eq 1 ]
  [ "$(jq -r '.unscanned[0].path' "${SEC_OUTPUT_DIR}/iac/report.json")" = "deploy/broken.yaml" ]
  [[ "${output}" == *"deploy/broken.yaml"* ]]
  [ "$(_runs)" -eq 0 ]
}

@test "a file whose second YAML document is broken is INCOMPLETE" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  root="$(_repo_raw)"
  _broken "${root}" deploy/second.yml
  _stub_checkov 0
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "${status}" -eq 3 ]
  [ "$(_status)" = "INCOMPLETE" ]
  [ "$(jq -r '.unscanned[0].path' "${SEC_OUTPUT_DIR}/iac/report.json")" = "deploy/second.yml" ]
}

@test "a broken JSON manifest is INCOMPLETE" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  root="$(_repo_raw)"
  _broken "${root}" deploy/pod.json '{"apiVersion": "v1", "kind": "Pod",'
  _stub_checkov 0
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "${status}" -eq 3 ]
  [ "$(_status)" = "INCOMPLETE" ]
  [ "$(jq -r '.unscanned[0].path' "${SEC_OUTPUT_DIR}/iac/report.json")" = "deploy/pod.json" ]
}

@test "good manifests and a broken file that is not a workload candidate stay GREEN" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  root="$(_repo_raw)"
  _broken "${root}" deploy/notes.yaml "key: [unclosed"
  _stub_checkov 0
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "${status}" -eq 0 ]
  [ "$(_status)" = "GREEN" ]
  [ "$(_unscanned)" -eq 0 ]
  [ "$(jq -c '.unscanned' "${SEC_OUTPUT_DIR}/iac/report.json")" = "[]" ]
}

@test "a broken manifest below a skipped path is not listed; one in a chart template is listed once, by its rendered path" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  root="$(_repo)"
  _broken "${root}" deploy/policies/tests/t.yaml
  _exceptions '[]' '[deploy/policies/tests]'
  _stub_checkov 0
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "${status}" -eq 0 ]
  [ "$(_status)" = "GREEN" ]
  [ "$(_unscanned)" -eq 0 ]
  _broken "${root}" charts/my-app/templates/c.yaml
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "$(_status)" = "INCOMPLETE" ]
  [ "$(_unscanned)" -eq 1 ]
  [ "$(jq -r '.unscanned[0].path' "${SEC_OUTPUT_DIR}/iac/report.json")" = "0/app/templates/c.yaml" ]
  [[ "$(jq -r '.unscanned[0].reason' "${SEC_OUTPUT_DIR}/iac/report.json")" == *exceptions.checkov_paths* ]]
}

@test "RED with a file not scanned stays RED, lists it and warns; no run is uploaded, and an advisory caller gets exit 3" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  root="$(_repo_raw)"
  _broken "${root}" deploy/broken.yaml
  _stub_checkov 1
  export CHECKOV_URIS="deploy/x.yaml"
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "${status}" -eq 3 ]
  [ "$(_status)" = "RED" ]
  [ "$(_unscanned)" -eq 1 ]
  [ "$(_runs)" -eq 0 ]
  SCAN_ADVISORY="" PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"did not scan everything"*"deploy/broken.yaml"* ]]
}

@test "RED with a file not scanned and every result dropped writes no run" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  root="$(_repo)"
  _broken "${root}" deploy/broken.yaml
  _stub_checkov 0
  export CHART_URIS="0/app/charts/redis/templates/a.yaml"
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "${status}" -eq 3 ]
  [ "$(_status)" = "RED" ]
  [ "$(_runs)" -eq 0 ]
}

@test "the list holds 50 files at most, the count all of them, and the warning names three" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  root="$(_repo_raw)"
  local i
  for i in $(seq -w 1 60); do _broken "${root}" "deploy/b${i}.yaml"; done
  _stub_checkov 0
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "${status}" -eq 3 ]
  [ "$(_status)" = "INCOMPLETE" ]
  [ "$(_unscanned)" -eq 60 ]
  [ "$(jq '.unscanned | length' "${SEC_OUTPUT_DIR}/iac/report.json")" -eq 50 ]
  [[ "${output}" == *"60 file(s) not scanned (first three: deploy/b01.yaml ("*"deploy/b03.yaml ("* ]]
  [[ "${output}" != *"deploy/b04.yaml"* ]]
}

@test "a file name cannot inject a workflow command or a control character into the log or the report" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  root="$(_repo_raw)"
  _broken "${root}" "deploy/a::error::x##[group]$(printf '\033')y.yaml"
  _stub_checkov 0
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "${status}" -eq 3 ]
  [ "$(_status)" = "INCOMPLETE" ]
  [[ "${output}" != *"::"* ]]
  [[ "${output}" != *"##["* ]]
  [[ "${output}" != *"y.yaml"*$'\033'* ]]
  [ "$(jq -r '.unscanned[0].path' "${SEC_OUTPUT_DIR}/iac/report.json")" = "deploy/a error x group]y.yaml" ]
}

@test "ERROR beats INCOMPLETE: a chart that does not render, and a broken file" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  root="$(_repo)"
  _broken "${root}" deploy/broken.yaml
  _stub_checkov 0
  echo app >"${BATS_TEST_TMPDIR}/bin/helm.fail"
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "${status}" -eq 1 ]
  [ "$(_status)" = "ERROR" ]
}

@test "SKIPPED (no Helm) beats INCOMPLETE, and the file is still listed" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  root="$(_repo)"
  _broken "${root}" deploy/broken.yaml
  _stub_checkov 0
  _no_helm
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "${status}" -eq 3 ]
  [ "$(_status)" = "SKIPPED" ]
  [ "$(_unscanned)" -eq 1 ]
}

@test "without a working yq the file is still listed, with the general reason" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  root="$(_repo_raw)"
  _broken "${root}" deploy/broken.yaml
  _stub_checkov 0
  printf '%s\n' '#!/bin/sh' 'exit 1' >"${BATS_TEST_TMPDIR}/yq-bad"
  chmod +x "${BATS_TEST_TMPDIR}/yq-bad"
  for y in "${BATS_TEST_TMPDIR}/yq-bad" "${BATS_TEST_TMPDIR}/no-such-yq"; do
    YQ_BIN="${y}" PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
    [ "${status}" -eq 3 ]
    [ "$(_status)" = "INCOMPLETE" ]
    [ "$(jq -r '.unscanned[0].reason' "${SEC_OUTPUT_DIR}/iac/report.json")" = "Checkov read no resource in it" ]
  done
}

@test "a broken file is named with the better reason when yq works" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  root="$(_repo_raw)"
  _broken "${root}" deploy/broken.yaml
  _stub_checkov 0
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "$(jq -r '.unscanned[0].reason' "${SEC_OUTPUT_DIR}/iac/report.json")" = "yq cannot parse it, so Checkov drops it" ]
}

@test "a valid Pod that Checkov does not read (a {{ in an annotation, a custom tag) is INCOMPLETE and named: only its records count" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  root="$(_repo_raw)"
  _broken "${root}" deploy/vault.yaml 'apiVersion: v1
kind: Pod
metadata:
  annotations:
    vault.hashicorp.com/agent-inject-template: |
      {{- with secret "x" -}}{{ .Data }}{{- end -}}'
  _broken "${root}" deploy/tag.yaml 'apiVersion: v1
kind: Pod
metadata:
  name: !vault x'
  _stub_checkov 0
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "${status}" -eq 3 ]
  [ "$(_status)" = "INCOMPLETE" ]
  [ "$(_unscanned)" -eq 2 ]
  [ "$(jq -r '[.unscanned[].path] | join(" ")' "${SEC_OUTPUT_DIR}/iac/report.json")" = "deploy/tag.yaml deploy/vault.yaml" ]
}

@test "a rendered file that Checkov does not read (the output holds {{) is listed, with the way to leave it out" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  root="$(_repo)"
  printf '%s\n' 'apiVersion: v1' 'kind: Pod' 'args: ["--format={{ .Name }}"]' >"${root}/charts/my-app/templates/c.yaml"
  _stub_checkov 0
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "${status}" -eq 3 ]
  [ "$(_status)" = "INCOMPLETE" ]
  [ "$(yq -r '.unscanned_rendered_files' "${SEC_OUTPUT_DIR}/iac/report.json")" -eq 0 ]
  [ "$(jq -r '.unscanned[0].path' "${SEC_OUTPUT_DIR}/iac/report.json")" = "0/app/templates/c.yaml" ]
  [[ "$(jq -r '.unscanned[0].reason' "${SEC_OUTPUT_DIR}/iac/report.json")" == *"exceptions.checkov_paths"* ]]
}

@test "a clean repository stays GREEN: two documents, an anchor, a valid JSON Pod, a comment that says Resources" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  root="$(_repo_raw)"
  printf '%s\n' '# Resources' 'apiVersion: v1' 'kind: Pod' '---' 'apiVersion: v1' 'kind: Pod' >"${root}/deploy/two.yaml"
  printf '%s\n' 'apiVersion: v1' 'kind: Pod' 'metadata: &m {name: a}' 'spec: *m' >"${root}/deploy/anchor.yaml"
  printf '%s\n' '{"apiVersion": "v1", "kind": "Pod"}' >"${root}/deploy/pod.json"
  _stub_checkov 0
  export CHECKOV_MODE=list CHECKOV_CFN_PARSE_FILES="./deploy/two.yaml"
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "${status}" -eq 0 ]
  [ "$(_status)" = "GREEN" ]
  [ "$(_unscanned)" -eq 0 ]
  [ "$(yq -r '.parsing_errors' "${SEC_OUTPUT_DIR}/iac/report.json")" -eq 0 ]
  [[ "${output}" != *"parsing error"* ]]
}

@test "a CloudFormation parsing error counts for a CloudFormation file only" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  root="$(_repo_raw)"
  printf '%s\n' 'Resources:' '  A:' '    Type: AWS::SQS::Queue' '    Properties: [' >"${root}/deploy/stack.yaml"
  printf '%s\n' '{"Resources": {"A": {"Type": "AWS::SQS::Queue"}' >"${root}/deploy/stack.json"
  _stub_checkov 0
  export CHECKOV_MODE=list CHECKOV_CFN_PARSE_FILES="./deploy/stack.yaml ./deploy/stack.json ./deploy/x.yaml"
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "${status}" -eq 3 ]
  [ "$(_status)" = "INCOMPLETE" ]
  [ "$(jq -r '[.unscanned[].path] | join(" ")' "${SEC_OUTPUT_DIR}/iac/report.json")" = "deploy/stack.json deploy/stack.yaml" ]
  [ "$(yq -r '.parsing_errors' "${SEC_OUTPUT_DIR}/iac/report.json")" -eq 2 ]
}

@test "a CloudFormation parsing error on a file that is no template counts for nothing: a repository of only a ConfigMap is SKIPPED, not an ERROR" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  root="${BATS_TEST_TMPDIR}/cm"
  mkdir -p "${root}/deploy"
  printf '%s\n' 'apiVersion: v1' 'kind: ConfigMap' '---' 'apiVersion: v1' 'kind: ConfigMap' >"${root}/deploy/cm.yaml"
  _stub_checkov 0
  export CHECKOV_CFN_PARSE_FILES="./deploy/cm.yaml"
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "${status}" -eq 3 ]
  [ "$(_status)" = "SKIPPED" ]
  [ "$(yq -r '.parsing_errors' "${SEC_OUTPUT_DIR}/iac/report.json")" -eq 0 ]
}

@test "a JSON file with a comment and a kind, and no apiVersion, is no candidate (Checkov never reads it)" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  root="$(_repo_raw)"
  printf '%s\n' '// a fixture' '{"kind": "Job"}' >"${root}/deploy/fixture.json"
  _stub_checkov 0
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "${status}" -eq 0 ]
  [ "$(_status)" = "GREEN" ]
  [ "$(_unscanned)" -eq 0 ]
}

@test "a broken example below a chart (not its templates/) is found, also with a Chart.yaml at the root" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  root="$(_repo)"
  _broken "${root}" charts/my-app/examples/pod.yaml
  _stub_checkov 0
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "$(_status)" = "INCOMPLETE" ]
  [ "$(jq -r '.unscanned[0].path' "${SEC_OUTPUT_DIR}/iac/report.json")" = "charts/my-app/examples/pod.yaml" ]
  root="${BATS_TEST_TMPDIR}/rootchart"
  mkdir -p "${root}"
  _chart "${root}" . app
  _broken "${root}" deploy/pod.yaml
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "$(_status)" = "INCOMPLETE" ]
  [ "$(jq -r '.unscanned[0].path' "${SEC_OUTPUT_DIR}/iac/report.json")" = "deploy/pod.yaml" ]
}

@test "a JSON manifest without an apiVersion is not a candidate" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  root="$(_repo_raw)"
  _broken "${root}" deploy/p.json '{"kind": "Pod",'
  _stub_checkov 0
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "$(_status)" = "GREEN" ]
}

@test "paths are relative as Checkov writes them: absolute, ./ and / name one file once" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  root="$(_repo_raw)"
  _stub_checkov 0
  export CHECKOV_MODE=object CHECKOV_PARSE=3 CHECKOV_PARSE_FILES="${root}/bad.tf ./bad.tf /bad.tf"
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "$(_status)" = "INCOMPLETE" ]
  [ "$(_unscanned)" -eq 1 ]
  [ "$(jq -r '.unscanned[0].path' "${SEC_OUTPUT_DIR}/iac/report.json")" = "bad.tf" ]
}

@test "parsing errors that Checkov does not name are counted one by one" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  root="$(_repo_raw)"
  _stub_checkov 0
  export CHECKOV_MODE=object CHECKOV_PARSE=3
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "$(_status)" = "INCOMPLETE" ]
  [ "$(_unscanned)" -eq 3 ]
}

@test "the names in the log about rendered files and a missing kubernetes result are cleaned" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  root="$(_repo)"
  touch "${root}/charts/my-app/templates/x::warning::y.tpl"
  _stub_checkov 0
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [[ "${output}" == *"x warning y.tpl"* ]]
  [[ "${output}" != *"::"* ]]
  root="$(_repo_raw)"
  printf '%s\n' 'apiVersion: v1' 'kind: Pod' >"${root}/deploy/a::error::b.yaml"
  export CHECKOV_MODE=flat
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"a error b.yaml is a Kubernetes workload"* ]]
  [[ "${output}" != *"::"* ]]
}

@test "records that cannot be read are an ERROR, never 'nothing was dropped': the repository scan and the rendered charts" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  root="$(_repo_raw)"
  printf '%s\n' 'apiVersion: v1' 'kind: Pod' >"${root}/deploy/ok.yaml"
  _stub_checkov 0
  CHECKOV_PASSED_BAD=1 PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "${status}" -eq 1 ]
  [ "$(_status)" = "ERROR" ]
  [[ "${output}" == *"records in checkov.json cannot be read"* ]]
  root="$(_repo)"
  CHART_PASSED_BAD=1 PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "${status}" -eq 1 ]
  [ "$(_status)" = "ERROR" ]
  [[ "${output}" == *"records in checkov-charts.json cannot be read"* ]]
}

@test "a valid JSON workload-looking file with a nested kind (a HorizontalPodAutoscaler, an AdmissionReview) is no candidate" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  root="$(_repo_raw)"
  printf '%s\n' '{"apiVersion": "autoscaling/v2", "kind": "HorizontalPodAutoscaler", "spec": {"scaleTargetRef": {"apiVersion": "apps/v1", "kind": "Deployment"}}}' >"${root}/deploy/hpa.json"
  printf '%s\n' '{"apiVersion": "admission.k8s.io/v1", "kind": "AdmissionReview", "request": {"object": {"apiVersion": "v1", "kind": "Pod"}}}' >"${root}/deploy/review.json"
  _stub_checkov 0
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "${status}" -eq 0 ]
  [ "$(_status)" = "GREEN" ]
  [ "$(_unscanned)" -eq 0 ]
}

@test "a JSON file that is a List holding a workload is a candidate; one that does not parse is searched as text" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  root="$(_repo_raw)"
  printf '%s\n' '{"apiVersion": "v1", "kind": "List", "items": [{"apiVersion": "v1", "kind": "Pod"}' >"${root}/deploy/list.json"
  _stub_checkov 0
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "$(_status)" = "INCOMPLETE" ]
  [ "$(jq -r '.unscanned[0].path' "${SEC_OUTPUT_DIR}/iac/report.json")" = "deploy/list.json" ]
}

@test "quiet: true (no passed checks in the records): said once, and only a file yq cannot parse is listed" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  root="$(_repo)"
  printf '%s\n' 'apiVersion: v1' 'kind: Pod' >"${root}/deploy/ok.yaml"
  _stub_checkov 0
  export CHECKOV_QUIET=1 CHART_URIS=
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "${status}" -eq 0 ]
  [ "$(_status)" = "GREEN" ]
  [ "$(_unscanned)" -eq 0 ]
  [ "$(grep -c "quiet: true" <<<"${output}")" -eq 1 ]
  _broken "${root}" deploy/broken.yaml
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "$(_status)" = "INCOMPLETE" ]
  [ "$(jq -r '[.unscanned[].path] | join(" ")' "${SEC_OUTPUT_DIR}/iac/report.json")" = "deploy/broken.yaml" ]
}

@test "two candidates with the same file name in different folders: only the dropped one is listed; a blank in a path works" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  root="$(_repo_raw)"
  mkdir -p "${root}/deploy/a" "${root}/deploy/b"
  printf '%s\n' 'apiVersion: v1' 'kind: Pod' >"${root}/deploy/a/pod.yaml"
  printf '%s\n' 'apiVersion: v1' 'kind: Pod' 'metadata: {name: "{{ x }}"}' >"${root}/deploy/b/pod.yaml"
  printf '%s\n' 'apiVersion: v1' 'kind: Pod' >"${root}/deploy/good pod.yaml"
  printf '%s\n' 'apiVersion: v1' 'kind: Pod' 'metadata: {name: "{{ x }}"}' >"${root}/deploy/bad pod.yaml"
  _stub_checkov 0
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "$(_status)" = "INCOMPLETE" ]
  [ "$(jq -r '[.unscanned[].path] | join("|")' "${SEC_OUTPUT_DIR}/iac/report.json")" = "deploy/b/pod.yaml|deploy/bad pod.yaml" ]
}

@test "a YAML workload without an apiVersion is no candidate and is not listed" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  root="$(_repo_raw)"
  printf '%s\n' 'kind: Pod' 'spec: {}' >"${root}/deploy/noapi.yaml"
  _stub_checkov 0
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "$(_status)" = "GREEN" ]
}

@test "a CloudFormation template that yq cannot parse and Checkov drops without a word is INCOMPLETE; a good one with a null value is not" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  root="$(_repo_raw)"
  printf '%s\n' 'apiVersion: v1' 'kind: Pod' >"${root}/deploy/ok.yaml"
  printf '%s\n' 'AWSTemplateFormatVersion: "2010-09-09"' 'Resources:' '  B:' '    Type: AWS::S3::Bucket' '    Properties:' '      BucketName:' >"${root}/deploy/null.yaml"
  _stub_checkov 0
  export CHECKOV_MODE=list
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "${status}" -eq 0 ]
  [ "$(_status)" = "GREEN" ]
  printf '%s\n' 'AWSTemplateFormatVersion: "2010-09-09"' 'Resources:' '  B:' '    Type: "AWS::S3::Bucket' >"${root}/deploy/bad.yaml"
  printf '%s\n' '{"Resources": {"B": {"Type": "AWS::S3::Bucket"}' >"${root}/deploy/bad.json"
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "$(_status)" = "INCOMPLETE" ]
  [ "$(jq -r '[.unscanned[].path] | join("|")' "${SEC_OUTPUT_DIR}/iac/report.json")" = "deploy/bad.json|deploy/bad.yaml" ]
  [ "$(jq -r '.unscanned[1].reason' "${SEC_OUTPUT_DIR}/iac/report.json")" = "yq cannot parse it, so Checkov drops it" ]
}

@test "a good CloudFormation template whose resources have no check (no record) raises no alarm" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  root="$(_repo_raw)"
  printf '%s\n' 'apiVersion: v1' 'kind: Pod' >"${root}/deploy/ok.yaml"
  printf '%s\n' 'Resources:' '  Q:' '    Type: AWS::SQS::Queue' >"${root}/deploy/q.yaml"
  _stub_checkov 0
  export CHECKOV_MODE=object
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "$(_status)" = "GREEN" ]
}

@test "quiet: true and a manifest with a Resources comment: no false alarm; with a real template the unnamed error counts" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  root="$(_repo_raw)"
  printf '%s\n' '# Resources' 'apiVersion: v1' 'kind: Pod' '---' 'apiVersion: v1' 'kind: Pod' >"${root}/deploy/two.yaml"
  _stub_checkov 0
  export CHECKOV_MODE=list CHECKOV_QUIET=1 CHECKOV_CFN_PARSE_FILES="./deploy/two.yaml"
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "$(_status)" = "GREEN" ]
  [ "$(_unscanned)" -eq 0 ]
  printf '%s\n' 'Resources:' '  A:' '    Type: AWS::SQS::Queue' >"${root}/deploy/q.yaml"
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "$(_status)" = "INCOMPLETE" ]
  [ "$(_unscanned)" -eq 1 ]
}

@test "quiet: true and no working yq: the warning says nothing can be told" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  root="$(_repo_raw)"
  printf '%s\n' 'apiVersion: v1' 'kind: Pod' >"${root}/deploy/ok.yaml"
  _stub_checkov 0
  export CHECKOV_QUIET=1
  YQ_BIN="${BATS_TEST_TMPDIR}/no-such-yq" PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [[ "${output}" == *"yq does not work either: nothing can be told"* ]]
}

@test "a JSON file with deeply nested arrays beside a good manifest does not end the script" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  root="$(_repo_raw)"
  printf '%s\n' 'apiVersion: v1' 'kind: Pod' >"${root}/deploy/ok.yaml"
  {
    printf '{"apiVersion": "v1", "kind": "Pod", "x": '
    head -c 100000 /dev/zero | tr '\0' '['
    head -c 100000 /dev/zero | tr '\0' ']'
    printf '}\n'
  } >"${root}/deploy/deep.json"
  _stub_checkov 0
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "${status}" -eq 3 ]
  [[ "${output}" != *"RecursionError"* ]]
  [ "$(_status)" = "INCOMPLETE" ]
  [ "$(_paths)" = "deploy/deep.json" ]
}

@test "a repository of only a JSON Pod and a JSON List is scanned, not SKIPPED as 'no manifests'" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  root="${BATS_TEST_TMPDIR}/json"
  mkdir -p "${root}/deploy"
  printf '%s\n' '{"apiVersion": "v1", "kind": "Pod"}' >"${root}/deploy/pod.json"
  printf '%s\n' '{"apiVersion": "v1", "kind": "List", "items": [{"apiVersion": "v1", "kind": "Pod"}]}' >"${root}/deploy/list.json"
  _stub_checkov 0
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "${status}" -eq 0 ]
  [ "$(_status)" = "GREEN" ]
  [ -s "${CHECKOV_ARGV}" ]
}

@test "a repository of only a JSON CloudFormation template is handed to Checkov" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  root="${BATS_TEST_TMPDIR}/jsoncfn"
  mkdir -p "${root}"
  printf '%s\n' '{"Resources": {"A": {"Type": "AWS::SQS::Queue"}}}' >"${root}/stack.json"
  _stub_checkov 0
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ -s "${CHECKOV_ARGV}" ]
  [[ "${output}" != *"no IaC/Helm/K8s manifests found"* ]]
}

@test "a valid JSON List whose Pod Checkov drops is INCOMPLETE" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  root="$(_repo_raw)"
  printf '%s\n' '{"apiVersion": "v1", "kind": "List", "items": [{"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "{{ x }}"}}]}' >"${root}/deploy/list.json"
  _stub_checkov 0
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "$(_status)" = "INCOMPLETE" ]
  [ "$(jq -r '.unscanned[0].path' "${SEC_OUTPUT_DIR}/iac/report.json")" = "deploy/list.json" ]
}

# _cfn_repo NAME — an empty repository root.
_cfn_repo() {
  mkdir -p "${BATS_TEST_TMPDIR}/$1"
  printf '%s' "${BATS_TEST_TMPDIR}/$1"
}
# The three JSON files that Checkov reports as CloudFormation parsing errors; only the last is a template.
APPSETTINGS='{
  // log levels
  "Logging": {"Resources": {}}
}'
STRINGS='{"Resources": {"Home.Title": "Welcome"}}'
OPENJSON='{"Resources": {"B": {"Type": "AWS::S3::Bucket"}'
GOODJSON='{"Resources": {"B": {"Type": "AWS::S3::Bucket"}}}'
GOODYAML='Resources:
  B:
    Type: AWS::S3::Bucket'
OPENYAML='Resources:
  B:
    Type: "AWS::S3::Bucket'

@test "a repository of only a JSON file with a nested Resources key and a comment is SKIPPED" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  root="$(_cfn_repo settings)"
  printf '%s\n' "${APPSETTINGS}" >"${root}/appsettings.json"
  _stub_checkov 0
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "${status}" -eq 3 ]
  [ "$(_status)" = "SKIPPED" ]
}

@test "a repository of only translated strings below a Resources key is SKIPPED" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  root="$(_cfn_repo strings)"
  printf '%s\n' "${STRINGS}" >"${root}/strings.json"
  _stub_checkov 0
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "${status}" -eq 3 ]
  [ "$(_status)" = "SKIPPED" ]
}

@test "a repository of only a good JSON template with a finding is RED, exit 0" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  root="$(_cfn_repo good)"
  printf '%s\n' "${GOODJSON}" >"${root}/stack.json"
  _stub_checkov 1
  export CHECKOV_URIS="stack.json|AWS::S3::Bucket.B"
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "${status}" -eq 0 ]
  [ "$(_status)" = "RED" ]
  [ "$(_unscanned)" -eq 0 ]
  [ "$(jq '.resources_scanned' "${SEC_OUTPUT_DIR}/iac/report.json")" -eq 1 ]
}

@test "a repository of only a JSON template with an unclosed brace is ERROR, exit 1" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  root="$(_cfn_repo open)"
  printf '%s\n' "${OPENJSON}" >"${root}/stack.json"
  _stub_checkov 0
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "${status}" -eq 1 ]
  [ "$(_status)" = "ERROR" ]
  [ "$(_paths)" = "stack.json" ]
}

@test "JSON files with a Resources key that are no templates, beside a manifest with a finding: RED, neither is named" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  root="$(_repo_raw)"
  printf '%s\n' "${APPSETTINGS}" >"${root}/appsettings.json"
  printf '%s\n' "${STRINGS}" >"${root}/strings.json"
  _stub_checkov 1
  export CHECKOV_URIS="deploy/x.yaml"
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "${status}" -eq 0 ]
  [ "$(_status)" = "RED" ]
  [ "$(_unscanned)" -eq 0 ]
  [[ "${output}" != *"appsettings.json"* && "${output}" != *"strings.json"* ]]
}

@test "a *.template file is a template in both formats: a broken one is named, a good one is scanned" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  root="$(_repo_raw)"
  printf '\n%s\n' "${GOODJSON}" >"${root}/good-json.template"
  printf '%s\n' "${GOODYAML}" >"${root}/good-yaml.template"
  _stub_checkov 0
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "$(_status)" = "GREEN" ]
  printf '\n%s\n' "${OPENJSON}" >"${root}/open-json.template"
  printf '%s\n' "${OPENYAML}" >"${root}/open-yaml.template"
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "${status}" -eq 3 ]
  [ "$(_status)" = "INCOMPLETE" ]
  [ "$(_paths)" = "open-json.template open-yaml.template" ]
}

@test "a repository of only a good *.template file, JSON or YAML, is scanned" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  _stub_checkov 0
  for body in "${GOODJSON}" "${GOODYAML}"; do
    root="$(_cfn_repo template)"
    printf '%s\n' "${body}" >"${root}/stack.template"
    PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
    [ "${status}" -eq 0 ]
    [ "$(_status)" = "GREEN" ]
  done
}

@test "a repository of only a YAML template without AWSTemplateFormatVersion is scanned, its Type quoted or not" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  root="$(_cfn_repo yaml)"
  _stub_checkov 0
  for type in 'AWS::S3::Bucket' '"AWS::S3::Bucket"' "'AWS::S3::Bucket'"; do
    printf '%s\n' 'Resources:' '  B:' "    Type: ${type}" >"${root}/stack.yaml"
    PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
    [ "${status}" -eq 0 ]
    [ "$(_status)" = "GREEN" ]
  done
}

@test "a broken template in a library chart is not listed; one in a hidden folder is" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  root="$(_repo)"
  mkdir -p "${root}/.hidden"
  printf '%s\n' "${OPENYAML}" >"${root}/.hidden/stack.yaml"
  # a library chart is not rendered, so only its place keeps this file off the list
  _chart "${root}" charts/lib lib library
  printf '%s\n' "${OPENYAML}" >"${root}/charts/lib/templates/stack.yaml"
  _stub_checkov 0
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "${status}" -eq 3 ]
  [ "$(_status)" = "INCOMPLETE" ]
  [ "$(jq -c '[.unscanned[] | [.path, .reason]]' "${SEC_OUTPUT_DIR}/iac/report.json")" = '[[".hidden/stack.yaml","in a hidden folder, which Checkov does not read"]]' ]
}

@test "without a working yq and with a template: one warning that dropped templates cannot be named; none without a template, or when the quiet warning says it" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  root="$(_repo_raw)"
  _stub_checkov 0
  export YQ_BIN="${BATS_TEST_TMPDIR}/no-such-yq"
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [[ "${output}" != *"cannot be named"* ]]
  printf '%s\n' "${GOODYAML}" >"${root}/a.yaml"
  printf '%s\n' "${GOODYAML}" >"${root}/b.yaml"
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "$(_status)" = "GREEN" ]
  [ "$(grep -c "templates that Checkov drops without a word cannot be named" <<<"${output}")" -eq 1 ]
  export CHECKOV_QUIET=1
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "$(grep -c "yq does not work" <<<"${output}")" -eq 1 ]
  [[ "${output}" == *"quiet: true"* && "${output}" != *"cannot be named"* ]]
}

QUOTEDYAML='"Resources":
  "B":
    "Type": "AWS::S3::Bucket"'

# _only FILE TEXT — scan a repository that holds only this file.
_only() {
  root="${BATS_TEST_TMPDIR}/only"
  rm -rf "${root:?}"
  mkdir -p "${root}"
  printf '%s\n' "$2" >"${root}/$1"
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
}

# _beside FILE TEXT [STATUS] — scan this file beside a manifest with a finding; the exit code is 3, or STATUS.
_beside() {
  root="$(_repo_raw)"
  printf '%s\n' "$2" >"${root}/$1"
  _stub_checkov 1
  export CHECKOV_URIS="deploy/x.yaml"
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "${status}" -eq "${3:-3}" ]
  [ "$(_status)" = "RED" ]
}

@test "a broken JSON template in a .yaml file, beside a manifest with a finding: RED, the file is named" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  _beside stack.yaml "${OPENJSON}"
  [ "$(_paths)" = "stack.yaml" ]
}

@test "a good JSON template in a .yaml file, alone, is scanned" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  _stub_checkov 0
  _only stack.yaml "${GOODJSON}"
  [ "$(_status)" = "GREEN" ]
}

@test "a YAML template with quoted keys, alone, is scanned" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  _stub_checkov 0
  _only stack.yaml "${QUOTEDYAML}"
  [ "$(_status)" = "GREEN" ]
}

@test "a YAML template with quoted keys and an unclosed quote, beside a manifest with a finding: RED, the file is named" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  _beside stack.yaml "${QUOTEDYAML%\"}"
  [ "$(_paths)" = "stack.yaml" ]
  [ "$(jq -r '.unscanned[0].reason' "${SEC_OUTPUT_DIR}/iac/report.json")" = "yq cannot parse it, so Checkov drops it" ]
}

@test "a YAML template in flow style, alone, is scanned" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  _stub_checkov 0
  _only stack.yaml 'Resources:
  B: {Type: AWS::S3::Bucket}'
  [ "$(_status)" = "GREEN" ]
}

@test "a JSON file with a comment and a C++ Type, and no Resources, is not named" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  _beside types.json '{
  // a field
  "Type": "std::string"
}' 0
  [ "$(_unscanned)" -eq 0 ]
}

@test "a template with a newline in its name: a parsing error of it counts" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  root="$(_repo_raw)"
  printf '%s\n' "${GOODYAML}" >"${root}/a"$'\n'"b.yaml"
  _stub_checkov 0
  export CHECKOV_CFN_PARSE_FILES="./a"$'\n'"b.yaml"
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "$(_status)" = "INCOMPLETE" ]
  [ "$(_paths)" = "ab.yaml" ]
}

@test "a template with a byte order mark, JSON or YAML, is recognised" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  _stub_checkov 0
  for body in "${GOODJSON}" "${GOODYAML}"; do
    _only stack.yaml $'\xef\xbb\xbf'"${body}"
    [ "$(_status)" = "GREEN" ]
  done
}

@test "a SAM template, a Custom:: type and a CDK *.template.json are recognised" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  _stub_checkov 0
  _only sam.yaml "Transform: AWS::Serverless-2016-10-31
Resources:
  F:
    Type: AWS::Serverless::Function"
  [ "$(_status)" = "GREEN" ]
  _only custom.yaml "Resources:
  C:
    Type: Custom::Seed"
  [ "$(_status)" = "GREEN" ]
  _only app.template.json '{"Resources": {"C": {"Type": "Custom::Seed"}}}'
  [ "$(_status)" = "GREEN" ]
}

@test "a YAML template that starts with a {{ expression is named" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  _beside stack.yaml "{{ header }}
${GOODYAML}"
  [ "$(_paths)" = "stack.yaml" ]
}

@test "a list of templates that cannot be read is ERROR, not 'no template'" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  root="$(_repo_raw)"
  printf '%s\n' "${OPENJSON}" >"${root}/stack.json"
  _stub_checkov 0
  mkdir -p "${BATS_TEST_TMPDIR}/tmp"
  export TMPDIR="${BATS_TEST_TMPDIR}/tmp" CHECKOV_RM_LIST=1
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "${status}" -eq 1 ]
  [ "$(_status)" = "ERROR" ]
  [[ "${output}" == *"the list of CloudFormation templates cannot be read"* ]]
}

# ---------- what a file of the project may do, and the exit codes ----------

@test "without SCAN_ADVISORY a finding exits 1; no checkov exits 127" {
  root="$(_repo)"
  _stub_checkov 1
  export CHECKOV_URIS=deploy/x.yaml
  SCAN_ADVISORY="" PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${BATS_TEST_TMPDIR}/out"
  [ "${status}" -eq 1 ]
  [ "$(jq -r .status "${BATS_TEST_TMPDIR}/out/iac/report.json")" = RED ]
  mkdir "${BATS_TEST_TMPDIR}/few"
  for t in bash env dirname basename date mktemp rm mkdir cat jq yq python3; do ln -s "$(command -v "${t}")" "${BATS_TEST_TMPDIR}/few/${t}"; done
  PATH="${BATS_TEST_TMPDIR}/few" PROJECT_ROOT="${root}" run -127 bash "${SCRIPT}" "${BATS_TEST_TMPDIR}/out"
  [ "${status}" -eq 127 ]
  [[ "${output}" == *"checkov is not installed"* ]]
}

@test "a workload, a Terraform file and a template in a hidden folder are listed as not scanned: INCOMPLETE, exit 3" {
  root="$(_repo)"
  _stub_checkov 0
  mkdir -p "${root}/.h/x"
  printf '%s\n' "apiVersion: v1" "kind: Pod" >"${root}/.h/pod.yaml"
  printf '%s\n' "name: ci" "jobs: {}" >"${root}/.h/workflow.yaml"
  : >"${root}/.h/x/main.tf"
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${BATS_TEST_TMPDIR}/out"
  [ "${status}" -eq 3 ]
  [ "$(jq -r '[.unscanned[].path] | sort | join(" ")' "${BATS_TEST_TMPDIR}/out/iac/report.json")" = ".h/pod.yaml .h/x/main.tf" ]
}

@test "inline skips are counted and named in the log and the report, also in a run without a finding" {
  root="$(_repo)"
  _stub_checkov 0
  sed -i '$d' "${BATS_TEST_TMPDIR}/bin/checkov"
  cat >>"${BATS_TEST_TMPDIR}/bin/checkov" <<'EOF'
for p in "${paths[@]}"; do
  case "$p" in *.json) case "$p" in *sarif*) ;; *)
    jq '(if type == "array" then .[0] else . end).results.skipped_checks = [{check_id: "CKV_K8S_40"}, {check_id: "CKV_K8S_40"}, {check_id: "CKV_K8S_8\u001b::x"}]' "$p" >"$p.t" && mv "$p.t" "$p" ;; esac ;; esac
done
exit "$rc"
EOF
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${BATS_TEST_TMPDIR}/out"
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"6 inline skip(s) in the project's files: CKV_K8S_40 (4), CKV_K8S_8 x (2)"* ]]
  [ "$(jq -c '[.inline_skips[] | .count]' "${BATS_TEST_TMPDIR}/out/iac/report.json")" = "[4,2]" ]
}

@test "a chart's message and Checkov's own output cannot inject a command into the log" {
  root="$(_repo)"
  _stub_checkov 0
  sed -i '2i printf "c\\r::error::d ##[e\\n" >&2' "${BATS_TEST_TMPDIR}/bin/checkov" "${BATS_TEST_TMPDIR}/bin/helm"
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${BATS_TEST_TMPDIR}/out"
  [ "${status}" -eq 0 ]
  [ "$(grep -c 'c  error d  e' <<<"${output}")" -eq 3 ]
  [[ "${output}" != *"::error::d"* && "${output}" != *$'\r'* && "${output}" != *"##["* ]]
}

@test "a chart rendered with its ci/scan-iac.yaml is named" {
  root="$(_repo)"
  _stub_checkov 0
  mkdir "${root}/charts/my-app/ci"
  echo 'a: 1' >"${root}/charts/my-app/ci/scan-iac.yaml"
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${BATS_TEST_TMPDIR}/out"
  [[ "${output}" == *"charts/my-app is rendered with its ci/scan-iac.yaml"* ]]
}

@test "the log names what a chart's ci/scan-iac.yaml sets, cleaned" {
  root="$(_repo)"
  _stub_checkov 0
  mkdir "${root}/charts/my-app/ci"
  printf '%s\n' 'x: &x {on: false}' 'job: {<<: *x, list: [], "a::error::b": 1}' >"${root}/charts/my-app/ci/scan-iac.yaml"
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${BATS_TEST_TMPDIR}/out"
  [[ "${output}" == *"charts/my-app is rendered with its ci/scan-iac.yaml, which sets: job.a error b, job.list, job.on, x.on"* ]]
}

@test "a chart with a link that leaves it stops the scan before Helm; a link inside it does not" {
  root="$(_repo)"
  _stub_checkov 0
  ln -s templates/a.yaml "${root}/charts/my-app/inside"
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${BATS_TEST_TMPDIR}/out"
  [ "${status}" -eq 0 ]
  : >"${HELM_ARGV}"
  for to in /proc/self/environ ../../deploy/x.yaml ../my-app-2; do
    mkdir -p "${root}/charts/my-app-2"
    ln -s "${to}" "${root}/charts/my-app/leak"
    PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${BATS_TEST_TMPDIR}/out"
    [ "${status}" -eq 2 ]
    [[ "${output}" == *"charts/my-app/leak is a link out of its chart"* ]]
    [ ! -s "${HELM_ARGV}" ]
    rm "${root}/charts/my-app/leak"
  done
}

@test "a chart whose Chart.yaml is a link stops the scan before Helm, also inside the chart and in a git checkout" {
  root="$(_repo)"
  _stub_checkov 0
  mv "${root}/charts/my-app/Chart.yaml" "${root}/charts/my-app/meta.yaml"
  ln -s meta.yaml "${root}/charts/my-app/Chart.yaml"
  for _ in folder checkout; do
    PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${BATS_TEST_TMPDIR}/out"
    [ "${status}" -eq 2 ]
    [[ "${output}" == *"charts/my-app/Chart.yaml is a link"* ]]
    [ ! -s "${HELM_ARGV}" ]
    git -C "${root}" init -q
    git -C "${root}" add .
  done
}

@test "Helm sees nothing of the caller's environment" {
  root="$(_repo)"
  _stub_checkov 0
  A_TOKEN=x HELM_PLUGINS=/x PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${BATS_TEST_TMPDIR}/out"
  [ "${status}" -eq 0 ]
  [ "$(sed 's/=.*//' "${BATS_TEST_TMPDIR}/bin/helm.env" | grep -vxE '_|PWD|SHLVL|OLDPWD' | sort | xargs)" = "HOME PATH TMPDIR" ]
  run ! grep -qx "HOME=${HOME}" "${BATS_TEST_TMPDIR}/bin/helm.env"
}

@test "a .tofu and a .tf.json file are listed as not scanned, alone and beside a scanned file" {
  root="$(_repo_raw)"
  _stub_checkov 0
  : >"${root}/a.tofu"
  : >"${root}/b.tf.json"
  : >"${root}/c.tofu.json"
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${BATS_TEST_TMPDIR}/out"
  [ "${status}" -eq 3 ]
  [ "$(jq -c '[.unscanned[].path]' "${BATS_TEST_TMPDIR}/out/iac/report.json")" = '["a.tofu","b.tf.json","c.tofu.json"]' ]
  rm -r "${root}/deploy" "${root}/b.tf.json" "${root}/c.tofu.json"
  CHECKOV_MODE=flat PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${BATS_TEST_TMPDIR}/out"
  [ "${status}" -eq 3 ]
  [ "$(jq -r .status "${BATS_TEST_TMPDIR}/out/iac/report.json")" = INCOMPLETE ]
}

@test "a .tf file with a resource needs a terraform result; one without a resource does not" {
  root="$(_repo_raw)"
  _stub_checkov 0
  # the stub's list has a terraform and a kubernetes entry; object has only one
  sed -i '$d' "${BATS_TEST_TMPDIR}/bin/checkov"
  cat >>"${BATS_TEST_TMPDIR}/bin/checkov" <<'STUB'
for p in "${paths[@]}"; do
  [ -z "${DROP_TF:-}" ] || case "$p" in *sarif*) ;; *.json) jq 'map(select(.check_type != "terraform"))' "$p" >"$p.t" && mv "$p.t" "$p" ;; esac
done
exit "$rc"
STUB
  printf 'locals {\n  resource = 1\n}\n' >"${root}/locals.tf"
  DROP_TF=1 PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${BATS_TEST_TMPDIR}/out"
  [ "${status}" -eq 0 ]
  printf 'resource "aws_s3_bucket" "b" {\n}\n' >"${root}/main.tf"
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${BATS_TEST_TMPDIR}/out"
  [ "${status}" -eq 0 ]
  DROP_TF=1 PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${BATS_TEST_TMPDIR}/out"
  [ "${status}" -eq 3 ]
  [ "$(jq -c '[.unscanned[].path]' "${BATS_TEST_TMPDIR}/out/iac/report.json")" = '["main.tf"]' ]
}

@test "every hidden file with apiVersion and kind is listed, whatever the kind and the quotes" {
  root="$(_repo)"
  _stub_checkov 0
  mkdir "${root}/.h"
  printf '%s\n' '"apiVersion": v1' '"kind": Pod' >"${root}/.h/quoted.yaml"
  printf '%s\n' "- 'apiVersion' : v1" "  'kind' : Pod" >"${root}/.h/single.yml"
  printf '%s\n' 'apiVersion: rbac.authorization.k8s.io/v1' 'kind: ClusterRole' >"${root}/.h/role.yaml"
  printf '%s\n' '{"apiVersion": "v1", "kind": "List", "items": []}' >"${root}/.h/list.json"
  printf '%s\n' '{apiVersion: v1, kind: Pod}' >"${root}/deploy/.flow.yaml"
  printf '%s\n' 'apiVersion: 1' 'mankind: x' >"${root}/.h/no.yaml"
  printf '%s\n' '"\x61piVersion": v1' 'kind: Pod' >"${root}/.h/escaped.yaml"
  printf '%s\n' 'a: [' >"${root}/.h/broken.yaml"
  printf '%s\n' 'note: |' '  apiVersion: v1' '  kind: Pod' >"${root}/.h/text.yaml"
  printf '%s\n' 'apiVersion: v1' 'kind: Pod' | tee "${root}/.h/upper.YAML" >"${root}/.h/upper.YML"
  : >"${root}/.h/upper.TF"
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${BATS_TEST_TMPDIR}/out"
  [ "${status}" -eq 3 ]
  [ "$(jq -r '[.unscanned[].path] | sort | join(" ")' "${BATS_TEST_TMPDIR}/out/iac/report.json")" = ".h/broken.yaml .h/escaped.yaml .h/list.json .h/quoted.yaml .h/role.yaml .h/single.yml .h/upper.TF .h/upper.YAML .h/upper.YML deploy/.flow.yaml" ]
}

@test "a tracked file in node_modules is listed as not scanned; an exception for its folder leaves it out" {
  root="$(_repo)"
  _stub_checkov 0
  mkdir -p "${root}/web/node_modules/a/node_modules/b" "${root}/node_modules/untracked"
  : >"${root}/web/node_modules/a/node_modules/b/x.yaml"
  : >"${root}/web/node_modules/a/y::z.yaml"
  git -C "${root}" init -q
  git -C "${root}" add charts deploy web
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${BATS_TEST_TMPDIR}/out"
  [ "${status}" -eq 3 ]
  [ "$(jq -c '[.unscanned[].path]' "${BATS_TEST_TMPDIR}/out/iac/report.json")" = '["web/node_modules"]' ]
  [[ "${output}" == *"web/node_modules (2 tracked file(s) in node_modules"* && "${output}" != *"y::z"* ]]
  _exceptions '[]' '[web/node_modules]'
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${BATS_TEST_TMPDIR}/out"
  [ "${status}" -eq 0 ]
}

@test "a chart below a library chart is rendered; a subchart's template that no render has is listed" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  root="$(_repo_raw)"
  _chart "${root}" lib lib library
  _chart "${root}" lib/charts/app app
  _stub_checkov 0
  export CHECKOV_MODE=object
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  grep -qF '/lib/charts/app --output-dir' "${HELM_ARGV}"
}

# _lines — each result as "uri line fingerprint message", sorted.
_lines() {
  jq -r '.runs[].results[] | [.locations[0].physicalLocation.artifactLocation.uri, .locations[0].physicalLocation.region.startLine,
    .partialFingerprints.primaryLocationLineHash // "-", .message.text] | join(" | ")' "${SEC_OUTPUT_DIR}/iac/iac.sarif" | LC_ALL=C sort
}

# _pod FILE NAME... — a file with one Pod for each NAME; "-" is a Pod that has generateName only.
_pod() {
  local file="$1" n
  shift
  : >"${file}"
  for n in "$@"; do
    [ "${n}" = - ] && n='generateName: gen-' || n="name: ${n}"
    printf -- '---\napiVersion: v1\nkind: Pod\nmetadata:\n  %s\n' "${n}" >>"${file}"
  done
}

@test "a finding in a packaged dependency is at the wrapper's Chart.yaml, at the dependency's line, one for each rule and resource" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  _stub_checkov 0
  root="$(_repo)"
  printf '%s\n' 'dependencies:' '  - name: redis' '    version: 1.0.0' '  - name: cache' '    alias: kv' '    version: 1.0.0' >>"${root}/charts/my-app/Chart.yaml"
  export CHART_URIS="0/app/charts/redis/templates/a.yaml|Deployment.default.r1 0/app/charts/redis/templates/a.yaml|Deployment.default.r2 0/app/charts/kv/templates/a.yaml|Deployment.ns.k 0/app/charts/unlisted/templates/a.yaml|Job.default.u"
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "${status}" -eq 0 ]
  [ "$(_status)" = "RED" ]
  [ "$(_lines)" = "charts/my-app/Chart.yaml | 1 | unlisted:Job/default/u | m Resource: Job/default/u, of the packaged chart unlisted
charts/my-app/Chart.yaml | 5 | redis:Deployment/default/r1 | m Resource: Deployment/default/r1, of the packaged chart redis
charts/my-app/Chart.yaml | 5 | redis:Deployment/default/r2 | m Resource: Deployment/default/r2, of the packaged chart redis
charts/my-app/Chart.yaml | 7 | kv:Deployment/ns/k | m Resource: Deployment/ns/k, of the packaged chart kv" ]
}

@test "a rendered file with several objects has one result for each rule and resource; a file with one keeps its shape" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  _stub_checkov 0
  root="$(_repo)"
  _pod "${root}/charts/my-app/templates/a.yaml" one two.x
  _pod "${root}/charts/my-app/templates/b.yaml" b
  export CHART_URIS="0/app/templates/a.yaml|Pod.default.one 0/app/templates/a.yaml|Pod.default.two.x 0/app/templates/a.yaml|Pod.default.one.app-v2 0/app/templates/b.yaml|Pod.default.b"
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "${status}" -eq 0 ]
  [ "$(_status)" = "RED" ]
  [ "$(_lines)" = "charts/my-app/templates/a.yaml | 1 | Pod/default/one | m Resource: Pod/default/one
charts/my-app/templates/a.yaml | 1 | Pod/default/two.x | m Resource: Pod/default/two.x
charts/my-app/templates/b.yaml | 1 | - | m Resources: Pod.default.b" ]
}

@test "packaged and multi-object findings leave the verdict as it was: RED and exit 1" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  _stub_checkov 0
  root="$(_repo)"
  _pod "${root}/charts/my-app/templates/a.yaml" one two
  export SCAN_ADVISORY=0 CHART_URIS="0/app/templates/a.yaml|Pod.default.one 0/app/charts/redis/templates/a.yaml|Pod.default.r"
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "${status}" -eq 1 ]
  [ "$(_status)" = "RED" ]
  [ "$(yq -r '.failed' "${SEC_OUTPUT_DIR}/iac/report.json")" -eq 2 ]
}

@test "objects that Checkov names in its own way are read: an empty namespace, labels for a name, quotes" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  _stub_checkov 0
  root="$(_repo)"
  _pod "${root}/charts/my-app/templates/a.yaml" one
  printf -- '---\napiVersion: v1\nkind: Pod\nmetadata:\n  name: n\n  namespace:\n' >>"${root}/charts/my-app/templates/a.yaml"
  printf -- '---\napiVersion: v1\nkind: "Job"\nmetadata:\n  generateName: g-\n  labels: {app: x, tier: "2"}\n' >>"${root}/charts/my-app/templates/a.yaml"
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "${status}" -eq 0 ]
  [ "$(_status)" = "GREEN" ]
}

@test "an unread object is named also when its kind is in quotes or its name a number, without control characters" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  _stub_checkov 0
  root="$(_repo)"
  local n=0 bad
  for bad in 'generateName: g-' 'name: 123' 'generateName: "a"
  namespace: "x\0y"'; do
    n=$((n + 1))
    printf -- '---\napiVersion: v1\nkind: "Pod"\nmetadata:\n  %s\n' 'name: one' "${bad}" >"${root}/charts/my-app/templates/${n}.yaml"
  done
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "${status}" -eq 3 ]
  [ "$(jq -r '.unscanned[] | "\(.path | split("/")[-1]) \(.reason)"' "${SEC_OUTPUT_DIR}/iac/report.json" | sort)" = "1.yaml Checkov did not read Pod/default/(no name) in it
2.yaml Checkov did not read Pod/default/123 in it
3.yaml Checkov did not read Pod/x?y/(no name) in it" ]
}

@test "two objects of one name keep their pods' findings apart" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  _stub_checkov 0
  root="$(_repo)"
  _pod "${root}/charts/my-app/templates/a.yaml" web
  printf -- '---\napiVersion: v1\nkind: Job\nmetadata:\n  name: web\n' >>"${root}/charts/my-app/templates/a.yaml"
  export CHART_URIS="0/app/templates/a.yaml|Pod.default.web.app-a 0/app/templates/a.yaml|Pod.default.web.app-b"
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "$(_lines | cut -d'|' -f3)" = " Pod/default/web.app-a 
 Pod/default/web.app-b " ]
}

@test "one object that Checkov does not read in a rendered file of several is named, and nothing is uploaded" {
  SEC_OUTPUT_DIR="${BATS_TEST_TMPDIR}/out"
  _stub_checkov 0
  root="$(_repo)"
  _pod "${root}/charts/my-app/templates/a.yaml" one -
  PROJECT_ROOT="${root}" run bash "${SCRIPT}" "${SEC_OUTPUT_DIR}"
  [ "${status}" -eq 3 ]
  [ "$(_status)" = "INCOMPLETE" ]
  [ "$(_runs)" -eq 0 ]
  [ "$(jq -r '.unscanned[0] | "\(.path): \(.reason)"' "${SEC_OUTPUT_DIR}/iac/report.json")" = "0/app/templates/a.yaml: Checkov did not read Pod/default/(no name) in it" ]
}
