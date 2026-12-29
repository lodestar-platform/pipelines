#!/usr/bin/env bash
# -----------------------------------------------------------------------------
# scan-iac.sh — Infrastructure-as-Code misconfiguration scan with Checkov: the project's Terraform, CloudFormation and
# Kubernetes files, and its Helm charts after `helm template`. Anything unexpected is a tool error (status ERROR), a
# misconfiguration is RED, and no finding with a file not scanned is INCOMPLETE (the files listed in report.json). The
# check is per file (a manifest or a CloudFormation template): a second document in a file that Checkov did read (a Job
# with only `generateName`, a container named `${APP}`) can be left out without a word.
#
# What a file of the project can do:
#   - .checkov.yaml or .checkov.yml at the root: refused. It can run code (external-checks-dir) and switch checks off.
#   - exceptions.checkov and exceptions.checkov_paths of infra/security/config.yaml: ids and literal paths, each with a
#     reason; ../run.sh checks and names them.
#   - an inline skip (a checkov:skip comment, a checkov.io/skip annotation): it holds for its one resource, and the log
#     counts and names them.
#   - a chart's ci/scan-iac.yaml: the values for its render; the log names the file and the keys it sets.
#   - a chart with a link that leaves it, or whose Chart.yaml is a link: refused, Helm would read what it leads to.
#   - a hidden folder, which Checkov does not read: a file in it with apiVersion and kind, or that is no YAML, a template or
#     a Terraform file is listed as not scanned. So are .tofu and .tf.json files, and tracked files in node_modules.
#
# Usage: scan-iac.sh [SEC_OUTPUT_DIR]   (through ../run.sh)
# -----------------------------------------------------------------------------
set -Eeuo pipefail

# ---------- Shared runtime ----------
# shellcheck source=/dev/null
source "$(dirname "$(dirname "${BASH_SOURCE[0]}")")/_helpers.sh"
: "${DRY_RUN?set by _helpers.sh}"
trap 'trap_err' ERR

usage() {
  cat <<'USAGE'
Usage: scan-iac.sh [SEC_OUTPUT_DIR]

IaC misconfiguration scan (Checkov) over the Terraform, CloudFormation, raw Kubernetes and Helm files of PROJECT_ROOT.
Helm charts are rendered first (helm template: default values, then ci/identity.yaml, then ci/scan-iac.yaml).

Status in report.json: GREEN; RED findings; ERROR no readable result, or a chart that does not render; INCOMPLETE no
finding, but files that were not scanned (unscanned, unscanned_count); SKIPPED nothing to scan, or no Helm for a chart.

Exit codes: 0 GREEN; 1 RED (with SCAN_ADVISORY=1: 0, or 3 when a file was not scanned) or ERROR; 2 misuse, a .checkov.yaml
in the project, a chart with a link out of it, or a comma in the output dir path; 3 INCOMPLETE or SKIPPED; 127 no checkov, jq or python3.

  SEC_OUTPUT_DIR  security output dir  (default: config.yaml output.base)
  SCAN_RENDER_DIR a new folder for the rendered charts that Checkov read  (default: they are not kept)
USAGE
  exit 0
}
case "${1:-}" in -h | --help) usage ;; esac
# shellcheck source=infra/security/local/scan-common.sh
source "$(dirname "${BASH_SOURCE[0]}")/scan-common.sh"

# ---------- Defaults ----------
SEC_OUTPUT_DIR="${1:-${SEC_OUTPUT_DIR:-}}"
resolve_sec_output_dir # env → config → output/security
OUT_DIR="${SEC_OUTPUT_DIR%/}/iac"
# Merged SARIF — written empty here so it exists on EVERY path, including the
# SKIPPED exits below (a skip writes no scan SARIF of its own). The scan overwrites
# it with real content when it runs, so the code scanning upload always has a file in CI.
mkdir -p "${OUT_DIR}"
merged_sarif="${OUT_DIR}/iac.sarif"
[[ "${DRY_RUN}" == "true" ]] || echo '{"version":"2.1.0","runs":[]}' >"${merged_sarif}"
YQ_BIN="${YQ_BIN:-yq}" # overridable: the test seam
# The IaC surfaces Checkov scans in the repository (array, so the words split into separate
# argv). `kubernetes` is Checkov's accepted framework token (the old `k8s` alias was dropped
# in Checkov 3.x — passing it aborts with "Invalid frameworks specified: k8s"). The rendered
# charts are a second scan, `kubernetes` only.
CK_FRAMEWORKS=(terraform cloudformation kubernetes)
# Never scan vendored third-party deps or VCS metadata. Checkov searches each pattern (a
# Python regex) in the path of every entry it walks (`./deploy`), so they are anchored to a
# whole name: a bare `.git` would also skip a checkout such as /work/my-github-repo.
SKIP_RES=('/node_modules$' '/\.git$')

# The project's exceptions (infra/security/config.yaml): a path is literal, a file or a folder. It leaves out what it
# names, a chart, and the rendered files of a template by the template's path. A check is left out of both scans.
# Checkov 3.4 cannot compile a list with a quantifier anywhere after a `]`, so no pattern here holds one.
mapfile -t CK_SKIP_PATHS < <(cfg '.exceptions.checkov_paths // [] | .[].path')
mapfile -t CK_SKIP_CHECKS < <(cfg '.exceptions.checkov // [] | .[].id')
# _skip REASON — an honest SKIPPED: report.json and one warning that names the reason first.
_skip() {
  jq -n --arg r "$1" '{tool:"Checkov", status:"SKIPPED", reason:$r}' >"${OUT_DIR}/report.json"
  warn "⚠ Checkov: scan SKIPPED: $1"
}
lib_banner "scan-iac" "IaC misconfiguration scan (Checkov)"

need_scanner jq
need_scanner python3
need_scanner checkov
for _f in .checkov.yaml .checkov.yml; do
  [[ ! -e "${REPO_ROOT}/${_f}" && ! -L "${REPO_ROOT}/${_f}" ]] ||
    die "the project has a ${_f}, which can run code and switch checks off: list its exceptions in exceptions.checkov and exceptions.checkov_paths of infra/security/config.yaml"
done

for _e in ${CK_SKIP_PATHS[@]+"${CK_SKIP_PATHS[@]}"}; do
  SKIP_RES+=("$(python3 -I -c 'import re, sys; print("^\\./" + re.escape(sys.argv[1]).replace("\\]", r"\x5d") + "$")' "${_e}")")
done
ck_skip_checks=()
[[ "${#CK_SKIP_CHECKS[@]}" -eq 0 ]] || ck_skip_checks=(--skip-check "$(IFS=, && printf '%s' "${CK_SKIP_CHECKS[*]}")")
ck_skip_paths=()
for _e in "${SKIP_RES[@]}"; do ck_skip_paths+=(--skip-path "${_e}"); done
# _ck_compiles --skip-path RE... — stop if Checkov 3.4 could not compile these paths: it builds
# one regex from the characters of the list, and hangs when that fails.
_ck_compiles() {
  local why
  why="$(python3 -I -c 'import re, sys
try:
    re.compile("|".join(f"({sys.argv[2::2]})"))
except re.error as e:
    print(e)
    sys.exit(1)' "$@" 2>/dev/null)" ||
    die "Checkov 3.4 cannot compile the list of skipped paths: ${why}"
}

# ---------- The repository's files and charts --------------------------------
# _py prep|rendered|exists REPO_ROOT TMP — the path work in Python, one start per step, skip paths
# matched as Checkov matches --skip-path (re.search, else a substring, on every ./ ancestor).
# A workload is what Checkov checks: without one it writes no Kubernetes report, not an error.
# `prep` also lists the candidates (every workload manifest with an apiVersion that Checkov scans
# as it stands: all but the templates/ folders of the charts, which are rendered instead) in
# $TMP/candidates, and the CloudFormation templates, with the same exclusions, in $TMP/cfn;
# `rendered` lists the rendered files that hold a workload in $TMP/rendered_workloads.
# Each of them must show in Checkov's records, or it was not read.
# shellcheck disable=SC2016
_py() {
  YQ_BIN="${YQ_BIN}" python3 -I -c '
import json, os, re, subprocess, sys, urllib.parse
mode, root, tmp, pats = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4:]
# the subcharts below a chart. Not [^/]+: Checkov 3.4 joins the characters of the skip-path
# list into one regex, so a generated path holds no "]".
SUBCHARTS = r"(charts/((?!/).)+/)*"
regs = []
for p in pats:
    try:
        regs.append(re.compile(p.replace(".terraform", r"\.terraform")))
    except re.error:
        pass
def skipped(path):
    parts = path.split("/")
    walk = ["./" + "/".join(parts[: n + 1]) for n in range(len(parts))]
    return any(r.search(w) for r in regs for w in walk) or any(p in w for p in pats for w in walk)
def hidden(path):
    return any(s.startswith(".") for s in path.split("/"))
def read(path):
    try:
        with open(os.path.join(root, path), "rb") as f:
            return f.read()
    except OSError:
        return b""
WORKLOAD = rb"(?m)^kind:\s*(Pod|Deployment|StatefulSet|DaemonSet|ReplicaSet|ReplicationController|Job|CronJob)\s*$"
JSONWORKLOAD = rb"\"kind\"\s*:\s*\"(Pod|Deployment|StatefulSet|DaemonSet|ReplicaSet|ReplicationController|Job|CronJob)\""
KINDS = ("Pod", "Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "ReplicationController", "Job", "CronJob")
def jsonworkload(body):
    # a JSON file that parses: a workload is its own top-level kind (or an item of a List);
    # a nested kind (a scaleTargetRef, an AdmissionReview) is not. One that does not parse
    # is searched as text.
    if not (re.search(JSONWORKLOAD, body) and re.search(rb"\"apiVersion\"\s*:", body)):
        return False
    try:
        d = json.loads(body)
    except (ValueError, RecursionError):
        return True
    def one(x):
        return isinstance(x, dict) and x.get("kind") in KINDS and "apiVersion" in x
    items = d.get("items") if isinstance(d, dict) and d.get("kind") == "List" else None
    return one(d) or (isinstance(items, list) and any(one(i) for i in items))
def yamltemplate(body):
    # quoted keys count too; Type starts an indented line or follows { or ,
    return bool(re.search(rb"(?m)^[\"\x27]?AWSTemplateFormatVersion[\"\x27]?[ \t]*:", body) or (
        re.search(rb"(?m)^[\"\x27]?Resources[\"\x27]?[ \t]*:", body)
        and re.search(rb"(?m)(^[ \t]+|[{,]\s*)[\"\x27]?Type[\"\x27]?[ \t]*:\s*[\"\x27]?\w+::\w", body)))
def template(body):
    # a CloudFormation template: it has AWSTemplateFormatVersion, or Resources with an entry of
    # a Type like AWS::S3::Bucket. Checkov goes by the text, not by the extension: a text that
    # starts with { is parsed as JSON, and searched when it does not parse (it can also be YAML
    # that starts with a {{ expression); any other text is searched as YAML.
    body = body.removeprefix(b"\xef\xbb\xbf")
    if b"AWSTemplateFormatVersion" not in body and b"::" not in body:
        return False
    if body.lstrip()[:1] != b"{":
        return yamltemplate(body)
    try:
        d = json.loads(body)
    except (ValueError, RecursionError):
        return b"\"AWSTemplateFormatVersion\"" in body or yamltemplate(body) or (
            b"\"Resources\"" in body and bool(re.search(rb"\"Type\"\s*:\s*\"\w+::\w", body)))
    res = d.get("Resources")
    return "AWSTemplateFormatVersion" in d or (isinstance(res, dict) and any(
        isinstance(r, dict) and isinstance(r.get("Type"), str) and "::" in r["Type"] for r in res.values()))
def manifest(body):
    # a mapping, at any depth, with apiVersion and kind; also what cannot be parsed. As parsed: a key can be quoted or
    # escaped. JSON is YAML too.
    try:
        done = subprocess.run([os.environ["YQ_BIN"], "-o=json", "-I=0", "explode(.)"], input=body, capture_output=True, check=True)
        docs = [json.loads(line) for line in done.stdout.splitlines()]
    except (OSError, ValueError, RecursionError, subprocess.CalledProcessError):
        return True
    while docs:
        d = docs.pop()
        if isinstance(d, dict) and {"apiVersion", "kind"} <= set(d):
            return True
        docs += d.values() if isinstance(d, dict) else d if isinstance(d, list) else []
    return False
def out(*items):
    sys.stdout.write("".join(i + "\0" for i in items))
if mode == "prep":
    files = [f for f in sys.stdin.read().split("\0") if f]
    known = [f for f in files if os.path.isfile(os.path.join(root, f)) and not os.path.islink(os.path.join(root, f))]
    # not known as a chart: neither rendered nor checked for links
    open(os.path.join(tmp, "linked"), "w").write("".join(
        f + "\0" for f in files if f.split("/")[-1] == "Chart.yaml" and f not in known and os.path.islink(os.path.join(root, f)) and not skipped(f)))
    open(os.path.join(tmp, "known"), "w").write("".join(f + "\0" for f in known))
    dirs = [f[: -len("Chart.yaml")] for f in known if f.split("/")[-1] == "Chart.yaml"]
    with open(os.path.join(tmp, "chartlist"), "w") as c:
        for d in dirs:
            if hidden(d) or skipped(d + "Chart.yaml"):
                continue
            c.write(d + "\0" + "^\\./" + re.escape(d).replace("\\]", r"\x5d") + SUBCHARTS + "templates$\0")
    tpls = [re.compile(re.escape(d) + SUBCHARTS + "templates/") for d in dirs]
    iac, k8s, cand, cfn, unseen, tf = "0", "", [], [], [], []
    for f in known:
        if skipped(f):
            continue
        body = None
        if hidden(f):
            body = read(f)
            if f.lower().endswith((".tf", ".tf.json", ".tofu", ".tofu.json")) or (
                    f.lower().endswith((".yaml", ".yml", ".json", ".template")) and (template(body) or manifest(body))):
                unseen.append((f, "in a hidden folder, which Checkov does not read"))
        elif f.endswith((".tf.json", ".tofu", ".tofu.json")):
            unseen.append((f, "Checkov does not read this kind of Terraform file"))
        elif f.endswith(".tf") and re.search(rb"(?m)^\s*\"?resource\"?\s+[^\s=]", read(f)):
            tf.append(f)
        if f.endswith((".tf", ".tf.json")) or f.split("/")[-1] == "Chart.yaml":
            iac = "1"
        elif iac == "0":
            body = read(f)
            if re.search(rb"(?m)^kind:", body):
                iac = "1"
        if f.endswith((".yaml", ".yml", ".json", ".template")) and not hidden(f) and not any(t.match(f) for t in tpls):
            body = read(f) if body is None else body
            if template(body):
                cfn.append(f)
            if f.endswith(".template"):
                continue
            if f.endswith(".json"):
                if jsonworkload(body):
                    cand.append(f)
            elif re.search(WORKLOAD, body) and re.search(rb"(?m)^apiVersion:", body):
                cand.append(f)
                if not any(f.startswith(d) for d in dirs):
                    k8s = k8s or f
    open(os.path.join(tmp, "unseen"), "w").write("".join(f + "\0" + why + "\0" for f, why in unseen))
    open(os.path.join(tmp, "tf"), "w").write("".join(f + "\0" for f in tf))
    open(os.path.join(tmp, "cfn"), "w").write("".join(f + "\0" for f in cfn))
    open(os.path.join(tmp, "candidates"), "w").write("".join(f + "\0" for f in cand))
    out("iac=" + ("1" if cand or cfn or unseen else iac), "k8s=" + k8s)
elif mode == "rendered":
    charts = open(os.path.join(tmp, "chartlist")).read().split("\0")[0::2]
    kind, unread, wl = "0", [], []
    base = os.path.join(tmp, "render")
    unreadable = set(open(os.path.join(tmp, "unreadable")).read().split("\0"))
    for n in sorted(os.listdir(base)):
        for d, _, names in os.walk(os.path.join(base, n)):
            for name in names:
                rel = os.path.relpath(os.path.join(d, name), os.path.join(base, n))
                if skipped(charts[int(n)] + rel.split("/", 1)[-1]):
                    os.remove(os.path.join(d, name))
                elif n + "/" + rel in unreadable:
                    unread.append(n + "/" + rel)
                elif re.search(WORKLOAD, open(os.path.join(d, name), "rb").read()):
                    kind = "1"
                    wl.append(n + "/" + rel)
    open(os.path.join(tmp, "rendered_workloads"), "w").write("".join(f + "\0" for f in wl))
    out("kind=" + kind, *unread)
elif mode == "kept":
    out(*[f for f in sys.stdin.read().split("\0") if f and not skipped(f)])
elif mode == "exists":
    for u in sys.stdin.read().split("\0"):
        p = urllib.parse.unquote(u)
        if u and (re.match(r"[A-Za-z][A-Za-z0-9+.-]*:", u) or p.startswith("/") or ".." in p.split("/") or not os.path.isfile(os.path.join(root, p))):
            out(u)
' "$@" "${SKIP_RES[@]}"
}
tmp="$(mktemp -d)"
lib_cleanup_register "${tmp}"
git_prefix=""
if git -C "${REPO_ROOT}" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  git_prefix="$(git -C "${REPO_ROOT}" rev-parse --show-prefix)"
  git -C "${REPO_ROOT}" ls-files -z >"${tmp}/listed"
else
  find "${REPO_ROOT}" \( -type f -o -type l \) -not -path '*/node_modules/*' -not -path '*/.git/*' -print0 | LC_ALL=C sort -z |
    while IFS= read -r -d '' _f; do printf '%s\0' "${_f#"${REPO_ROOT}"/}"; done >"${tmp}/listed"
fi
_py prep "${REPO_ROOT}" "${tmp}" <"${tmp}/listed" >"${tmp}/prep"
if IFS= read -r -d '' _f <"${tmp}/linked"; then
  die "$(clean_log <<<"${_f}") is a link: its chart would not be scanned. Make it a file"
fi
{
  IFS= read -r -d '' has_iac
  IFS= read -r -d '' raw_k8s
} <"${tmp}/prep"
raw_k8s="${raw_k8s#k8s=}"
# Checkov is an IaC scanner: with no IaC file (Terraform, a Chart.yaml, a manifest) there is
# nothing to scan, SKIPPED rather than an empty scan or a false GREEN.
if [[ "${has_iac}" != iac=1 ]]; then
  [[ "${DRY_RUN}" != "true" ]] || {
    warn "dry-run: no manifests under ${REPO_ROOT}, nothing written"; exit 0
  }
  _skip "no IaC/Helm/K8s manifests found under ${REPO_ROOT}"
  scan_exit SKIPPED
fi
# A library chart cannot be rendered (its users render it).
charts=()
names=()
tpl_res=()
all_charts=()
declare -A CHART_COVERED=() _root=()
while IFS= read -r -d '' _d && IFS= read -r -d '' _; do all_charts+=("${_d}"); done <"${tmp}/chartlist"
while IFS= read -r -d '' _d; do _root[":${_d}"]=1; done < <(chart::roots "${REPO_ROOT}" ${all_charts[@]+"${all_charts[@]}"})
while IFS= read -r -d '' _d && IFS= read -r -d '' _r; do
  [[ -n "${_root[":${_d}"]:-}" ]] || continue
  charts+=("${_d}")
  tpl_res+=("${_r}")
  names+=("$(yq -r '.name // ""' "${REPO_ROOT}/${_d}Chart.yaml" 2>/dev/null || true)")
done <"${tmp}/chartlist"
: >"${tmp}/chartlist"
for _d in ${charts[@]+"${charts[@]}"}; do printf '%s\0\0' "${_d}" >>"${tmp}/chartlist"; done

# ---------- Prepare ----------------------------------------------------------
out_abs="$(cd "${OUT_DIR}" && pwd)"
[[ "${out_abs}" != *,* ]] || die "the output dir path must not contain a comma (Checkov's --output-file-path is a comma-separated list): ${out_abs}"
report="${OUT_DIR}/report.json"
# _ck_args SUFFIX FRAMEWORK... — Checkov's arguments (in ck_args). One invocation writes both
# files: `-o sarif -o json` takes the comma-separated --output-file-path list, one entry per
# format in order (a second --output-file-path would replace the first, and ONE path is a
# directory for Checkov). It runs inside the scanned directory, over `.`, so the results
# name files relative to it.
_ck_args() {
  local suffix="$1"; shift
  ck_args=(-d . --framework "$@" ${ck_skip_checks[@]+"${ck_skip_checks[@]}"}
    -o sarif -o json --output-file-path "${out_abs}/iac${suffix}.sarif.json,${out_abs}/checkov${suffix}.json")
}
_ck_args "" "${CK_FRAMEWORKS[@]}" "${ck_skip_paths[@]}"
if [[ "${DRY_RUN}" == "true" ]]; then
  _ck_compiles "${ck_skip_paths[@]}"
  run checkov "${ck_args[@]}"
  warn "dry-run: Checkov was not executed, no chart was rendered, no report written"
  exit 0
fi
# Earlier output goes first: a directory from an older invocation (a single
# --output-file-path made checkov.json a directory) would break the file below, and a
# stale report must not outlive a run that dies early.
for _f in iac.sarif.json iac-charts.sarif.json checkov.json checkov-charts.json report.json charts; do
  rm -rf "${out_abs:?}/${_f:?}"
done
# The charts in the order of their render folders, so that a rendered file's record can be told apart.
for _d in ${charts[@]+"${charts[@]}"}; do printf '%s\0' "${_d}"; done >"${out_abs}/charts"
# ---------- What Checkov drops without a word --------------------------------
# $tmp/unscanned holds what was not scanned, as path and reason, each ended by a NUL. Checkov
# leaves out a manifest it cannot read (a parse error, a `{{`, a custom tag) and says nothing: a
# workload file that shows in none of its records was not read. yq only gives a better reason.
: >"${tmp}/unscanned"
cat "${tmp}/unseen" >>"${tmp}/unscanned"
vendored_files | jq -j '$ARGS.positional as $e | .[] | select(.path | IN($e[]) | not) | "\(.path)\u0000\(.reason)\u0000"' \
  --args -- ${CK_SKIP_PATHS[@]+"${CK_SKIP_PATHS[@]}"} >>"${tmp}/unscanned"
yq_ok=0
if command -v "${YQ_BIN}" >/dev/null 2>&1 && printf 'a: 1\n' | "${YQ_BIN}" e true - >/dev/null 2>&1; then yq_ok=1; fi
jq_clean='def clean: tostring | gsub("[\u0000-\u001f\u007f-\u009f]"; "") | gsub("::"; " ") | gsub("##\\["; " ");'
# _cl TEXT — TEXT cleaned for the log and the report: control characters removed, and the
# sequences GitHub Actions reads as a command replaced by a space.
_cl() { jq -rn --arg s "$1" "${jq_clean}"'$s | clean'; }
# _norecord JSON LIST [TYPE] — the paths of LIST (each ended by a NUL) that no TYPE (default
# kubernetes) record of JSON names.
_norecord() {
  jq -j --rawfile l "$2" --arg t "${3:-kubernetes}" '
    [(if type == "array" then .[] else . end) | select(.check_type? == $t) | (.results // {})
     | ((.passed_checks // []) + (.failed_checks // []) + (.skipped_checks // []))[] | .file_path | tostring | sub("^(\\./|/)+"; "")] as $r
    | ($l | split("\u0000") | .[:-1])[] | select(. as $f | $r | index($f) | not) | ., "\u0000"' "$1"
}
# _unread JSON LIST BASE WHY USEYQ — add to unscanned each path of LIST (relative to BASE) that no
# Kubernetes record of JSON names. With `quiet: true` in the repository's Checkov settings Checkov
# writes no passed_checks: nothing can be judged by the records, so only the files yq cannot parse
# are listed, and it is said once.
quiet_warned=0
_unread() {
  local has f why
  if ! has="$(jq -r '[if type == "array" then .[] else . end | select(.check_type? == "kubernetes") | (.results // {}) | has("passed_checks")] | all' "$1")"; then
    tool_error=1
    error "checkov tool error: its records in ${1##*/} cannot be read"; return 0
  fi
  if [ "${has}" = true ]; then
    _norecord "$1" "$2" >"${tmp}/norecord" || {
      tool_error=1
      error "checkov tool error: its records in ${1##*/} cannot be read"; return 0
    }
  else
    if [ "${quiet_warned}" -eq 0 ]; then
      quiet_warned=1
      if [ "${yq_ok}" -eq 1 ]; then
        warn "checkov: its settings hide the passed checks (quiet: true), so the files it read cannot be told: only the files yq cannot parse are listed"
      else
        warn "checkov: its settings hide the passed checks (quiet: true) and yq does not work either: nothing can be told about files it did not read"
      fi
    fi
    cp "$2" "${tmp}/norecord"
  fi
  while IFS= read -r -d '' f; do
    why="$4"
    if [ "${yq_ok}" -eq 1 ] && ! "${YQ_BIN}" e true "$3/${f}" >/dev/null 2>&1; then
      [ "$5" -eq 0 ] || why="yq cannot parse it, so Checkov drops it"
    elif [ "${has}" != true ]; then
      continue
    fi
    printf '%s\0%s\0' "${f}" "${why}" >>"${tmp}/unscanned"
  done <"${tmp}/norecord"
}
# _unread_objects JSON -- a rendered file with several objects can lose one without a word, while its records name the
# file: each of its workloads must have a record of its own. Needs the passed checks (see _unread).
_unread_objects() {
  [ "$(jq -r '[if type == "array" then .[] else . end | select(.check_type? == "kubernetes") | (.results // {}) | has("passed_checks")] | all' "$1")" = true ] || return 0
  jq -j --slurpfile o "${tmp}/objects.json" '
    def shown: tostring | explode | map(if . < 32 or . == 127 then 63 else . end) | implode;
    [(if type == "array" then .[] else . end) | select(.check_type? == "kubernetes") | (.results // {})
     | ((.passed_checks // []) + (.failed_checks // []) + (.skipped_checks // []))[]
     | {key: ((.file_path | tostring | sub("^(\\./|/)+"; "")) + " " + (.resource | tostring)), value: true}] | from_entries as $rec
    | $o[0] | keys[] as $f | .[$f] | select(length > 1) | .[]
    | select(.kind | IN("Pod", "Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "ReplicationController", "Job", "CronJob"))
    | select(.id == "" or ($rec[$f + " " + .id] | not))
    | $f, "\u0000", "Checkov did not read \(.kind)/\(.ns | shown)/\(if .name == "" then "(no name)" else .name | shown end) in it", "\u0000"' \
    "$1" >>"${tmp}/unscanned" || {
      tool_error=1
      error "checkov tool error: its records in ${1##*/} cannot be read"
    }
}
# _not_cfn PATH — PATH, relative to the repository, is not in the list of CloudFormation templates.
# A list that cannot be read is a tool error, not "no template".
_not_cfn() {
  local x
  while IFS= read -r -d '' x; do [ "${x}" != "$1" ] || return 1; done <"${tmp}/cfn" ||
    {
      tool_error=1
      error "checkov tool error: the list of CloudFormation templates cannot be read"; return 1
    }
}

# ---------- Render the charts ------------------------------------------------
# With the Helm on PATH, where ../run.sh puts the pinned one first; the chart's default values plus its ci/scan-iac.yaml when it has one, no download. Helm's exit code decides, not what it
# prints. One numbered directory per chart. The repository scan then leaves out the
# templates/ folder of every chart that rendered and of its subcharts (raw templates are no
# manifests; a committed subchart is reported through its rendered files, see the merge).
helm_state="none"
not_rendered=""
helm_bin=""
tpl_skips=()
unread=()
: >"${tmp}/missed"
if [ "${#charts[@]}" -gt 0 ]; then
  helm_bin="$(command -v helm || true)"
  helm_state="unavailable"
fi
if [ -n "${helm_bin}" ]; then
  helm_state="scanned"
  for _i in "${!charts[@]}"; do
    _c="${charts[${_i}]}"
    refuse_chart_links "${REPO_ROOT}/${_c%/}"
    mkdir -p "${tmp}/render/${_i}"
    if chart::render checkov "${REPO_ROOT}" "${_c}" "${tmp}/render/${_i}" "${tmp}/home"; then
      tpl_skips+=(--skip-path "${tpl_res[${_i}]}")
      chart::cover "${REPO_ROOT}" "${_c}" "${tmp}/render/${_i}" "${tmp}/pack/${_i}" "${tmp}/home"
      # Checkov leaves out the raw templates of this chart and of its subcharts: each must be in the render.
      _below=()
      for _d in "${all_charts[@]}"; do [[ "${_d}" != "${_c}" && "${_d}" != "${_c}charts/"* ]] || _below+=("${_d}"); done
      chart::missed "${REPO_ROOT}" "${_below[@]}" >>"${tmp}/missed"
    else
      helm_state="render-failed"
      _c="${_c%/}"
      not_rendered+="${not_rendered:+, }${_c:-.}"
    fi
  done
  : >"${tmp}/unreadable"
  for _i in "${!charts[@]}"; do
    [[ ! -d "${tmp}/render/${_i}" ]] || while IFS= read -r -d '' _f; do printf '%s/%s\0' "${_i}" "${_f}"; done < <(chart::unread "${tmp}/render/${_i}") >>"${tmp}/unreadable"
  done
  while IFS= read -r -d '' _f; do
    printf '%s\0%s\0' "${_f}" "a template that no render has; leave it out with exceptions.checkov_paths" >>"${tmp}/unscanned"
  done < <(_py kept "${REPO_ROOT}" "${tmp}" <"${tmp}/missed")
  _py rendered "${REPO_ROOT}" "${tmp}" >"${tmp}/rendered"
  (cd "${tmp}/render" && find . -type f -print0 | sed -z 's|^\./||') | chart_objects "${tmp}/render" >"${tmp}/objects.json"
  {
    IFS= read -r -d '' rendered_kind
    while IFS= read -r -d '' _f; do unread+=("${_f}"); done
  } <"${tmp}/rendered"
  [ "${#unread[@]}" -eq 0 ] || warn "checkov: ${#unread[@]} rendered file(s) not scanned (not .yaml/.yml/.json, or in a hidden folder): $(_cl "${unread[*]}")"
  for _f in ${unread[@]+"${unread[@]}"}; do printf '%s\0%s\0' "${_f}" "rendered file Checkov does not read; leave its template out with exceptions.checkov_paths" >>"${tmp}/unscanned"; done
fi

# ---------- Scan the repository, then the rendered charts --------------------
# _scan SUFFIX DIR — run Checkov (ck_args) in DIR, read its counts. A misconfiguration exits
# 1; Checkov can also abort and leave no result. The JSON is a list (one entry per
# framework that ran) or one object, and a scan that found nothing writes a bare summary;
# each entry has .summary or is the summary itself, and must carry a numeric
# resource_count. Counts are summed. Anything else is "no result".
cfn_n="$(tr -cd '\0' <"${tmp}/cfn" | wc -c)"
resource_count=0
failed_count=0
parse_count=0
ck_rc=0
tool_error=0
_scan() {
  local json="${out_abs}/checkov$1.json" rc=0 counts f=0 p=0
  scan_r=0
  _show_run checkov "${ck_args[@]}"
  (cd "$2" && run checkov "${ck_args[@]}") 2>&1 | clean_log || rc=$?
  [ "${rc}" -le "${ck_rc}" ] || ck_rc="${rc}"
  if [ -s "${json}" ] && counts="$(jq -r '[(if type == "array" then .[] else . end) | (.summary // .)] as $e
        | if ($e | length) > 0 and ($e | all(type == "object" and ((.resource_count | type) == "number"))) then
            [($e | map(.resource_count) | add), ($e | map(.failed // 0) | add), ($e | map(.parsing_errors // 0) | add)] | @tsv
          else error("unreadable") end' "${json}" 2>/dev/null)" && [[ "${counts}" =~ ^[0-9]+$'\t'[0-9]+$'\t'[0-9]+$ ]]; then
    read -r scan_r f p <<<"${counts}"
    # One line per framework instead of the whole JSON on stdout.
    jq -r --arg s "${1:+ (rendered charts)}" '(if type == "array" then .[] else . end) | "checkov \(.check_type // "scan")\($s): \((.summary // .).resource_count // 0) resource(s), \((.summary // .).failed // 0) failed, \((.summary // .).passed // 0) passed"' "${json}" >&2 || true
    # The files it names (relative to the scanned directory), and one entry for each it does not. A
    # CloudFormation parsing error counts only for a CloudFormation file: Checkov also tries every
    # YAML and JSON file as one. The list holds repository paths, so a chart scan never asks it.
    local named=0 ign=0 t pth i drop
    if jq -j --arg root "${2%/}/" '(if type == "array" then .[] else . end) | (.check_type // "") as $t | .results.parsing_errors[]?
      | $t, "\u0000", (tostring | ltrimstr($root) | sub("^(\\./|/)+"; "")), "\u0000"' "${json}" >"${tmp}/pe"; then
      while IFS= read -r -d '' t && IFS= read -r -d '' pth; do
        named=$((named + 1))
        if [ -z "$1" ] && [ "${t}" = cloudformation ] && _not_cfn "${pth}"; then
          ign=$((ign + 1)); continue
        fi
        printf '%s\0%s\0' "${pth}" "Checkov could not parse it${1:+ (rendered chart)}" >>"${tmp}/unscanned"
      done <"${tmp}/pe"
    else
      tool_error=1
      error "checkov tool error: its parsing errors in ${json##*/} cannot be read"
    fi
    # A parsing error it does not name, in a cloudformation block, is a template only when the
    # repository has one (it tries every YAML and JSON file); `quiet: true` leaves the names out.
    drop=0
    if [ "${cfn_n}" -eq 0 ]; then
      drop="$(jq '[(if type == "array" then .[] else . end) | select(.check_type? == "cloudformation")
        | (((.summary // .).parsing_errors // 0) - ([.results.parsing_errors[]?] | length)) | select(. > 0)] | add // 0' "${json}")"
    fi
    for ((i = 1; i <= p - named - drop; i++)); do
      printf '%s\0%s\0' "(not named by Checkov) #${i}" "a parsing error that Checkov does not name${1:+ (rendered chart)}" >>"${tmp}/unscanned"
    done
    [ "$((ign + drop))" -le "${p}" ] && p=$((p - ign - drop))
    [ "${p}" -eq 0 ] || warn "checkov: ${p} parsing error(s): some files were not read"
    if [ "${rc}" -gt 1 ] || { [ "${rc}" -eq 1 ] && [ "${f}" -eq 0 ]; }; then
      tool_error=1
      error "checkov tool error (exit ${rc}, ${f} failed check(s) in ${json##*/})"
    elif [ "${scan_r}" -eq 0 ] && [ "${p}" -gt 0 ]; then
      tool_error=1
      error "checkov tool error: 0 resources and ${p} parsing error(s), nothing was read"
    fi
  else
    tool_error=1
    error "checkov tool error (exit ${rc}, ${json##*/} missing or unreadable)"
  fi
  resource_count=$((resource_count + scan_r))
  failed_count=$((failed_count + f))
  parse_count=$((parse_count + p))
}
_ck_compiles "${ck_skip_paths[@]}" ${tpl_skips[@]+"${tpl_skips[@]}"}
_ck_args "" "${CK_FRAMEWORKS[@]}" "${ck_skip_paths[@]}" ${tpl_skips[@]+"${tpl_skips[@]}"}
_scan "" "${REPO_ROOT}"
# Checkov runs each framework in a worker and leaves out, with exit 0, one that died.
if [ -n "${raw_k8s}" ] && ! jq -e '[if type == "array" then .[] else . end | select(.check_type? == "kubernetes")] | length > 0' "${out_abs}/checkov.json" >/dev/null 2>&1; then
  tool_error=1
  error "checkov tool error: no kubernetes result, although $(_cl "${raw_k8s}") is a Kubernetes workload"
fi
# No terraform result: the worker died, or Checkov has no check for any of the resources. It says neither.
if ! jq -e '[if type == "array" then .[] else . end | select(.check_type? == "terraform")] | length > 0' "${out_abs}/checkov.json" >/dev/null 2>&1; then
  while IFS= read -r -d '' _f; do printf '%s\0%s\0' "${_f}" "it holds a resource, and Checkov wrote no terraform result" >>"${tmp}/unscanned"; done <"${tmp}/tf"
fi
# A raw workload file that shows in none of Checkov's records was not read.
[ "${tool_error}" -ne 0 ] || _unread "${out_abs}/checkov.json" "${tmp}/candidates" "${REPO_ROOT}" "Checkov read no resource in it" 1
# A CloudFormation template that yq cannot parse and Checkov has no record of was dropped too.
if [ "${tool_error}" -eq 0 ] && [ "${yq_ok}" -eq 1 ]; then
  if _norecord "${out_abs}/checkov.json" "${tmp}/cfn" cloudformation >"${tmp}/norecord"; then
    while IFS= read -r -d '' _f; do
      "${YQ_BIN}" e true "${REPO_ROOT}/${_f}" >/dev/null 2>&1 || printf '%s\0%s\0' "${_f}" "yq cannot parse it, so Checkov drops it" >>"${tmp}/unscanned"
    done <"${tmp}/norecord"
  else
    tool_error=1
    error "checkov tool error: its records in checkov.json cannot be read"
  fi
fi
if [ "${helm_state}" = "scanned" ]; then
  # No --skip-path here: the skipped files are already gone, and the patterns are about
  # repository paths.
  _ck_args -charts kubernetes
  _scan -charts "${tmp}/render"
  # What Checkov read, one folder for each entry of `charts`: a second render need not be the same.
  if [ -n "${SCAN_RENDER_DIR:-}" ]; then
    mkdir -p -- "${SCAN_RENDER_DIR}"
    cp -R -- "${tmp}/render/." "${SCAN_RENDER_DIR}/"
  fi
  # Checkov drops a manifest it cannot parse without a parsing error.
  if [ "${rendered_kind}" = kind=1 ] && [ "${scan_r}" -eq 0 ]; then
    tool_error=1
    error "checkov tool error: the rendered charts hold workloads, but Checkov read 0 resources from them"
  elif [ "${tool_error}" -eq 0 ]; then
    _unread "${out_abs}/checkov-charts.json" "${tmp}/rendered_workloads" "${tmp}/render" "Checkov read no resource in this rendered file; leave its template out with exceptions.checkov_paths" 0
    _unread_objects "${out_abs}/checkov-charts.json"
  fi
else
  printf '%s\n' '{"runs":[]}' >"${tmp}/iac-charts.sarif.json"
  printf '%s\n' '[]' >"${tmp}/checkov-charts.json"
  printf '%s\n' '{}' >"${tmp}/objects.json"
fi
charts_json="${tmp}/checkov-charts.json"
[ "${helm_state}" != "scanned" ] || charts_json="${out_abs}/checkov-charts.json"
# The quiet warning of either scan says this already.
if [ "${yq_ok}" -eq 0 ] && [ "${cfn_n}" -gt 0 ] && [ "${quiet_warned}" -eq 0 ]; then
  warn "checkov: yq does not work, so CloudFormation templates that Checkov drops without a word cannot be named"
fi

# ---------- What was not scanned ---------------------------------------------
# Paths and reasons are cleaned (see _cl). The report keeps 50 entries, the count all of them.
jq -n --rawfile u "${tmp}/unscanned" "${jq_clean}"'
  ($u | split("\u0000") | .[:-1]) as $a
  | [range(0; $a | length; 2) | {path: ($a[.] | clean), reason: ($a[. + 1] | clean[0:120])}]
  | unique_by(.path)' >"${tmp}/unscanned.json"
unscanned_count="$(jq 'length' "${tmp}/unscanned.json")"
if [ "${unscanned_count}" -gt 0 ] && [ "${tool_error}" -eq 0 ]; then
  warn "⚠ $(jq -r '"checkov did not scan everything: \(length) file(s) not scanned (first three: " + ([.[:3][] | "\(.path) (\(.reason))"] | join("; ")) + "). Repair the file, or leave it out with an entry in exceptions.checkov_paths."' "${tmp}/unscanned.json")"
fi

# ---------- Inline skips -----------------------------------------------------
inline_skips="$(jq -n --slurpfile r "${out_abs}/checkov.json" --slurpfile c "${charts_json}" "${jq_clean}"'
  [$r[0], $c[0] | if type == "array" then .[] else . end | .results?.skipped_checks[]? | .check_id | clean]
  | group_by(.) | map({id: .[0], count: length})' 2>/dev/null)" || inline_skips='[]'
[[ "${inline_skips}" == '[]' ]] ||
  warn "checkov: $(jq -r '"\(map(.count) | add) inline skip(s) in the project\u0027s files: " + (map("\(.id) (\(.count))") | join(", "))' <<<"${inline_skips}")"

# ---------- Verdict ----------------------------------------------------------
# In this order: ERROR for any tool error above and for a chart that did not render;
# SKIPPED when Helm is not available; RED for failed checks; INCOMPLETE for no finding but
# something not scanned; SKIPPED for nothing to scan; GREEN. The SARIF is merged below only for
# RED and GREEN, and written only when everything was scanned: code scanning closes alerts that a run no longer lists, so an upload from a
# partial or empty result would close them all.
if [ "${helm_state}" = "render-failed" ]; then
  tool_error=1
  error "helm template failed (its message is above) for: $(_cl "${not_rendered}"). Nothing is downloaded: vendor the chart's dependencies (commit them under its charts/ folder), or leave the chart out with an entry in exceptions.checkov_paths"
fi
if [ "${tool_error}" -eq 1 ]; then
  status="ERROR"
elif [ "${helm_state}" = "unavailable" ]; then
  status="SKIPPED"
  warn "SKIPPED: Helm not available, the charts were not scanned (make tools installs it); the rest: ${resource_count} resource(s), ${failed_count} failed — not uploaded"
elif [ "${failed_count}" -gt 0 ]; then
  status="RED"
elif [ "${unscanned_count}" -gt 0 ]; then
  status="INCOMPLETE"
elif [ "${resource_count}" -eq 0 ]; then
  status="SKIPPED"
  warn "SKIPPED: Checkov ran over the manifests under ${REPO_ROOT} but found 0 resources — nothing to scan here"
else
  status="GREEN"
fi

# ---------- Merge the SARIF reports --------------------------------------
# Checkov percent-encodes the uris (Python's quote, jq's @uri with `/` kept): the known files
# are encoded the same way and looked up. A repository result names a known file, or an
# existing untracked one (dropped and counted); anything else is ERROR. A rendered file
# <n>/<chart name>/<path> is <directory of chart n>/<path>, which must be a known file
# (else ERROR); under <n>/<chart name>/charts/ it is that file when known (a committed
# subchart in a directory named like it), else a dependency chart: at the Chart.yaml of
# chart n, at that dependency's line (else 1), one per rule and resource, counted.
# Suppressed results are left out. Chart results: one per rule and template, line 1, the
# resources in the message; a rendered file with several objects has one per rule and
# resource. These and the dependencies' carry the resource as their fingerprint, so that a
# new one is a new alert. One run (code scanning takes one per category): the rules are
# merged and the rule indexes dropped. No fingerprint: the upload action adds the line hash.
# Code scanning shows 5000 results of a run and rejects a run above 25000; far below here.
untracked=0
deps=0
suppressed=0
if [ "${status}" = "RED" ] || [ "${status}" = "GREEN" ]; then
  charts_dir="${out_abs}"
  [ "${helm_state}" = "scanned" ] || charts_dir="${tmp}"
  for _i in "${!charts[@]}"; do
    chart_dep_lines "${REPO_ROOT}/${charts[${_i}]}Chart.yaml" "${_i}/"
  done | jq -Rn '[inputs | split("\t") | {(.[0]): (.[1] | tonumber)}] | add // {}' >"${tmp}/deplines.json"
  if jq -n --slurpfile objs "${tmp}/objects.json" --slurpfile lines "${tmp}/deplines.json" \
    --slurpfile rs "${out_abs}/iac.sarif.json" --slurpfile rj "${out_abs}/checkov.json" \
    --slurpfile cs "${charts_dir}/iac-charts.sarif.json" --slurpfile cj "${charts_dir}/checkov-charts.json" \
    --rawfile files "${tmp}/known" --arg prefix "${git_prefix}" \
    --argjson dirs "$(jq -nc '$ARGS.positional' --args ${charts[@]+"${charts[@]}"})" \
    --argjson names "$(jq -nc '$ARGS.positional' --args ${names[@]+"${names[@]}"})" '
      def enc: @uri | gsub("%2F"; "/");
      def entries: if type == "array" then .[] else . end;
      def failed: [entries | (.summary // .).failed // 0] | add // 0;
      def results: [.runs[].results[]?];
      def open: map(select((.suppressions // []) == []));
      def uri: .locations[0].physicalLocation.artifactLocation.uri // "";
      ($files | split("\u0000") | map(select(. != "") | {key: enc, value: true}) | from_entries) as $known
      | ($dirs | map(enc)) as $d | ($names | map(enc)) as $n
      | def chart_loc: split("/") as $s
          | if ($s | length) < 3 or ($s[0] | test("^(0|[1-9][0-9]*)$") | not) then {bad: .}
            elif ($s[0] | tonumber) >= ($d | length) or $s[1] != $n[$s[0] | tonumber] then {bad: .}
            elif $s[2] == "charts" then ($d[$s[0] | tonumber] + ($s[2:] | join("/"))) as $sub
              | if ($s | length) > 4 and $known[$sub] then {repo: $sub} else {dep: .} end
            elif $known[$d[$s[0] | tonumber] + ($s[2:] | join("/"))] then {repo: ($d[$s[0] | tonumber] + ($s[2:] | join("/")))}
            else {bad: .} end;
      def repo_loc: if $known[.] then {repo: .} else {untracked: .} end;
      def place(loc): map(. + {_l: (uri | loc)});
      def kept: map(select(._l.repo) | .locations[0].physicalLocation.artifactLocation = {uri: (($prefix | enc) + ._l.repo)} | del(.ruleIndex, ._l));
      ($rs[0] | results) as $r | ($cs[0] | results) as $c
      | ($r | open | place(repo_loc)) as $rp | ($c | open | place(chart_loc)) as $cp
      | [$cj[0] | entries | .results.failed_checks[]? | (.file_path | ltrimstr("/") | enc) as $raw
          | {check_id, resource, raw: $raw, uri: ($raw | chart_loc | .repo)}] as $cf
      | ($objs[0] | with_entries(.key |= enc)) as $o
      | ($lines[0] | with_entries(.key |= enc)) as $dl
      # kind/namespace/name of a resource of Checkov, "Kind.namespace.name"; a pod of a workload has its labels after the
      # name, which change with a release; they stay when two objects of the file have that name.
      | def rid($file): . as $res | (capture("^(?<k>[^.]*)\\.(?<ns>[^.]*)\\.(?<rest>.*)$") // null)
          | if . == null then $res else . as $p
            | (if .k == "Pod" then [$o[$file][]?.name | select(. != "" and (. as $n | $p.rest == $n or ($p.rest | startswith($n + "."))))] | max_by(length) else null end) as $name
            | "\(.k)/\(.ns)/\(if ([$o[$file][]? | select(.name == $name)] | length) > 1 then .rest else $name // .rest end)" end;
        def ids($rule; $raw): [$cf[] | select(.check_id == $rule and .raw == $raw) | .resource | rid($raw)] | unique;
        def one($id; $text): .message = {text: (.message.text + $text)} | .partialFingerprints = {primaryLocationLineHash: $id};
        ($cp | map(select(._l.repo)) | group_by([.ruleId, ._l.repo]) | map(.[0] | (uri) as $raw
          | .locations[0].physicalLocation.region = {startLine: 1} | . as $x
          | if (($o[$raw] // []) | length) > 1 and (ids($x.ruleId; $raw) | length) > 0 then
              ids($x.ruleId; $raw)[] as $id | $x | one($id; " Resource: " + $id)
            else
              .message = {text: (.message.text + " Resources: " + ([$cf[] | select(.check_id == $x.ruleId and .uri == $x._l.repo) | .resource] | unique | join(", ")))}
            end)) as $cg
      # An object of a packaged dependency has no file of the project: the Chart.yaml that depends on it.
      | ($cp | map(select(._l.dep)) | group_by([.ruleId, ._l.dep]) | map(.[0] | . as $x | ($x._l.dep | split("/")) as $s | ($x._l.dep) as $raw
          | (ids($x.ruleId; $raw) | if length == 0 then [null] else . end)[] as $id | $x
          | .locations = [{physicalLocation: {artifactLocation: {uri: (($prefix | enc) + $d[$s[0] | tonumber] + "Chart.yaml")},
              region: {startLine: ($dl[$s[0] + "/" + $s[3]] // 1)}}}]
          | one($s[3] + ":" + ($id // ($s[3:] | join("/"))); (if $id then " Resource: \($id)," else "" end) + " of the packaged chart " + $s[3])
          | del(.ruleIndex, ._l)) | unique_by([.ruleId, .locations, .partialFingerprints])) as $dg
      | {suppressed: (($r + $c | length) - ($r + $c | open | length)), total: ($r + $c | open | length),
         untracked: [$rp[]._l.untracked // empty], deps: [$cp[]._l.dep // empty], bad: [$cp[]._l.bad // empty] | unique,
         agree: (($r | open | length) >= ($rj[0] | failed) and ($c | open | length) >= ($cj[0] | failed)),
         sarif: {version: "2.1.0", runs: [($rs[0].runs[0] // $cs[0].runs[0] // {tool: {driver: {name: "Checkov"}}})
           | .tool.driver.rules = ([$rs[0], $cs[0] | .runs[].tool.driver.rules[]?] | unique_by(.id))
           | .results = ($rp + $cg | kept) + $dg]}}' >"${tmp}/merged.json" 2>"${tmp}/jq.err"; then
    jq -j '.untracked | unique | map(. + "\u0000") | add // ""' "${tmp}/merged.json" | _py exists "${REPO_ROOT}" "${tmp}" >"${tmp}/missing"
    read -r total untracked deps suppressed agree kept <<<"$(jq -r '[.total, (.untracked | length), (.deps | length), .suppressed, .agree, (.sarif.runs[0].results | length)] | @tsv' "${tmp}/merged.json")"
    bad="$(jq -r '.bad | join(", ")' "${tmp}/merged.json")"
    if [ "${agree}" != "true" ]; then
      status="ERROR"
      error "checkov tool error: the SARIF disagrees with the JSON (${failed_count} failed checks, ${total} SARIF result(s), ${suppressed} suppressed): nothing is uploaded"
    elif [ -n "${bad}" ]; then
      status="ERROR"
      error "checkov tool error: rendered chart results that map to no tracked regular file: ${bad}"
    elif [ -s "${tmp}/missing" ]; then
      status="ERROR"
      error "checkov tool error: results that name no repository file: $(tr '\0' ' ' <"${tmp}/missing")"
    else
      # Something not scanned: the empty SARIF stays, so open alerts stay open. The findings are in the JSON reports.
      [ "${unscanned_count}" -gt 0 ] || jq '.sarif' "${tmp}/merged.json" >"${merged_sarif}"
      [ "${untracked}" -eq 0 ] || warn "checkov: dropped ${untracked} result(s) in files git does not track"
      [ "${deps}" -eq 0 ] || log "checkov: ${deps} result(s) of a packaged chart are reported at the Chart.yaml that depends on it"
      [ "${status}" != "RED" ] || [ "${kept}" -gt 0 ] || [ "${unscanned_count}" -gt 0 ] || warn "checkov: nothing kept (all ${total} result(s) dropped): the upload carries an empty run"
    fi
  else
    status="ERROR"
    error "checkov tool error: the SARIF is missing or invalid although the JSON was readable ($(<"${tmp}/jq.err"))"
  fi
  [ "${suppressed}" -eq 0 ] || warn "checkov: ${suppressed} suppressed result(s) left out of the SARIF (kept in the JSON reports)"
  if [ "${status}" = "RED" ]; then
    warn "checkov reported ${failed_count} misconfiguration(s) in ${resource_count} resource(s) (exit ${ck_rc})"
  elif [ "${status}" = "GREEN" ]; then
    success "iac-scan clean: ${resource_count} resource(s) scanned"
  fi
fi

jq -n \
  --arg tool "Checkov" \
  --arg frameworks "${CK_FRAMEWORKS[*]}" \
  --arg status "${status}" \
  --arg helm "${helm_state}" \
  --argjson rc "${ck_rc}" \
  --argjson resources "${resource_count}" \
  --argjson failed "${failed_count}" \
  --argjson parsing "${parse_count}" \
  --argjson dropped "${untracked}" \
  --argjson deps "${deps}" \
  --argjson suppressed "${suppressed}" \
  --argjson unread "${#unread[@]}" \
  --slurpfile unscanned "${tmp}/unscanned.json" --argjson unscanned_count "${unscanned_count}" \
  --argjson skips "${inline_skips}" \
  '{tool:$tool, framework:$frameworks, exit_code:$rc, resources_scanned:$resources, failed:$failed, parsing_errors:$parsing, dropped_results:$dropped, dependency_results:$deps, suppressed_results:$suppressed, unscanned_rendered_files:$unread, unscanned:$unscanned[0][:50], unscanned_count:$unscanned_count, inline_skips:$skips, helm:$helm, status:$status}' \
  >"${report}"
success "iac reports written: ${report}, ${merged_sarif}"

scan_exit "${status}" "${unscanned_count}"
