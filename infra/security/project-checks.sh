# shellcheck shell=bash
# project-checks.sh — sourced by run.sh: the checks of what a project's files may say. A pull request controls every
# one of them. Every message that holds text of the project quotes it (q), so it stays on its line.

# shellcheck disable=SC2154 # root, work, sec and own are run.sh's
q() { printf '%q' "$1"; }
bad() {
  err "$@"
  exit 2
}
say() { printf 'run.sh: %s\n' "$*" >&2; }

# there PATH: something has this name, also a folder or a link to nothing.
there() { [[ -e "$1" || -L "$1" ]]; }
readable() { [[ -f "$1" && -r "$1" ]] || bad "$2 is not a readable file: $(q "$1")"; }

# inside PATH: the file PATH leads to lies in the project.
inside() {
  local real
  real="$(realpath -- "$1" 2>/dev/null)" || return 1
  [[ "${real}" == "${root_real%/}"/* ]]
}

# project_file PATH WHAT: a file that the project chose: readable, and in the project.
project_file() {
  readable "$1" "$2"
  inside "$1" || bad "$2 leads out of the project: $(q "$1")"
}

# check_yaml FILE [TAG...]: one YAML document without a doubled key, and of one of the TAGs when any is given.
# yq's own messages are not shown: they repeat the file's text.
check_yaml() {
  local file="$1" docs tag doubled
  shift
  docs="$(yq ea '[.] | length' "${file}" 2>/dev/null)" || bad "invalid YAML: $(q "${file}")"
  [[ "${docs}" == [01] ]] || bad "more than one YAML document: $(q "${file}")"
  doubled="$(yq '[.. | select(tag == "!!map") | keys | select(length != (unique | length))] | length' "${file}" 2>/dev/null)" ||
    bad "invalid YAML: $(q "${file}")"
  [[ "${doubled:-0}" == 0 ]] || bad "a key is written twice: $(q "${file}")"
  (($#)) || return 0
  tag="$(yq '. | tag' "${file}" 2>/dev/null)" || bad "invalid YAML: $(q "${file}")"
  [[ " $* " == *" ${tag:-!!null} "* ]] || bad "not a mapping of settings: $(q "${file}")"
}

# Names of variables that steer a program; no file of the project may set one, whatever it ends in.
steering='^(SYFT|GRYPE|GRANT|LD|GIT|SEC|BASH|DOCKER|RUNNER|GITHUB|ACTIONS)_'

# check_services JSON: the services of the configuration. sbom-generate.sh builds variable names from them and
# expands those (${!name}), where a name like a[$(command)] runs the command.
check_services() {
  jq -e --arg steering "${steering}" '
    def is($re): type == "string" and test("\\A(?:" + $re + ")\\z") and (test($steering) | not);
    (.image.services // []) | type == "array"
      and all(.[]; type == "object"
        and (.name | type == "string" and test("\\A[A-Za-z_][A-Za-z0-9_]*\\z"))
        and (.env_var | is("[A-Z][A-Z0-9_]*_IMAGE"))
        and (.docker_env_var == null or (.docker_env_var | is("[A-Z][A-Z0-9_]*_IMAGE_DOCKER"))))
      and ((map(.name) | unique | length) == length)' "$1" >/dev/null 2>&1 ||
    bad "image.services: each entry needs its own name (letters, digits, _), env_var <ID>_IMAGE and, if set," \
      "docker_env_var <ID>_IMAGE_DOCKER"
}

# check_names JSON: the sourced files of the configuration are one line each.
check_names() {
  jq -e '[.image.env_file, .image.digest_file] | all(. == null or (type == "string" and (test("[[:cntrl:]]") | not)))' \
    "$1" >/dev/null 2>&1 || bad "image.env_file and image.digest_file must each be one line that names a file"
}

# check_exceptions SCRIPT JSON: what the project takes out of a scan: ids and literal paths, each with a reason. A
# Kubescape entry may name the resources it counts for. The log names those of this scan.
check_exceptions() {
  local script="$1" json="$2" key path reason
  jq -e 'def line: type == "string" and test("[^[:space:]]") and (test("[[:cntrl:]]") | not);
    def list($k; $re): (.[$k] // []) | type == "array" and all(.[]; type == "object"
      and (if $k == "kubescape" then del(.resources) else . end | keys) == ["id", "reason"]
      and (.reason | line) and (.id | type == "string" and test("\\A(?:" + $re + ")\\z")));
    (.exceptions // {}) | type == "object" and (keys - ["checkov", "checkov_paths", "kubescape", "osv"]) == []
      and list("osv"; "[A-Z][A-Z0-9]*-[A-Za-z0-9-]+") and list("checkov"; "CKV2?_[A-Z0-9]+_[0-9]+")
      and list("kubescape"; "C-[0-9]{4}")
      and ((.checkov_paths // []) | type == "array" and all(.[]; type == "object" and keys == ["path", "reason"]
        and (.reason | line) and (.path | line and (split("/") | all(. != "" and . != "." and . != "..")))))' \
    "${json}" >/dev/null 2>&1 ||
    bad "exceptions: osv, checkov and kubescape hold {id, reason} entries, checkov_paths {path, reason} ones: exact ids," \
      "plain paths from the project's root, a reason of one line"
  # Kubescape reads kind, name and namespace as regular expressions, and an empty one as any: only characters of a
  # Kubernetes name pass, and scan-k8s.sh escapes and anchors them.
  jq -e 'def word($re): type == "string" and test("\\A(?:" + $re + ")\\z");
    .exceptions.kubescape // [] | all(.[] | select(has("resources")) | .resources;
      type == "array" and length > 0 and all(.[]; type == "object" and (keys - ["kind", "name", "namespace"]) == []
        and (.kind | word("[A-Z][A-Za-z0-9]*"))
        and (.name | word("[A-Za-z0-9]([A-Za-z0-9._:-]*[A-Za-z0-9])?"))
        and ((has("namespace") | not) or (.namespace | word("[a-z0-9-]+")))))' \
    "${json}" >/dev/null 2>&1 ||
    bad "exceptions.kubescape: resources is a list, not empty, of {kind, name} and if wanted namespace, each an exact" \
      "name with no pattern characters; leave resources out to except the control for every resource"
  while IFS= read -r path; do
    there "${path}" || bad "exceptions.checkov_paths: no such file or folder: $(q "${path}")"
  done < <(jq -r '.exceptions.checkov_paths // [] | .[].path' "${json}")
  for key in osv checkov checkov_paths kubescape; do
    case "${script}:${key}" in
      scan-osv.sh:osv | scan-iac.sh:checkov* | scan-k8s.sh:kubescape) ;;
      *) continue ;;
    esac
    path="$(jq -r --arg k "${key}" '.exceptions[$k] // [] | length' "${json}")"
    ((path == 0)) || say "exceptions.${key}: ${path} left out of the scan"
    while IFS=$'\t' read -r path reason; do
      say "exceptions.${key}: $(q "${path}"), reason: $(q "${reason}")"
    done < <(jq -r --arg k "${key}" '.exceptions[$k] // [] | .[] | (.id // .path) + "\t" + .reason' "${json}")
    [[ "${key}" == kubescape ]] || continue
    while IFS= read -r path; do
      say "exceptions.${key}: ${path}"
    done < <(jq -r '.exceptions.kubescape // [] | .[] | .id as $id | .resources // [] | .[]
      | "\($id) only for kind \(.kind), name \(.name), " + (if .namespace then "namespace \(.namespace)" else "every namespace" end)' "${json}")
  done
}

# check_env_file PATH: a file that a script sources, so that its shell runs it. Only comments, blank lines and
# <ID>_IMAGE, <ID>_IMAGE_DOCKER and <ID>_IMAGE_DIGEST lines with plain values are left. A message names the file and
# the line, never the content. A file that is not there is not sourced.
check_env_file() {
  local file="$1" dir line name value n=0 ref='[A-Za-z0-9][A-Za-z0-9@:._/+-]*' LC_ALL=C
  [[ -f "${file}" ]] || return 0
  # `. name` without a slash takes the file from PATH first.
  if [[ "${file}" != */* ]]; then
    local -a dirs
    IFS=: read -r -a dirs <<<"${PATH}"
    for dir in "${dirs[@]}"; do
      [[ ! -f "${dir:-.}/${file}" || "${dir:-.}/${file}" -ef "${file}" ]] ||
        bad "$(q "${file}") is also a file on PATH, which the script would source instead"
    done
  fi
  project_file "${file}" "a file the script sources"
  [[ "$(tr -d '\0' <"${file}" | wc -c)" -eq "$(wc -c <"${file}")" ]] || bad "$(q "${file}"): holds a NUL byte"
  # shellcheck disable=SC2094 # the loop only reads the file
  while IFS= read -r line || [[ -n "${line}" ]]; do
    n=$((n + 1))
    [[ "${line}" =~ ^[[:blank:]]*(#.*)?$ ]] && continue
    name="${line%%=*}" value="${line#*=}"
    if [[ "${line}" == *=* && "${name}" =~ ^[A-Z][A-Z0-9_]*_IMAGE(_DOCKER|_DIGEST)?$ && ! "${name}" =~ ${steering} ]]; then
      case "${name}" in
        *_IMAGE_DIGEST) [[ "${value}" =~ ^(sha256:[0-9a-f]{64})?$ ]] && continue ;;
        *_IMAGE_DOCKER) [[ "${value}" =~ ^(docker:${ref})?$ ]] && continue ;;
        *) [[ "${value}" =~ ^(${ref})?$ ]] && continue ;;
      esac
    fi
    bad "$(q "${file}"): line ${n} is not a comment, a blank or an image line (see docs/README.md)"
  done <"${file}"
}

# setting EXPR: a value of the configuration, read exactly as the scripts read it (_helpers.sh, cfg).
setting() { yq -r "$1" "${CONFIG_FILE}" 2>/dev/null || true; }

# check_sourced SCRIPT [ARG...]: the files that sbom-generate.sh and generate-vex.sh source, found as they find them.
# They are left in `sourced`.
sourced=()
check_sourced() {
  local script="$1" scan digest opt arg OPTIND=1 OPTARG=""
  shift
  case "${script}" in
    sbom-generate.sh)
      scan="${SCAN_ENV_PATH:-$(setting '.image.env_file')}"
      digest="${DIGEST_ENV:-$(setting '.image.digest_file')}"
      scan="${scan:-scan.env}" digest="${digest:-image-digests.env}"
      while getopts ":R:p:O:F:s:d:qvh" opt; do
        case "${opt}" in
          s) scan="${OPTARG}" ;;
          d) digest="${OPTARG}" ;;
          h) return 0 ;;
          *) ;;
        esac
      done
      ;;
    generate-vex.sh)
      local -a words=()
      for arg in "$@"; do
        case "${arg}" in
          -h | --help) return 0 ;;
          *) words+=("${arg}") ;;
        esac
      done
      scan="${words[1]:-${SCAN_ENV_PATH:-scan.env}}"
      digest="${words[2]:-image-digests.env}"
      ;;
    *) return 0 ;;
  esac
  check_env_file "${scan}"
  check_env_file "${digest}"
  sourced=("${scan}" "${digest}")
}

# check_grype FILE: a Grype configuration that the pull request can write holds only these keys. db, registry and
# external-sources would send the scan to a database or a server of the author's choice.
check_grype() {
  local file="$1" keys
  check_yaml "${file}" '!!map' '!!null'
  keys="$(yq -o=json -I=0 '.' "${file}" 2>/dev/null |
    jq -r '(. // {}) | [keys_unsorted[] | select(IN("ignore", "fail-on", "only-fixed", "add-cpes-if-none") | not) | @json] | join(" ")' 2>/dev/null)" ||
    bad "invalid YAML: $(q "${file}")"
  [[ -z "${keys}" ]] || bad "$(q "${file}"): keys not allowed in a project's Grype configuration: $(q "${keys}")"
}

# grype_files [ARG...]: the Grype configuration scan-vulnerabilities.sh will use, checked when it can be the
# project's: every one but ours and a file of the caller outside the project.
grype_files() {
  local file="${GRYPE_CONFIG}" opt OPTIND=1 OPTARG=""
  while getopts ":s:O:l:Fc:qvh" opt; do
    case "${opt}" in
      c) file="${OPTARG}" ;;
      h) return 0 ;;
      *) ;;
    esac
  done
  [[ -f "${file}" && "${file}" != "${sec}/grype.yaml" ]] || return 0
  if [[ "${file}" != /* || "${file}" == "${root}"/* ]] || inside "${file}"; then
    check_grype "${file}"
  fi
}

# check_version SCRIPT [ARG...]: the scanner on PATH is the pinned one; another version may miss findings.
check_version() {
  local script="$1" tool spec="" opt want have out ask=version OPTIND=1 OPTARG=""
  shift
  case "${script}" in
    sbom-generate.sh) tool=syft spec=":R:p:O:F:s:d:qvh" ;;
    scan-vulnerabilities.sh) tool=grype spec=":s:O:l:Fc:qvh" ;;
    scan-licenses.sh) tool=grant spec=":s:O:c:Lqvh" ;;
    scan-osv.sh) tool=osv-scanner ask=--version ;;
    scan-iac.sh) tool=checkov ask=--version ;;
    scan-k8s.sh) tool=kubescape ;;
    scan-malware-heuristic.sh) tool=guarddog ask=--version ;;
    *) return 0 ;;
  esac
  # With -h the script prints its usage and runs nothing.
  if [[ -z "${spec}" ]]; then
    [[ "${1-}" != -h && "${1-}" != --help ]] || return 0
  else
    while getopts "${spec}" opt; do [[ "${opt}" != h ]] || return 0; done
  fi
  need_tool "${tool}"
  want="$(jq -r --arg t "${tool}" '.tools[$t] // .tools_pip[$t] // ""' "${work}/config.json")"
  # Not in the project's folder, where Checkov looks for a configuration.
  out="$(CDPATH='' cd -- "${work}" && "${tool}" "${ask}" 2>/dev/null)" || out=""
  case "${tool}" in
    checkov | guarddog) have="${out##*$'\n'}" ;; # GuardDog may log before it
    *) have="$(sed -nE 's/^(Version|osv-scanner version|Your current version is):[[:space:]]*//p' <<<"${out}")" ;;
  esac
  have="${have%%$'\n'*}"
  [[ -n "${have}" && "${have#v}" == "${want#v}" ]] && return 0
  err "${tool} on PATH reports version $(q "${have:-none}"), the pinned one is $(q "${want#v}");" \
    "install it as docs/README.md says"
  exit 127
}

# within PATH: PATH, which need not exist yet, is the project's folder or lies in it, links followed.
within() {
  local real
  real="$(realpath -m -- "$1" 2>/dev/null)" || return 1
  [[ "${real}" == "${root_real}" || "${real}" == "${root_real%/}"/* ]]
}

# project_git ARG...: git on the project's checkout, which may belong to another user (a job in a container). Its own
# reason is shown when it fails.
project_git() {
  local out
  if ! out="$(git -c safe.directory="${checkout}" -c core.fsmonitor=false "$@" 2>"${work}/git")"; then
    bad "git cannot read the project's checkout: $(q "$(head -c 400 "${work}/git")")"
  fi
  printf '%s' "${out}"
}

# in_git: the project is in a git checkout; its folder is left in `top`. A .git that git cannot read is an error.
in_git() {
  checkout="${root_real}"
  while [[ ! -e "${checkout%/}/.git" ]]; do
    [[ "${checkout}" != / ]] || return 1
    checkout="$(dirname -- "${checkout}")"
  done
  need_tool git
  top="$(project_git rev-parse --show-toplevel)" || exit 2
}

# not_committed PATH...: a run writes these files and folders, so one that git tracks was made by the author of a
# commit: a forged SBOM, or the reference of another image. Each PATH is walked as the system walks it: a commit can
# bring a link or a submodule on the way, and git does not look behind either.
not_committed() {
  local path at rest part steps
  for path in "$@"; do
    at="" rest="${path}" steps=0
    [[ "${path}" == /* ]] || at="${root_real%/}"
    while [[ -n "${rest}" ]]; do
      ((++steps < 1000)) || bad "$(q "${path}"): too many links"
      part="${rest%%/*}"
      if [[ "${rest}" == */* ]]; then rest="${rest#*/}"; else rest=""; fi
      case "${part}" in
        "" | .) ;;
        ..) at="${at%/*}" ;;
        *)
          if [[ -L "${at}/${part}" ]]; then
            refuse_tracked "${at}/${part}"
            part="$(readlink -- "${at}/${part}")"
            rest="${part}/${rest}"
            [[ "${part}" != /* ]] || at=""
          else
            at="${at}/${part}"
            [[ ! -e "${at}/.git" || "${at}" == "${top}" ]] || refuse_tracked "${at}"
          fi
          ;;
      esac
    done
    refuse_tracked "${at:-/}"
  done
}

# refuse_tracked PATH: git tracks nothing at PATH, an absolute one, or below it. Outside the checkout it is the caller's.
refuse_tracked() {
  local tracked name="${1#"${top%/}"/}"
  if [[ "$1" == "${top}" ]]; then name=.; elif [[ "${name}" == "$1" ]]; then return 0; fi
  tracked="$(project_git ls-files -- ":(top,literal)${name}")" || exit 2
  [[ -z "${tracked}" ]] || bad "$(q "${name}") is committed, but only a run may write it: remove it from the repository"
}

# check_results SCRIPT [ARG...]: the folders and files that a script takes for the results of a run before it.
check_results() {
  local script="$1" base out sboms opt arg spec="" OPTIND=1 OPTARG="" checkout top
  local -a paths=()
  shift
  base="$(jq -r '.output.base // ""' "${work}/config.json")"
  jq -e '.output.base | type == "string" and . != "" and (test("[[:cntrl:]]") | not)' "${work}/config.json" >/dev/null 2>&1 ||
    bad "output.base must be one line that names a folder"
  within "${base}" || bad "output.base leads out of the project: $(q "${base}")"
  [[ "${base}" == "$(yq -r '.output.base' "${sec}/config.yaml")" ]] || say "output.base: $(q "${base}")"
  out="${SEC_OUTPUT_DIR:-${base}}"
  case "${script}" in
    sbom-generate.sh) spec=":R:p:O:F:s:d:qvh" ;;
    scan-vulnerabilities.sh) spec=":s:O:l:Fc:qvh" ;;
    scan-licenses.sh) spec=":s:O:c:Lqvh" ;;
    generate-vex.sh)
      # its default folder is its own, not output.base
      out="${SEC_OUTPUT_DIR:-output/security}"
      for arg in "$@"; do
        case "${arg}" in
          -h | --help) return 0 ;;
          *)
            out="${arg:-${out}}"; break
            ;;
        esac
      done
      ;;
    verify-image-digest.sh)
      out="${DIGEST_ENV:-image-digests.env}"
      while (($#)); do
        case "$1" in
          --env) out="${2:-image-digests.env}" ;;
          --digest | --actual) ;;
          *) break ;; # the script refuses it
        esac
        shift "$(($# > 1 ? 2 : 1))"
      done
      ;;
    scan-osv.sh | scan-iac.sh | scan-k8s.sh | scan-malware-heuristic.sh | scan-dast.sh)
      [[ "${1-}" != -h && "${1-}" != --help ]] || return 0
      out="${1:-${out}}"
      ;;
    *) return 0 ;;
  esac
  sboms="${SBOM_DIR:-${out}/sbom}"
  if [[ -n "${spec}" && "${script}" == scan-* ]]; then out="${OUT_BASE:-${out}}"; fi
  if [[ -n "${spec}" ]]; then
    while getopts "${spec}" opt; do
      case "${script}:${opt}" in
        *:h) return 0 ;;
        *:O) out="${OPTARG}" ;;
        scan-*:s) sboms="${OPTARG}" ;;
        *) ;;
      esac
    done
  fi
  paths=("${out}")
  [[ -z "${spec}" || "${script}" != scan-* ]] || paths+=("${sboms}")
  if [[ "${script}" == sbom-generate.sh ]]; then
    paths+=(image-ref.txt)
    [[ ! -f image-ref.txt ]] || say "image-ref.txt: names the images that the environment files leave out"
  fi
  if ! in_git; then
    arg="no git checkout: a committed result cannot be told from a run's: $(q "${root}")"
    [[ "${GITHUB_ACTIONS:-}" != true ]] || bad "${arg} (actions/checkout needs git in the job's container)"
    say "${arg}"
    return 0
  fi
  not_committed "${paths[@]}" ${sourced[@]+"${sourced[@]}"}
}

# check_sboms [ARG...]: what sbom-generate.sh will list, named; nothing at all is refused.
check_sboms() {
  local opt project="" path kind value on="" line OPTIND=1 OPTARG=""
  local -a projects=()
  while getopts ":R:p:O:F:s:d:qvh" opt; do
    case "${opt}" in
      h) return 0 ;;
      p) project=true ;;
      *) ;;
    esac
  done
  line="$(jq -r '[(.image.services // [])[] | .name + "=" + .env_var] | join(" ")' "${work}/config.json")"
  say "image.services: ${line:-none}"
  jq -e '(.paths.projects // []) | type == "array" and all(.[]; type == "string" and . != "" and (test("[[:cntrl:]]") | not))' \
    "${work}/config.json" >/dev/null 2>&1 || bad "paths.projects must be a list of folders, one line each"
  mapfile -t projects < <(jq -r '(.paths.projects // [])[]' "${work}/config.json")
  for path in ${projects[@]+"${projects[@]}"}; do
    within "${path}" || bad "paths.projects leads out of the project: $(q "${path}")"
  done
  ((${#projects[@]} == 0)) || say "paths.projects:$(printf ' %q' "${projects[@]}")"
  line=""
  for kind in image project root; do
    value="SBOM_ENABLE_${kind^^}"
    value="${!value:-$(setting ".sbom.enable.${kind}")}"
    [[ "${kind}" != project || -z "${project}" ]] || value=true
    [[ -n "${value}" || "${kind}" != image ]] || value=true
    [[ "${value,,}" != true ]] || on=1
    [[ "${value,,}" == "$(yq -r ".sbom.enable.${kind}" "${sec}/config.yaml")" ]] || line+=" ${kind}=$(q "${value}")"
  done
  [[ -z "${line}" ]] || say "sbom.enable differs from the default:${line}"
  [[ -n "${on}" ]] || bad "every kind of SBOM is off (sbom.enable): nothing would be scanned"
}
