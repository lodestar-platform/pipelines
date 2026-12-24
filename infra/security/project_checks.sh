# shellcheck shell=bash
# project_checks.sh — sourced by run.sh: the checks of what a project's files may say. A pull request controls every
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
  local script="$1" tool spec opt want have out OPTIND=1 OPTARG=""
  shift
  case "${script}" in
    sbom-generate.sh) tool=syft spec=":R:p:O:F:s:d:qvh" ;;
    scan-vulnerabilities.sh) tool=grype spec=":s:O:l:Fc:qvh" ;;
    scan-licenses.sh) tool=grant spec=":s:O:c:Lqvh" ;;
    *) return 0 ;;
  esac
  while getopts "${spec}" opt; do
    [[ "${opt}" != h ]] || return 0 # the script prints its usage and runs nothing
  done
  need_tool "${tool}"
  want="$(jq -r ".tools.${tool} // \"\"" "${work}/config.json")"
  out="$("${tool}" version 2>/dev/null)" || out=""
  have="$(sed -n 's/^Version:[[:space:]]*//p' <<<"${out}")"
  have="${have%%$'\n'*}"
  [[ -n "${have}" && "${have#v}" == "${want#v}" ]] && return 0
  err "${tool} on PATH reports version $(q "${have:-none}"), the pinned one is $(q "${want#v}");" \
    "install it with run.sh tools-install.sh"
  exit 127
}
