#!/usr/bin/env bash
# run.sh — the one way to call the frozen scanner scripts beside it (frozen.sha256) for the project in PROJECT_ROOT
# (default: the current folder). The script runs in that folder, so relative paths count from it.
#
# Usage: run.sh SCRIPT [ARG...]
#   SCRIPT  sbom-generate.sh, scan-vulnerabilities.sh, scan-licenses.sh, generate-vex.sh, check-ci-hardening.sh,
#           tools-install.sh or verify-image-digest.sh
#
# CONFIG_FILE is the default config.yaml with the project's infra/security/config.yaml over it (or the caller's
# CONFIG_FILE in its place); tools, tools_pip and dast.zap_image always come from here. GRANT_CONFIG, GRYPE_CONFIG
# and VEX_NOT_AFFECTED_LIST name the caller's file, else the project's, else the default: a file as a whole.
#
# Exit codes: the script's; 2 misuse, a PROJECT_ROOT that is no folder, or a configuration file that is missing,
# unreadable or invalid; 127 a tool is missing. TERM, INT, HUP and QUIT are passed on to the script and its children.
set -Eeuo pipefail

sec="$(CDPATH='' cd -- "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
own="$(CDPATH='' cd -- "${sec}/../.." && pwd)"
# shellcheck source=/dev/null
source "${own}/scripts/lib/common.sh"

usage() { sed -n '/^# Usage:/,/^#           tools-install/s/^# \{0,1\}//p' "${BASH_SOURCE[0]}"; }
bad() {
  err "$@"
  exit 2
}
say() { printf 'run.sh: %s\n' "$*" >&2; }

case "${1-}" in
  -h | --help)
    usage; exit 0
    ;;
  sbom-generate.sh | scan-vulnerabilities.sh | scan-licenses.sh | generate-vex.sh) ;;
  check-ci-hardening.sh | tools-install.sh | verify-image-digest.sh) ;;
  *)
    err "unknown script: ${1-}"
    usage >&2; exit 2
    ;;
esac
script="$1"
shift

PROJECT_ROOT="${PROJECT_ROOT:-.}"
[[ -d "${PROJECT_ROOT}" ]] || bad "PROJECT_ROOT is not a folder: ${PROJECT_ROOT}"
export PATH="${own}/.tools/bin:${PATH}"
# The lint needs PyYAML, which make tools puts into the venv here.
if [[ "${script}" == check-ci-hardening.sh && -d "${own}/.tools/venv/bin" ]]; then
  export PATH="${own}/.tools/venv/bin:${PATH}"
fi
# Without yq the scripts read an empty configuration, which turns rules off without a word.
need_tool yq
CDPATH='' cd -- "${PROJECT_ROOT}"
root="${PWD}"

work="$(mktemp -d)"
trap 'rm -rf "${work}"' EXIT

# there PATH: something has this name, also a folder or a link to nothing.
there() { [[ -e "$1" || -L "$1" ]]; }
readable() { [[ -f "$1" && -r "$1" ]] || bad "$2 is not a readable file: $1"; }

# check_yaml FILE [TAG...]: one YAML document without a doubled key, and of one of the TAGs when any is given.
check_yaml() {
  local file="$1" docs tag doubled
  shift
  docs="$(yq ea '[.] | length' "${file}")" || bad "invalid YAML: ${file}"
  [[ "${docs}" == [01] ]] || bad "more than one YAML document: ${file}"
  doubled="$(yq '[.. | select(tag == "!!map") | keys | select(length != (unique | length))] | length' "${file}")" ||
    bad "invalid YAML: ${file}"
  [[ "${doubled:-0}" == 0 ]] || bad "a key is written twice: ${file}"
  (($#)) || return 0
  tag="$(yq '. | tag' "${file}")" || bad "invalid YAML: ${file}"
  [[ " $* " == *" ${tag:-!!null} "* ]] || bad "not a mapping of settings: ${file}"
}

# The configuration.
defaults="${sec}/config.yaml"
project=""
if [[ -n "${CONFIG_FILE+x}" ]]; then
  [[ -n "${CONFIG_FILE}" ]] || bad "CONFIG_FILE is set but empty"
  project="${CONFIG_FILE}"
  readable "${project}" CONFIG_FILE
elif there infra/security/config.yaml; then
  project=infra/security/config.yaml
  readable "${project}" "the project's configuration"
fi
if [[ -z "${project}" ]]; then
  cp "${defaults}" "${work}/config.yaml"
  say "config.yaml: the default"
else
  check_yaml "${project}" '!!map' '!!null'
  export RUN_DEFAULTS="${defaults}" RUN_PROJECT="${project}"
  # shellcheck disable=SC2016 # $d and $p are yq's
  yq -n 'load(strenv(RUN_DEFAULTS)) as $d | ((load(strenv(RUN_PROJECT)) // {}) | explode(.)) as $p
    | ($d * $p) | .tools = $d.tools | .tools_pip = $d.tools_pip | .dast.zap_image = $d.dast.zap_image' \
    >"${work}/config.yaml" || bad "cannot merge ${project} into the default configuration"
  # Name every value of the project that is not used.
  pinned='explode(.) | ((.tools // {} | to_entries | .[] | "tools." + .key + "\t" + (.value | @json)),
    (.tools_pip // {} | to_entries | .[] | "tools_pip." + .key + "\t" + (.value | @json)),
    (.dast.zap_image // "" | select(. != "") | "dast.zap_image\t" + @json))'
  yq -r "${pinned}" "${defaults}" >"${work}/pinned"
  yq -r "${pinned}" "${project}" >"${work}/asked" ||
    bad "tools, tools_pip and dast must be mappings: ${project}"
  while IFS=$'\t' read -r key value; do
    [[ -z "${key}" ]] || grep -qxF -- "${key}"$'\t'"${value}" "${work}/pinned" ||
      say "config.yaml: the project's ${key} ${value} is ignored: it comes from pipelines"
  done <"${work}/asked"
  say "config.yaml: the default, with ${project} over it"
  unset RUN_DEFAULTS RUN_PROJECT
fi
export CONFIG_FILE="${work}/config.yaml"

# policy VARIABLE NAME FILE: export VARIABLE as the caller's file, else the project's infra/security/FILE, else ours.
policy() {
  local var="$1" name="$2" file="$3"
  if [[ -n "${!var+x}" ]]; then
    [[ -n "${!var}" ]] || bad "${var} is set but empty"
    readable "${!var}" "${var}"
    say "${name}: ${!var} (${var})"
  elif there "infra/security/${file}"; then
    readable "infra/security/${file}" "the project's ${name}"
    check_yaml "infra/security/${file}"
    export "${var}=infra/security/${file}"
    say "${name}: the project's infra/security/${file}"
  else
    export "${var}=${sec}/${file}"
    say "${name}: the default"
  fi
}
# scan-licenses.sh reads license.policy_file itself, when GRANT_CONFIG is not set.
license="$(yq -r '.license.policy_file // ""' "${CONFIG_FILE}")"
if [[ -z "${GRANT_CONFIG+x}" && -n "${license}" ]]; then
  say "grant.yaml: license.policy_file of the configuration: ${license}"
else
  policy GRANT_CONFIG grant.yaml grant.yaml
fi
policy GRYPE_CONFIG grype.yaml grype.yaml
policy VEX_NOT_AFFECTED_LIST vex-not-affected.json local/vex-not-affected.json

# Without a root the lint would check the repository it lies in: this one, not the project.
if [[ "${script}" == check-ci-hardening.sh ]]; then
  if (($# == 0)); then
    set -- "${root}"
  elif [[ -z "$1" ]]; then
    set -- "${root}" "${@:2}"
  fi
fi

# The script gets its own process group (set -m), so a signal reaches its children too and INT is not ignored.
# Such a group may not read the terminal; no script here needs to.
[[ ! -t 0 ]] || exec </dev/null
child="" pending="" got=0
forward() {
  got=1 pending="$1"
  [[ -z "${child}" ]] || kill -s "$1" -- "-${child}" 2>/dev/null || true
}
for sig in HUP INT QUIT TERM; do
  # shellcheck disable=SC2064 # the name is expanded now
  trap "forward ${sig}" "${sig}"
done
set -m
bash "${sec}/${script}" "$@" <&0 &
child=$!
set +m
[[ -z "${pending}" ]] || forward "${pending}" # it came before the child was recorded
while :; do
  got=0 rc=0
  wait "${child}" || rc=$?
  ((got)) || break
done
exit "${rc}"
