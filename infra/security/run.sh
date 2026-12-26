#!/usr/bin/env bash
# run.sh — the one way to call the scanner scripts beside it for the project in PROJECT_ROOT (default: the current
# folder). The script runs in that folder, so relative paths count from it. The first seven are frozen (frozen.sha256),
# the five of the last line lie in local/.
#
# Usage: run.sh SCRIPT [ARG...]
#   SCRIPT  sbom-generate.sh, scan-vulnerabilities.sh, scan-licenses.sh, generate-vex.sh, check-ci-hardening.sh,
#           tools-install.sh, verify-image-digest.sh,
#           scan-osv.sh, scan-iac.sh, scan-k8s.sh, scan-malware-heuristic.sh or scan-dast.sh
#
# CONFIG_FILE is the default config.yaml with the project's infra/security/config.yaml over it (or the caller's
# CONFIG_FILE in its place); tools, tools_pip and dast.zap_image always come from here. GRANT_CONFIG, GRYPE_CONFIG
# and VEX_NOT_AFFECTED_LIST name the caller's file, else the project's, else the default: a file as a whole.
# A pull request controls the project's files, so project-checks.sh checks what they say before a script runs, and
# Syft reads no configuration of the project (SYFT_CONFIG).
#
# Exit codes: the script's; 2 misuse, a PROJECT_ROOT that is no folder, or a configuration file that is missing,
# unreadable or invalid; 127 a tool is missing. TERM, INT, HUP and QUIT are passed on to the script and its children.
set -Eeuo pipefail

sec="$(CDPATH='' cd -- "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
own="$(CDPATH='' cd -- "${sec}/../.." && pwd)"
# shellcheck source=/dev/null
source "${own}/scripts/lib/common.sh"

# shellcheck source=infra/security/project-checks.sh
source "${sec}/project-checks.sh"

usage() { sed -n '/^# Usage:/,/^#           scan-osv/s/^# \{0,1\}//p' "${BASH_SOURCE[0]}"; }

dir=""
case "${1-}" in
  -h | --help)
    usage; exit 0
    ;;
  sbom-generate.sh | scan-vulnerabilities.sh | scan-licenses.sh | generate-vex.sh) ;;
  check-ci-hardening.sh | tools-install.sh | verify-image-digest.sh) ;;
  scan-osv.sh | scan-iac.sh | scan-k8s.sh | scan-malware-heuristic.sh | scan-dast.sh) dir=local/ ;;
  *)
    err "unknown script: $(q "${1-}")"
    usage >&2; exit 2
    ;;
esac
script="$1"
shift

PROJECT_ROOT="${PROJECT_ROOT:-.}"
[[ -d "${PROJECT_ROOT}" ]] || bad "PROJECT_ROOT is not a folder: $(q "${PROJECT_ROOT}")"
export PATH="${own}/.tools/bin:${PATH}"
# The lint needs PyYAML, which make tools puts into the venv here.
if [[ "${script}" == check-ci-hardening.sh && -d "${own}/.tools/venv/bin" ]]; then
  export PATH="${own}/.tools/venv/bin:${PATH}"
fi
# Without yq the scripts read an empty configuration, which turns rules off without a word.
need_tool yq
need_tool jq realpath
CDPATH='' cd -- "${PROJECT_ROOT}"
root="${PWD}"
root_real="$(pwd -P)"

work="$(mktemp -d)"
trap 'rm -rf "${work}"' EXIT

# The configuration.
defaults="${sec}/config.yaml"
project=""
if [[ -n "${CONFIG_FILE+x}" ]]; then
  [[ -n "${CONFIG_FILE}" ]] || bad "CONFIG_FILE is set but empty"
  project="${CONFIG_FILE}"
  readable "${project}" CONFIG_FILE
elif there infra/security/config.yaml; then
  project=infra/security/config.yaml
  project_file "${project}" "the project's configuration"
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
    >"${work}/config.yaml" 2>/dev/null || bad "cannot merge $(q "${project}") into the default configuration"
  # Name every value of the project that is not used, and every policy value it changes. @tsv keeps one line each.
  listed='(. // {}) | [
    (.tools // {} | to_entries[] | ["tools." + .key, .value]),
    (.tools_pip // {} | to_entries[] | ["tools_pip." + .key, .value]),
    (.dast.zap_image // empty | ["dast.zap_image", .]),
    (.policy // {} | to_entries[] | ["policy." + .key, .value])
  ] | .[] | [.[0], (.[1] | tojson)] | @tsv'
  yq -o=json -I=0 '.' "${defaults}" | jq -r "${listed}" >"${work}/pinned"
  yq -o=json -I=0 'explode(.)' "${project}" 2>/dev/null | jq -r "${listed}" >"${work}/asked" 2>/dev/null ||
    bad "tools, tools_pip, dast and policy must be mappings: $(q "${project}")"
  while IFS=$'\t' read -r key value; do
    [[ -n "${key}" ]] || continue
    ! grep -qxF -- "${key}"$'\t'"${value}" "${work}/pinned" || continue
    if [[ "${key}" == policy.* ]]; then
      say "config.yaml: the project's $(q "${key}") $(q "${value}") applies"
    else
      say "config.yaml: the project's $(q "${key}") $(q "${value}") is ignored: it comes from pipelines"
    fi
  done <"${work}/asked"
  say "config.yaml: the default, with $(q "${project}") over it"
  unset RUN_DEFAULTS RUN_PROJECT
fi
export CONFIG_FILE="${work}/config.yaml"
yq -o=json -I=0 '.' "${CONFIG_FILE}" >"${work}/config.json" 2>/dev/null || bad "cannot read the merged configuration"
check_services "${work}/config.json"
check_names "${work}/config.json"
[[ -z "${dir}" ]] || check_exceptions "${script}" "${work}/config.json"

# policy VARIABLE NAME FILE: export VARIABLE as the caller's file, else the project's infra/security/FILE, else ours.
policy() {
  local var="$1" name="$2" file="$3"
  if [[ -n "${!var+x}" ]]; then
    [[ -n "${!var}" ]] || bad "${var} is set but empty"
    readable "${!var}" "${var}"
    say "${name}: $(q "${!var}") (${var})"
  elif there "infra/security/${file}"; then
    project_file "infra/security/${file}" "the project's ${name}"
    check_yaml "infra/security/${file}" "${@:4}"
    export "${var}=infra/security/${file}"
    say "${name}: the project's infra/security/${file}"
  else
    export "${var}=${sec}/${file}"
    say "${name}: the default"
  fi
}
# license.policy_file is resolved here: scan-licenses.sh would list licenses and enforce nothing for a value it takes
# for unset, so GRANT_CONFIG is always set.
[[ "${GRANT_CONFIG-}" != null ]] || bad "GRANT_CONFIG must name a file, not null"
jq -e '.license == null or (.license | type == "object" and (.policy_file == null or
  (.policy_file | type == "string" and . != "null" and (test("[[:cntrl:]]") | not))))' "${work}/config.json" >/dev/null ||
  bad "license.policy_file must be one line that names a file"
license="$(jq -r '.license.policy_file // ""' "${work}/config.json")"
if [[ -z "${GRANT_CONFIG+x}" && -n "${license}" ]]; then
  project_file "${license}" "license.policy_file"
  check_yaml "${license}" '!!map'
  export GRANT_CONFIG="${license}"
  say "grant.yaml: license.policy_file of the configuration: $(q "${license}")"
else
  policy GRANT_CONFIG grant.yaml grant.yaml '!!map'
fi
policy GRYPE_CONFIG grype.yaml grype.yaml '!!map' '!!null'
policy VEX_NOT_AFFECTED_LIST vex-not-affected.json local/vex-not-affected.json
[[ "${script}" != scan-vulnerabilities.sh ]] || grype_files "$@"

# Syft would take a configuration file of the project, which can leave packages out. SYFT_CONFIG stops the search, as
# GRYPE_CONFIG does for Grype; `grant check -c` reads no other file.
if [[ -n "${SYFT_CONFIG+x}" ]]; then
  [[ -n "${SYFT_CONFIG}" ]] || bad "SYFT_CONFIG is set but empty"
  readable "${SYFT_CONFIG}" SYFT_CONFIG
  say "syft: $(q "${SYFT_CONFIG}") (SYFT_CONFIG)"
else
  export SYFT_CONFIG="${sec}/syft.yaml"
fi
for file in .syft.yaml .syft.yml .syft/config.yaml .syft/config.yml syft.yaml .grype.yaml .grype.yml .grype/config.yaml \
  .grype/config.yml grype.yaml .grant.yaml .grant.yml .grant/config.yaml grant.yaml; do
  ! there "${file}" || say "${file} is ignored: the scanners get their configuration from run.sh"
done
# A database of the project would hide every finding.
if [[ -n "${GRYPE_DB_CACHE_DIR+x}" ]]; then
  [[ -n "${GRYPE_DB_CACHE_DIR}" ]] || bad "GRYPE_DB_CACHE_DIR is set but empty"
else
  export GRYPE_DB_CACHE_DIR="${own}/.tools/cache/grype/db"
fi
if [[ -n "${dir}" ]]; then
  : "${OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY=${own}/.tools/cache/osv}" "${KS_CACHE_DIR=${own}/.tools/cache/kubescape}"
  for var in OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY KS_CACHE_DIR; do [[ -n "${!var}" ]] || bad "${var} is set but empty"; done
  export OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY KS_CACHE_DIR
fi

check_sourced "${script}" "$@"
check_results "${script}" "$@"
[[ "${script}" != sbom-generate.sh ]] || check_sboms "$@"
check_version "${script}" "$@"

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
bash "${sec}/${dir}${script}" "$@" <&0 &
child=$!
set +m
[[ -z "${pending}" ]] || forward "${pending}" # it came before the child was recorded
while :; do
  got=0 rc=0
  wait "${child}" || rc=$?
  ((got)) || break
done
exit "${rc}"
