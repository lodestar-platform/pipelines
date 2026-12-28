#!/usr/bin/env bash
# chart-release.sh — package the release chart, and check the package before its push.
#
# Usage: chart-release.sh package DIR NAME VERSION OUT   package the chart DIR of the current folder as
#                                                        OUT/NAME-VERSION.tgz; prints the file's sha256
#        chart-release.sh check FILE NAME VERSION SHA256 FILE has that sha256 and holds that chart and version
#                                                        KEEP_APP_VERSION=true: appVersion stays as Chart.yaml
#                                                        has it, or absent; else it is VERSION too
# `package` takes the dependencies from the committed Chart.lock and charts/ alone: nothing is downloaded.
# Needs helm and yq on PATH (YQ_BIN). Exit codes: 0 done, 1 refused or failed, 2 misuse.
set -Eeuo pipefail

own="$(CDPATH='' cd -- "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck source=scripts/lib/chart.sh
source "${own}/scripts/lib/chart.sh"
# shellcheck source=scripts/lib/sha256.sh
source "${own}/scripts/lib/sha256.sh"
yq="${YQ_BIN:-yq}"

misuse() {
  echo "chart-release: $1" >&2
  exit 2
}
fail() {
  echo "::error::$1" >&2
  exit 1
}

case "${1:-}" in
  package)
    (($# == 5)) || misuse "package DIR NAME VERSION OUT"
    dir="$2" name="$3" version="$4" out="$5"
    root="$(pwd -P)"
    app=(--app-version "${version}")
    case "${KEEP_APP_VERSION:-false}" in
      true) app=() ;;
      false) ;;
      *) misuse "KEEP_APP_VERSION is true or false" ;;
    esac
    [[ -d "${dir}" && "$(realpath -- "${dir}")" == "${root}"/* ]] || fail "${dir} is no chart folder of the project"
    link="$(chart::link_out "${dir}")" || fail "cannot look for links in ${dir}"
    [[ -z "${link}" ]] || fail "a symbolic link leaves the chart, or is its Chart.yaml: ${link#"${root}/"}"
    api="$("${yq}" -r '.apiVersion' "${dir}/Chart.yaml")" || fail "cannot read ${dir}/Chart.yaml"
    [[ "${api}" == v2 ]] || fail "${dir}/Chart.yaml needs apiVersion v2"
    needed="$("${yq}" -r '.dependencies // [] | .[] | .name' "${dir}/Chart.yaml")" ||
      fail "cannot read the dependencies of ${dir}/Chart.yaml"
    while IFS= read -r dependency; do
      [[ -n "${dependency}" ]] || continue
      vendored=0
      if [[ -f "${dir}/Chart.lock" && "${dependency}" =~ ^[A-Za-z0-9_-]+$ ]]; then
        [[ ! -f "${dir}/charts/${dependency}/Chart.yaml" ]] || vendored=1
        ! compgen -G "${dir}/charts/${dependency}-[0-9]*.tgz" >/dev/null || vendored=1
      fi
      ((vendored)) || fail "the dependency ${dependency} is not vendored: commit Chart.lock and charts/ \
(helm dependency build); a release downloads nothing"
    done <<<"${needed}"
    mkdir -p "${out}"
    home="$(mktemp -d)"
    trap 'rm -rf "${home:?}"' EXIT
    env -i PATH="${PATH}" HOME="${home}" TMPDIR="${TMPDIR:-/tmp}" "$(command -v helm)" package "${dir}" \
      --version "${version}" "${app[@]}" --destination "${out}" >&2 || fail "helm package failed"
    [[ -f "${out}/${name}-${version}.tgz" ]] || fail "helm made no ${name}-${version}.tgz"
    sha256::hash "${out}/${name}-${version}.tgz"
    ;;
  check)
    (($# == 5)) || misuse "check FILE NAME VERSION SHA256"
    file="$2" name="$3" version="$4" wanted="$5"
    [[ -f "${file}" ]] || fail "no package ${file##*/}"
    [[ "$(sha256::hash "${file}")" == "${wanted}" ]] || fail "the package is not the one that was made (sha256)"
    inside="$(tar -xzOf "${file}" "${name}/Chart.yaml")" || fail "the package holds no chart ${name}"
    found="$("${yq}" -r '.name + " " + .version' <<<"${inside}")" || fail "cannot read the package's Chart.yaml"
    [[ "${found}" == "${name} ${version}" ]] || fail "the package is ${found}, not ${name} ${version}"
    ;;
  *) misuse "package or check" ;;
esac
