# shellcheck shell=bash
# lib/chart.sh: sourced by the scripts that render a project's Helm chart.

# chart::link_out DIR: print the first link in the chart DIR that leads out of it, or that is a Chart.yaml: a chart whose
# Chart.yaml is a link is not known as a chart to every scan. Helm follows links, so
# .Files.Get could put any file of this machine (/proc/self/environ) in the render.
chart::link_out() {
  local dir link to
  dir="$(CDPATH='' cd -- "$1" && pwd -P)" || return 1
  while IFS= read -r -d '' link; do
    to="$(realpath -- "${link}" 2>/dev/null)" || to=""
    [[ "${to}" == "${dir%/}"/* && "${link##*/}" != Chart.yaml ]] || {
      printf '%s\n' "${link}"; return 0
    }
  done < <(find "${dir}" -type l -not -path '*/.git/*' -print0)
}

# chart::render TOOL ROOT CHART OUT HOME: `helm template` the chart ROOT/CHART into OUT, for a scan that the log calls
# TOOL. The values are the chart's defaults plus its ci/scan-iac.yaml when it has one: a deploy renders by digest and the
# default values have none. A symbolic link is never followed; no download; nothing of the caller's environment (a token)
# is there for a chart to reach. Helm's exit code decides, not what it prints. The caller has refused the chart's links
# out of it (link_out) and has warn and clean_log.
chart::render() {
  local tool="$1" root="$2" chart="${3%/}" out="$4" home="$5" values set_ helm
  local -a with=()
  helm="$(command -v helm)" || return 127
  values="${root}/${chart}/ci/scan-iac.yaml"
  if [[ -L "${values}" || -L "${values%/*}" ]]; then
    warn "${tool}: $(clean_log <<<"${values#"${root}"/} is a symbolic link: not used to render ${chart:-.}")"
  elif [[ -f "${values}" ]]; then
    with=(-f "${values}")
    # The file can switch a template off for this scan only: the log names what it sets.
    set_="$("${YQ_BIN:-yq}" -o=json 'explode(.)' "${values}" 2>/dev/null | jq -r '[paths((type | IN("object", "array") | not) or length == 0)
      | map(select(type == "string")) | join(".")] | unique | join(", ")')" || set_=""
    warn "${tool}: $(clean_log <<<"${chart:-.} is rendered with its ci/scan-iac.yaml, which sets: ${set_:-(its keys cannot be read)}")"
  fi
  env -i PATH="${PATH}" HOME="${home}" TMPDIR="${TMPDIR:-/tmp}" "${helm}" template "${root}/${chart}" --output-dir "${out}" \
    ${with[@]+"${with[@]}"} 2>&1 >/dev/null | clean_log >&2
}
