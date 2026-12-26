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

# A scan must account for every template: rendered, or named as not scanned. CHART below is a chart's folder as a path of
# ROOT with its final /, empty for the root itself.

# chart::roots ROOT CHART...: print, NUL-ended, the charts to render on their own: no library chart, and none below the
# charts/ folder of a chart that is rendered (that render has it). Below a library chart nothing renders with it.
chart::roots() {
  local root="$1" chart other below
  local -a roots=()
  shift
  while IFS= read -r -d '' chart; do
    chart="${chart#*:}"
    [[ "$("${YQ_BIN:-yq}" -r '.type // ""' "${root}/${chart}Chart.yaml" 2>/dev/null || true)" != library ]] || continue
    below=0
    for other in ${roots[@]+"${roots[@]}"}; do [[ "${chart}" != "${other#:}charts/"* ]] || below=1; done
    ((below)) || roots+=(":${chart}")
  done < <(for chart in "$@"; do printf '%s:%s\0' "${#chart}" "${chart}"; done | LC_ALL=C sort -z -n)
  for chart in ${roots[@]+"${roots[@]}"}; do printf '%s\0' "${chart#:}"; done
}

# chart::cover ROOT CHART OUT WORK HOME: after CHART rendered into OUT, mark in the caller's array CHART_COVERED
# (declare -A) each template of it and of its subcharts that the render has. A template without output counts when Helm
# loads it (`helm package` holds exactly what it loads: not what .helmignore or Helm's own rules leave out), and for a
# subchart only when the render has something of that subchart: a disabled one, or one of another name, is not covered.
chart::cover() {
  local root="$1" chart="$2" out="$3" work="$4" home="$5" top="" file rel sub loaded="" packed=0
  for top in "${out}"/* "${out}"/.[!.]*; do [[ ! -d "${top}" ]] || break; done
  while IFS= read -r -d '' file; do
    rel="${file#"${root}/${chart}"}"
    [[ "${rel}" =~ ^(charts/[^/]+/)*templates/ ]] || continue
    if [[ ! -f "${top}/${rel}" ]]; then
      if ((! packed)); then
        packed=1
        mkdir -p "${work}"
        if env -i PATH="${PATH}" HOME="${home}" TMPDIR="${TMPDIR:-/tmp}" "$(command -v helm)" package "${root}/${chart%/}" \
          -d "${work}" >/dev/null 2>&1; then
          loaded="$(tar -tzf "${work}"/*.tgz | sed 's|^[^/]*/||')"
        fi
      fi
      grep -qxF -- "${rel}" <<<"${loaded}" || continue
      sub="${rel%%templates/*}"
      [[ -z "${sub}" || -n "$(find "${top}/${sub}templates" -type f 2>/dev/null)" ]] || continue
    fi
    CHART_COVERED["${chart}${rel}"]=1
  done < <(find -L "${root}/${chart}" -type f -print0)
}

# chart::missed ROOT CHART...: print, NUL-ended, the templates of these charts that CHART_COVERED lacks. Partials (_*)
# and NOTES.txt are no manifests.
chart::missed() {
  local root="$1" chart file
  shift
  for chart in "$@"; do
    [[ -d "${root}/${chart}templates" ]] || continue
    while IFS= read -r -d '' file; do
      file="${file#"${root}/"}"
      case "${file##*/}" in _* | NOTES.txt) continue ;; esac
      [[ -n "${CHART_COVERED["${file}"]:-}" ]] || printf '%s\0' "${file}"
    done < <(find -L "${root}/${chart}templates" -type f -print0)
  done
}

# chart::unread OUT: print, NUL-ended, the rendered files (paths below OUT, the chart's name first) that a scanner does
# not read: not .yaml, .yml or .json, or below a name that starts with a dot.
chart::unread() {
  local file
  while IFS= read -r -d '' file; do
    file="${file#./}"
    case "/${file}" in
      */.*) printf '%s\0' "${file}" ;;
      *.yaml | *.yml | *.json) ;;
      *) printf '%s\0' "${file}" ;;
    esac
  done < <(CDPATH='' cd -- "$1" && find . -type f -print0)
}

# chart::render TOOL ROOT CHART OUT HOME: `helm template` the chart ROOT/CHART into OUT, for a scan that the log calls
# TOOL. The values are the chart's defaults, then its ci/identity.yaml (the placeholders that the chart checks render
# with), then its ci/scan-iac.yaml, each when it has one: a deploy renders by digest and the default values have none.
# A symbolic link is never followed; no download; nothing of the caller's environment (a token) is there for a chart
# to reach. Helm's exit code decides, not what it prints. The caller has refused the chart's links out of it (link_out)
# and has warn and clean_log.
chart::render() {
  local tool="$1" root="$2" chart="${3%/}" out="$4" home="$5" name values set_ helm
  local -a with=()
  helm="$(command -v helm)" || return 127
  for name in identity scan-iac; do
    values="${root}/${chart}/ci/${name}.yaml"
    if [[ -L "${values}" || -L "${values%/*}" ]]; then
      warn "${tool}: $(clean_log <<<"${values#"${root}"/} is a symbolic link: not used to render ${chart:-.}")"
    elif [[ -f "${values}" ]]; then
      with+=(-f "${values}")
      # The file can switch a template off for this scan only: the log names what it sets.
      set_="$("${YQ_BIN:-yq}" -o=json 'explode(.)' "${values}" 2>/dev/null | jq -r '[paths((type | IN("object", "array") | not) or length == 0)
        | map(select(type == "string")) | join(".")] | unique | join(", ")')" || set_=""
      warn "${tool}: $(clean_log <<<"${chart:-.} is rendered with its ci/${name}.yaml, which sets: ${set_:-(its keys cannot be read)}")"
    fi
  done
  env -i PATH="${PATH}" HOME="${home}" TMPDIR="${TMPDIR:-/tmp}" "${helm}" template "${root}/${chart}" --output-dir "${out}" \
    ${with[@]+"${with[@]}"} 2>&1 >/dev/null | clean_log >&2
}
