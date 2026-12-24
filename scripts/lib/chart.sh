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
