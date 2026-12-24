# shellcheck shell=bash
# lib/yq.sh — sourced by ci/changes.sh and ci/nested-actions-check.sh: the one check that the yq on PATH is the version
# pinned in this repository's mise.toml. Both read YAML through yq, so another yq could miscompute.
# yq::require_pinned ROOT: returns 0 for the pinned yq; otherwise prints why on stderr and returns 1.
yq::require_pinned() {
  local root="$1" pin version
  pin="$(awk -F'"' '$2 == "aqua:mikefarah/yq" {print $4}' "${root}/mise.toml")"
  [[ -n "${pin}" ]] || {
    echo "no yq pin in ${root}/mise.toml" >&2; return 1
  }
  command -v yq >/dev/null 2>&1 || {
    echo "yq is required: run make tools" >&2; return 1
  }
  version="$(yq --version 2>&1)" || {
    echo "yq --version failed: ${version}" >&2; return 1
  }
  [[ "${version}" == *" version v${pin}" ]] ||
    {
      echo "yq is '${version}', not the pinned ${pin} (mise.toml): run make tools" >&2; return 1
    }
}
