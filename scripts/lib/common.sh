# shellcheck shell=bash
# lib/common.sh: sourced by the scripts, never run.

# err MSG: one error line on stderr; a GitHub annotation when it runs in Actions.
err() {
  if [[ "${GITHUB_ACTIONS:-}" == true ]]; then
    printf '::error::%s: %s\n' "${0##*/}" "$*" >&2
  else
    printf '%s: %s\n' "${0##*/}" "$*" >&2
  fi
}

# die MSG: err, then exit 1.
die() {
  err "$@"
  exit 1
}
