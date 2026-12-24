#!/usr/bin/env bash
# pr-title.sh — the pull request title is a Conventional Commit: `type(scope)!: subject`, scope and `!` optional.
# A squash merge makes the title the commit message on main, and release-please reads those.
#
# Usage: PR_TITLE=... PR_BREAKING=true|false scripts/ci/pr-title.sh
#   PR_BREAKING  true when the pull request carries the breaking-change label: the title then needs the `!`.
#
# The title is untrusted text: it is read from the environment only and never printed, so it cannot become a
# workflow command or Markdown. The verdict goes to GITHUB_STEP_SUMMARY when that is set.
# Exit codes: 0 fine, 1 refused, 2 misuse.
set -Eeuo pipefail
export LC_ALL=C

types="build|chore|ci|docs|feat|fix|perf|refactor|revert|style|test"

[[ -n "${PR_TITLE+set}" && "${PR_BREAKING:-}" =~ ^(true|false)$ ]] || {
  echo "pr-title: set PR_TITLE, and PR_BREAKING to true or false" >&2
  exit 2
}

refuse() {
  echo "::error::$1"
  echo "- title refused: $1" >>"${GITHUB_STEP_SUMMARY:-/dev/null}"
  exit 1
}

pattern="^(${types})(\([a-z0-9][a-z0-9,._/-]*\))?!?: [^ ].*$"
[[ ! "${PR_TITLE}" =~ [[:cntrl:]] && "${PR_TITLE}" =~ ${pattern} ]] ||
  refuse "the pull request title is not a Conventional Commit. Use type(scope)!: subject, type one of ${types//|/, }"
marker="^[a-z]+(\([^)]*\))?!: "
[[ "${PR_BREAKING}" == false || "${PR_TITLE}" =~ ${marker} ]] ||
  refuse "the pull request carries the breaking-change label, so the title needs the breaking marker: type(scope)!: subject"
echo "- title ok" >>"${GITHUB_STEP_SUMMARY:-/dev/null}"
