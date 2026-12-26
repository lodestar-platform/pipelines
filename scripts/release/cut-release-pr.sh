#!/usr/bin/env bash
# cut-release-pr.sh — cut CHANGELOG.md on the release pull request's own branch (.github/workflows/release-please.yml).
#
# Reads the version from the branch's .release-please-manifest.json, runs scripts/release/cut_changelog.py on the
# branch's CHANGELOG.md, and commits the result to that branch through the contents API. Already cut: a notice, no
# commit. Nothing under [Unreleased]: an error, no commit; add entries on main and the next push re-runs the cut.
# The cut result is checked before the write (not empty, the new version and [Unreleased] headings, every old line
# still there); a result that fails is not written (exit 1). RELEASE_PR that is no JSON: exit 2. A missing gh, jq or
# python3: exit 127.
# Every push to main rebuilds the release pull request (always-update), so every push cuts again.
#
# Env: GH_TOKEN (the release App's token), GH_REPO (owner/repo), RELEASE_PR (release-please-action's `pr` output,
# a JSON string), CUT_DATE (optional, YYYY-MM-DD; default today, UTC).
#
# Usage: scripts/release/cut-release-pr.sh [-h|--help]   (no other argument; it reads the environment above)
# Exit codes: 0 cut and written, or already cut; 1 the manifest or the CHANGELOG cannot be read, nothing under
# [Unreleased], or the cut result failed its check; 2 RELEASE_PR is no JSON or has no headBranchName; 127 gh, jq or
# python3 is missing; a failed gh call ends the run with gh's own code.
set -Eeuo pipefail
case "${1:-}" in -h | --help)
  sed -n '2,18p' "$0"; exit 0
  ;;
esac

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/lib/common.sh
source "${here}/../lib/common.sh"
need_tool gh jq python3
if [[ -z "${GH_REPO:-}" ]]; then
  echo "::error::GH_REPO is required (owner/repo; the workflow sets it)" >&2
  exit 2
fi
: "${GH_REPO?set by the workflow}"
tmp="$(mktemp -d)"
exit_hook_add rm -rf -- "${tmp}"

summary() { [[ -z "${GITHUB_STEP_SUMMARY:-}" ]] || printf '%s\n' "$1" >>"${GITHUB_STEP_SUMMARY}"; }

branch="$(jq -r '.headBranchName // empty' <<<"${RELEASE_PR:-}")" || {
  echo "::error::RELEASE_PR is not JSON" >&2
  exit 2
}
if [[ -z "${branch}" ]]; then
  echo "::error::RELEASE_PR has no headBranchName" >&2
  exit 2
fi

raw='Accept: application/vnd.github.raw+json' # the JSON form returns an empty content above 1 MB

gh_rc=0
manifest="$(gh api -H "${raw}" "repos/${GH_REPO}/contents/.release-please-manifest.json?ref=${branch}" 2>"${tmp}/gh.err")" || gh_rc=$?
version=""
if ((gh_rc == 0)); then version="$(jq -er '.["."]' <<<"${manifest}" 2>/dev/null)" || version=""; fi
if [[ -z "${version}" ]]; then
  why="$(tr '\r\n' '  ' <"${tmp}/gh.err")"
  why="${why% }"
  ((${#why} <= 300)) || why="${why:0:300}…"
  why="${why//%/%25}" # escape for the workflow command
  echo "::error::.release-please-manifest.json on ${branch} is unreadable or has no \".\" version${why:+ (gh: ${why})}" >&2
  summary "- The changelog was not cut: \`.release-please-manifest.json\` on \`${branch}\` is unreadable or has no \`\".\"\` version."
  exit 1
fi

blob="$(gh api "repos/${GH_REPO}/contents/CHANGELOG.md?ref=${branch}" --jq .sha)"
if [[ -z "${blob}" || "${blob}" == null ]]; then
  echo "::error::CHANGELOG.md on ${branch} has no blob sha; nothing written" >&2
  exit 1
fi
gh api -H "${raw}" "repos/${GH_REPO}/contents/CHANGELOG.md?ref=${branch}" >"${tmp}/CHANGELOG.md"
cp "${tmp}/CHANGELOG.md" "${tmp}/CHANGELOG.old"

rc=0
python3 "${here}/cut_changelog.py" --version "${version}" --date "${CUT_DATE:-$(date -u +%F)}" "${tmp}/CHANGELOG.md" \
  >"${tmp}/out" 2>"${tmp}/err" || rc=$?
case "${rc}" in
  0) ;;
  3)
    echo "::notice::the changelog of ${branch} is already cut for ${version}"
    summary "- The changelog on \`${branch}\` is already cut for ${version}."
    exit 0
    ;;
  *)
    msg="$(cat "${tmp}/err")"
    echo "::error::${msg%%$'\n'*}"
    hint=""
    [[ "${msg}" != *"nothing under [Unreleased]"* ]] ||
      hint=" Add entries under \`[Unreleased]\` on \`main\`; the next push re-runs the cut."
    summary "- The changelog was not cut for ${version}: ${msg}.${hint}"
    exit 1
    ;;
esac

# The result is checked before it is written to the release branch: not empty, a line that starts with the new
# version's heading (`## [VERSION]`), a fresh [Unreleased] heading, and every old line still there, in order (blank lines, with or without blanks
# or tabs, and the new heading aside).
# shellcheck disable=SC2016 # an awk program, not a shell expression
head_awk='$0 == p || index($0, p " ") == 1'
awk 'NF' "${tmp}/CHANGELOG.old" >"${tmp}/old.lines"
awk -v p="## [${version}]" "NF && !(${head_awk})" "${tmp}/CHANGELOG.md" >"${tmp}/new.lines"
if [[ ! -s "${tmp}/CHANGELOG.md" ]] || ! awk -v p="## [${version}]" "${head_awk} { f = 1 } END { exit !f }" "${tmp}/CHANGELOG.md" ||
  ! grep -qxF '## [Unreleased]' "${tmp}/CHANGELOG.md" || ! cmp -s "${tmp}/old.lines" "${tmp}/new.lines"; then
  echo "::error::the cut changelog for ${version} is empty, incomplete or lost lines of the old file; nothing written" >&2
  summary "- The changelog was not cut for ${version}: the result failed its checks, nothing was written."
  exit 1
fi

# The body goes through a file: the base64 of the real changelog is over one argument's size limit.
base64 -w0 <"${tmp}/CHANGELOG.md" >"${tmp}/b64"
jq -n --arg message "docs: cut the changelog for ${version}" --arg sha "${blob}" --arg branch "${branch}" \
  --rawfile content "${tmp}/b64" '{message: $message, content: ($content | rtrimstr("\n")), sha: $sha, branch: $branch}' \
  >"${tmp}/body.json"
gh api -X PUT "repos/${GH_REPO}/contents/CHANGELOG.md" --input "${tmp}/body.json" >/dev/null
echo "::notice::cut the changelog for ${version} on ${branch}"
summary "- Cut the changelog for ${version} on \`${branch}\`."
