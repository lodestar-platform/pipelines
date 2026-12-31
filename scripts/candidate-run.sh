#!/usr/bin/env bash
# candidate-run.sh — tries the commit of a release pull request on a real project before the release is made.
#
# It opens a draft pull request on the project whose callers of this repository's workflows name that commit, waits for
# its runs, writes the result as the commit status `candidate` on the release pull request's head, then closes the draft
# and deletes its branch. It asks first: type the project's name. Needs gh (signed in), git (SSH to GitHub) and jq.
#
#   --project OWNER/REPO  the project to try on (default: lodestar-platform/fullstack_template)
#   -y, --yes             do not ask
#
# Environment: CANDIDATE_MINUTES (default 90), how long to wait for the runs; it counts rounds of 30 seconds.
# Exit codes: 0 green; 1 not green, refused or a step failed; 2 misuse; 129, 130, 143 interrupted.
#
# Usage: candidate-run.sh [--project OWNER/REPO] [--yes] [PR]
set -euo pipefail

SOURCE=lodestar-platform/pipelines
CALL_SECONDS=60
GIT_SECONDS=300

say() { echo "candidate-run: $*"; }
die() { # STATUS MESSAGE
  echo "candidate-run: $2" >&2
  exit "$1"
}

# Every call of gh and every git call that leaves this machine goes through these, with a time limit. During the
# clean-up `apart` puts each in a session of its own, where no key of the terminal reaches it: git and gh take the
# signals again although this shell ignores them. Without setsid, timeout without --foreground gives a process group.
apart=() foreground=(--foreground)
call_gh() { ${apart[@]+"${apart[@]}"} timeout -k 10 "${CALL_SECONDS}" gh "$@" </dev/null; }
call_git() { ${apart[@]+"${apart[@]}"} timeout ${foreground[@]+"${foreground[@]}"} -k 10 "${GIT_SECONDS}" git "$@"; }
# ask_gh ARGS: for a call that may be repeated; prints the answer of the first of 3 tries that works.
ask_gh() {
  local out
  for _ in 1 2 3; do
    if out="$(call_gh "$@")"; then
      printf '%s\n' "${out}"
      return 0
    fi
  done
  return 1
}

project=lodestar-platform/fullstack_template number="" yes=0
while (($#)); do
  case "$1" in
    -h | --help)
      sed -n '2,/^# Usage:/p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
      exit 0
      ;;
    --project)
      (($# >= 2)) || die 2 "--project needs a value"
      project="$2"
      shift 2
      ;;
    -y | --yes)
      yes=1
      shift
      ;;
    -*) die 2 "unknown option $1" ;;
    *)
      [[ -z "${number}" && "$1" =~ ^[1-9][0-9]*$ ]] || die 2 "one pull request, by its number"
      number="$1"
      shift
      ;;
  esac
done
[[ "${project}" =~ ^[A-Za-z0-9][A-Za-z0-9-]*/[A-Za-z0-9._-]+$ && ! "${project}" =~ /\.\.?$ ]] ||
  die 2 "not OWNER/REPO: ${project}"
minutes="${CANDIDATE_MINUTES:-90}"
[[ "${minutes}" =~ ^[1-9][0-9]{0,3}$ ]] || die 2 "CANDIDATE_MINUTES must be a whole number above 0"
for tool in gh git jq timeout; do
  command -v "${tool}" >/dev/null 2>&1 || die 127 "missing tool: ${tool}"
done

# status STATE DESCRIPTION: the commit status on the release pull request's head.
status() {
  local args=(api -X POST "repos/${SOURCE}/statuses/${sha}" -f "state=$1" -f context=candidate -f "description=$2")
  [[ -z "${url}" ]] || args+=(-f "target_url=${url}")
  ask_gh "${args[@]}" >/dev/null || {
    say "the status was not written. By hand:"
    printf '  gh'
    printf ' %q' "${args[@]}"
    printf '\n'
    return 1
  }
}

# Closes the draft and deletes the branch. A branch that does not hold our commit is not ours and stays.
clean_up() {
  local found failed=0
  if [[ -n "${url}" ]] && ! ask_gh pr close "${url}" >/dev/null; then
    say "the draft was not closed. By hand: gh pr close ${url}"
    failed=1
  fi
  if found="$(call_git -C "${work}/project" ls-remote --heads origin "refs/heads/${branch}")" &&
    { [[ "${found%%[[:space:]]*}" != "${commit}" ]] ||
      call_git -C "${work}/project" push --quiet origin --delete "refs/heads/${branch}"; }; then
    return "${failed}"
  fi
  say "the branch was not deleted. By hand: git push git@github.com:${project}.git --delete ${branch}"
  return 1
}

work="" sha="" url="" branch="" commit="" changing=0 verdict=error reason="the run did not finish"
finish() {
  local code=$?
  trap '' INT TERM HUP PIPE
  set +e
  # Outside the terminal's group SSH cannot ask for anything there, so it must not try.
  foreground=()
  export SSH_ASKPASS_REQUIRE=never
  if command -v setsid >/dev/null 2>&1; then
    apart=(setsid -w)
  else
    export GIT_SSH_COMMAND='ssh -o BatchMode=yes'
  fi
  if ((changing)); then
    status "${verdict}" "${reason}" || code=$((code ? code : 1))
    clean_up || code=$((code ? code : 1))
  fi
  [[ -z "${work}" ]] || rm -rf "${work:?}"
  exit "${code}"
}
# A second signal is ignored from the first one on, so the clean-up runs to its end.
stop() { # CODE
  trap '' INT TERM HUP
  verdict=error reason="the run was interrupted"
  exit "$1"
}
trap finish EXIT
trap 'stop 130' INT
trap 'stop 143' TERM
trap 'stop 129' HUP

if [[ -z "${number}" ]]; then
  found="$(ask_gh pr list --repo "${SOURCE}" --state open --limit 100 --json number,headRefName)" ||
    die 1 "cannot list the pull requests of ${SOURCE}"
  found="$(jq -r '.[] | select(.headRefName | startswith("release-please--")) | .number' <<<"${found}")"
  count="$(grep -c . <<<"${found}" || true)"
  ((count == 1)) || die 2 "${count} open release pull requests in ${SOURCE}: name one"
  number="${found}"
  [[ "${number}" =~ ^[1-9][0-9]*$ ]] || die 1 "not a pull request number: ${number}"
fi

view() { ask_gh pr view "${number}" --repo "${SOURCE}" --json state,isCrossRepository,headRefOid; }
pull="$(view)" || die 1 "cannot read pull request ${number}"
[[ "$(jq -r .state <<<"${pull}")" == OPEN ]] || die 1 "pull request ${number} is not open"
[[ "$(jq -r .isCrossRepository <<<"${pull}")" == false ]] || die 1 "pull request ${number} comes from a fork"
sha="$(jq -r .headRefOid <<<"${pull}")"
[[ "${sha}" =~ ^[0-9a-f]{40}$ ]] || die 1 "not a full commit id: ${sha}"
manifest="$(ask_gh api -H "Accept: application/vnd.github.raw+json" \
  "repos/${SOURCE}/contents/.release-please-manifest.json?ref=${sha}")" || die 1 "cannot read the manifest of ${sha}"
version="v$(jq -r '."."' <<<"${manifest}")"
[[ "${version}" =~ ^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]] || die 1 "not a release version: ${version}"

# A check named CI OK, or the CI OK of a called workflow ("ci / CI OK"). A project keeps its own CI OK beside it.
CI_OK='[.check_runs[] | select(.name == "CI OK" or (.name | endswith(" / CI OK")))]'
# checks_of REPOSITORY COMMIT: every check of the commit as {check_runs: [{name, conclusion}]}. A project with the shared CI
# has more than one page of 100. An answer that is not whole fails.
checks_of() {
  local page answer all='[]' total
  for page in 1 2 3 4 5 6 7 8 9; do
    answer="$(call_gh api "repos/$1/commits/$2/check-runs?per_page=100&page=${page}")" || return 1
    total="$(jq -er '.total_count | numbers' <<<"${answer}" 2>/dev/null)" || return 1
    all="$(jq -ces '.[0] + (.[1].check_runs | map({name, conclusion}))' <<<"${all} ${answer}" 2>/dev/null)" || return 1
    if jq -e --argjson total "${total}" 'length == $total' <<<"${all}" >/dev/null; then
      jq -c '{check_runs: .}' <<<"${all}"
      return 0
    fi
  done
  return 1
}
checks="$(checks_of "${SOURCE}" "${sha}" || checks_of "${SOURCE}" "${sha}" || checks_of "${SOURCE}" "${sha}")" ||
  die 1 "cannot read the checks of ${sha}"
jq -e "${CI_OK} | length > 0 and all(.conclusion == \"success\")" <<<"${checks}" >/dev/null ||
  die 1 "the CI of pull request ${number} is not green"

work="$(mktemp -d)"
clone="${work}/project"
call_git clone --quiet --depth 1 "git@github.com:${project}.git" "${clone}" || die 1 "cannot clone ${project}"
base="$(git -C "${clone}" symbolic-ref --short HEAD)"
[[ "${base}" =~ ^[A-Za-z0-9][A-Za-z0-9._/-]*$ ]] || die 1 "not a branch name: ${base}"
branch="candidate/pipelines-${sha:0:12}"

# USES matches the start of a `uses:` line of this repository; a comment line does not match.
USES='[[:space:]]*(-[[:space:]]+)?uses:[[:space:]]+["'\'']?lodestar-platform/pipelines/\.github/'
files=()
for file in "${clone}"/.github/workflows/*.yml "${clone}"/.github/workflows/*.yaml; do
  [[ -f "${file}" && ! -L "${file}" ]] && grep -qE "^${USES}" "${file}" && files+=("${file}")
done
# /dev/null: with no file in the list grep must not read the input.
grep -qE "^${USES}workflows/[A-Za-z0-9._-]+\.yml@" /dev/null ${files[@]+"${files[@]}"} ||
  die 1 "no caller of ${SOURCE}'s workflows in ${project}"
sed -i -E "s~^([[:space:]]*(-[[:space:]]+)?uses:[[:space:]]+)([\"']?)(lodestar-platform/pipelines/\.github/[A-Za-z0-9._/-]+)@[^[:space:]\"'#]+\3([[:space:]]+#.*)?[[:space:]]*\$~\1\3\4@${sha}\3 # ${version}~" "${files[@]}"
# No caller may keep its old reference, and no other line may have changed.
left="$(grep -hE '^[^#]*uses:[[:space:]]*["'\'']?lodestar-platform/pipelines/' "${clone}"/.github/workflows/* |
  grep -vF "@${sha}" || true)"
[[ -z "${left}" ]] || die 1 "cannot rewrite this line of ${project}: ${left}"
other="$(git -C "${clone}" diff --no-color -U0 | grep -E '^[+-]' | grep -vE '^(\+\+\+|---) ' |
  grep -vE "^[+-]${USES}" || true)"
[[ -z "${other}" ]] || die 1 "a line that is no caller would change: ${other}"
! git -C "${clone}" diff --quiet || die 1 "${project} already names ${sha}"

found="$(call_git -C "${clone}" ls-remote --heads origin "refs/heads/${branch}")" || die 1 "cannot ask ${project}"
[[ -z "${found}" ]] || die 1 "the branch ${branch} exists in ${project}"

say "project: ${project}"
say "branch:  ${branch}, with a draft pull request that is closed and deleted at the end"
say "commit:  ${sha} (${version})"
say "status:  candidate, on pull request ${number} of ${SOURCE}"
git -C "${clone}" --no-pager diff --stat
if ((! yes)); then
  [[ -t 0 ]] || die 1 "no terminal to ask on: nothing was changed (--yes skips the question)"
  read -r -p "Type ${project} to go on: " answer || answer=""
  [[ "${answer}" == "${project}" ]] || die 1 "not confirmed: nothing was changed"
fi

# The author is the login's noreply address, never the address of the git configuration.
user="$(ask_gh api user)" || die 1 "cannot read the login"
id="$(jq -r .id <<<"${user}")" login="$(jq -r .login <<<"${user}")"
[[ "${id}" =~ ^[0-9]+$ && "${login}" =~ ^[A-Za-z0-9-]+$ ]] || die 1 "not a login: ${login}"
email="${id}+${login}@users.noreply.github.com"
title="chore(ci): try pipelines ${version} before its release"
git -C "${clone}" switch --quiet -c "${branch}"
GIT_AUTHOR_NAME="${login}" GIT_AUTHOR_EMAIL="${email}" GIT_COMMITTER_NAME="${login}" GIT_COMMITTER_EMAIL="${email}" \
  git -C "${clone}" -c commit.gpgsign=false commit --quiet --all -m "${title}"
commit="$(git -C "${clone}" rev-parse HEAD)"

changing=1
reason="the draft pull request could not be made"
call_git -C "${clone}" push --quiet origin "refs/heads/${branch}" || die 1 "the push failed"
status pending "waiting for the runs on ${project}" || die 1 "cannot write on ${SOURCE}"
# Not repeated: a second try could open a second draft. Deleting the branch closes one that was opened unanswered.
url="$(call_gh pr create --repo "${project}" --head "${branch}" --base "${base}" --draft --title "${title}" \
  --body "A trial of ${SOURCE} at ${sha} (${version}) before its release. It is closed unmerged.")" || url=""
[[ "${url}" =~ ^https://github\.com/${project}/pull/[0-9]+$ ]] || {
  url=""
  die 1 "the draft pull request was not opened"
}
say "draft: ${url}"

# One look at the runs of the commit: prints open (also: no answer), green, red or missing, and on a second line why.
look() {
  local answer found
  seen=open why="" # not local: the trap prints them after the function ended
  trap 'printf "%s\n%s\n" "${seen}" "${why}"' EXIT
  answer="$(call_gh api "repos/${project}/actions/runs?head_sha=${commit}&per_page=100")" || return 0
  # An answer that is not whole is no answer.
  jq -e '(.workflow_runs | length) > 0 and .total_count == (.workflow_runs | length)
    and all(.workflow_runs[]; .status == "completed")' <<<"${answer}" >/dev/null 2>&1 || return 0
  found="$(checks_of "${project}" "${commit}")" || return 0
  if ! jq -e 'all(.workflow_runs[]; .conclusion == "success" or .conclusion == "skipped")' <<<"${answer}" >/dev/null; then
    seen=red why="a run is red"
  elif jq -e "${CI_OK} | any(.name | endswith(\" / CI OK\")) | not" <<<"${found}" >/dev/null; then
    seen=missing why="there is no CI OK check of a called workflow"
  elif ! jq -e "${CI_OK} | all(.conclusion == \"success\")" <<<"${found}" >/dev/null; then
    seen=red why="a CI OK check is not successful"
  elif ! jq -e --arg path "${SOURCE}/.github/workflows/reusable-ci.yml@" --arg sha "${sha}" 'any(.workflow_runs[];
    .conclusion == "success" and any(.referenced_workflows[]?; (.path | startswith($path)) and .sha == $sha))' \
    <<<"${answer}" >/dev/null; then
    seen=red why="no successful run called reusable-ci.yml at the candidate's commit"
  else
    seen=green why="every run passed, CI OK too"
  fi
}

reason="no result after ${minutes} minutes"
# A verdict counts when it holds in 2 rounds in a row (a run may appear late); a missing CI OK, in 4.
round=0 held=0 last=""
while :; do
  round=$((round + 1))
  # In a child, and no $( ) in this loop: a signal that arrives while bash 5.2 reads a $( ) is lost ("trap: unexpected EOF").
  (look) >"${work}/look" &
  wait "$!" || true
  { read -r seen && read -r why; } <"${work}/look" || seen=open why=""
  [[ "${seen}" == "${last}" ]] || held=0
  last="${seen}" held=$((held + 1))
  if [[ "${seen}" == green || "${seen}" == red ]] && ((held >= 2)); then break; fi
  if [[ "${seen}" == missing ]] && ((held >= 4)); then break; fi
  ((round < minutes * 2)) || die 1 "${reason}"
  sleep 30
done
reason="${why}"
[[ "${seen}" == green ]] || verdict=failure

moved=0
if ! pull="$(view)" || [[ "$(jq -r .headRefOid <<<"${pull}")" != "${sha}" ]]; then
  moved=1
  reason="for the old commit: the pull request moved or could not be read; ${why}"
fi
# success only for a head that was seen unchanged.
[[ "${seen}" != green ]] || ((moved)) || verdict=success
if [[ "${seen}" == green ]]; then say "green: ${why}"; else say "red: ${why}"; fi
((! moved)) || say "this result is for the old commit ${sha}: run it again"
[[ "${seen}" == green ]] && ((! moved)) || exit 1
