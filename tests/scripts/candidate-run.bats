#!/usr/bin/env bats
# scripts/candidate-run.sh. gh is a stand-in; git is real, but its clone goes to a local bare repository.

bats_require_minimum_version 1.5.0

setup() {
  script="${BATS_TEST_DIRNAME}/../../scripts/candidate-run.sh"
  unset GITHUB_ACTIONS CANDIDATE_MINUTES
  export STUB_DIR="${BATS_TEST_TMPDIR}/stub" HOME="${BATS_TEST_TMPDIR}/home" TMPDIR="${BATS_TEST_TMPDIR}/tmp"
  export GIT_CONFIG_NOSYSTEM=1 XDG_CONFIG_HOME="${BATS_TEST_TMPDIR}/xdg"
  mkdir -p "${STUB_DIR}" "${HOME}" "${TMPDIR}" "${BATS_TEST_TMPDIR}/bin"
  printf '[user]\n\tname = Someone\n\temail = private@example.org\n' >"${HOME}/.gitconfig"
  STUB_GIT="$(command -v git)"
  export STUB_GIT STUB_REMOTE="${BATS_TEST_TMPDIR}/remote.git"
  sha=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
  branch=candidate/pipelines-aaaaaaaaaaaa
  project=lodestar-platform/fullstack_template
  answers
  stubs
  remote_project <<'YAML'
name: CI
on: [pull_request]
jobs:
  ci:
    uses: lodestar-platform/pipelines/.github/workflows/reusable-ci.yml@v0.9.0
YAML
  export PATH="${BATS_TEST_TMPDIR}/bin:${PATH}"
}

# What GitHub answers; a test overwrites one file.
answers() {
  echo '[{"number":7,"headRefName":"release-please--branches--main"},{"number":8,"headRefName":"feat/x"}]' \
    >"${STUB_DIR}/list.json"
  pull OPEN false "${sha}" >"${STUB_DIR}/view.json"
  echo '{".":"1.2.3"}' >"${STUB_DIR}/manifest.json"
  checks '{"name":"CI OK","status":"completed","conclusion":"success"}' >"${STUB_DIR}/release-checks.json"
  checks '{"name":"ci / CI OK","status":"completed","conclusion":"success"}' >"${STUB_DIR}/checks.json"
  runs "$(called "${sha}")" '{"status":"completed","conclusion":"skipped"}' >"${STUB_DIR}/runs.json"
}
# called SHA [WORKFLOW]: a successful run that called this shared workflow at SHA.
called() {
  local path="lodestar-platform/pipelines/.github/workflows/${2:-reusable-ci.yml}@$1"
  printf '{"status":"completed","conclusion":"success","referenced_workflows":[{"path":"%s","sha":"%s"}]}' "${path}" "$1"
}
pull() { printf '{"number":7,"state":"%s","isCrossRepository":%s,"headRefOid":"%s"}\n' "$@"; }
list() {
  local IFS=,
  printf '{"total_count":%s,"%s":[%s]}\n' "$(($# - 1))" "$1" "${*:2}"
}
checks() { list check_runs "$@"; }
runs() { list workflow_runs "$@"; }

stubs() {
  cat >"${BATS_TEST_TMPDIR}/bin/gh" <<'STUB'
#!/usr/bin/env bash
printf 'gh %s\n' "$*" >>"${STUB_DIR}/calls"
case "$*" in
  "pr list "*) key=list ;;
  "pr view "*) key=view ;;
  "pr create "*) key=create ;;
  "pr close "*) key=close ;;
  "api user") key=user ;;
  *statuses/*) key=status ;;
  *contents/*) key=manifest ;;
  *pipelines/commits/*) key=release-checks ;;
  */check-runs*) key=checks ;;
  */actions/runs*) key=runs ;;
  *) exit 99 ;;
esac
count="$(cat "${STUB_DIR}/n-${key}" 2>/dev/null || echo 0)"
echo "$((count + 1))" >"${STUB_DIR}/n-${key}"
# fail-KEY / hang-KEY hold how many calls of that kind fail or hang.
((count >= $(cat "${STUB_DIR}/fail-${key}" 2>/dev/null || echo 0))) || { echo "HTTP 502" >&2; exit 1; }
((count >= $(cat "${STUB_DIR}/hang-${key}" 2>/dev/null || echo 0))) || exec /usr/bin/sleep 20
# block-KEY, or block-KEY-N for the Nth such call. Like gh and git, the wait takes the signals again.
for name in "${key}" "${key}-$((count + 1))"; do
  [[ ! -e "${STUB_DIR}/block-${name}" ]] || bash "${STUB_DIR}/../bin/blocked" "${name}" || exit 1
done
case "${key}" in
  create) echo "https://github.com/lodestar-platform/fullstack_template/pull/99" ;;
  user) echo '{"id":4242,"login":"octo"}' ;;
  close | status) ;;
  view) cat "${STUB_DIR}/view-$((count + 1)).json" 2>/dev/null || cat "${STUB_DIR}/view.json" ;;
  *)
    all="$*" page=""
    [[ "${all}" != *"&page="[2-9]* ]] || page="-page${all##*&page=}"
    cat "${STUB_DIR}/${key}${page}.json"
    ;;
esac
STUB
  # blocked NAME: say that the call started, then wait until the test removes block-NAME. A signal ends it.
  cat >"${BATS_TEST_TMPDIR}/bin/blocked" <<'STUB'
exec env --default-signal=INT,TERM,HUP bash -c '
  : >"${STUB_DIR}/in-$1"
  for _ in {1..200}; do
    [[ -e "${STUB_DIR}/block-$1" ]] || exit 0
    /usr/bin/sleep 0.05
  done' blocked "$1"
STUB
  cat >"${BATS_TEST_TMPDIR}/bin/git" <<'STUB'
#!/usr/bin/env bash
case " $* " in
  *" clone "* | *" push "* | *" ls-remote "*) printf 'git %s\n' "$*" >>"${STUB_DIR}/calls" ;;
esac
if [[ " $* " == *" push "* && " $* " == *" --delete "* && -e "${STUB_DIR}/fail-delete" ]]; then exit 1; fi
if [[ " $* " == *" --delete "* && -e "${STUB_DIR}/block-delete" ]]; then
  bash "${STUB_DIR}/../bin/blocked" delete || exit 1
fi
args=()
for arg in "$@"; do
  [[ "${arg}" != git@github.com:* ]] || arg="file://${STUB_REMOTE}"
  args+=("${arg}")
done
exec "${STUB_GIT}" "${args[@]}"
STUB
  # One second in place of the real limit; the arguments are `[--foreground] -k N LIMIT COMMAND…`.
  cat >"${BATS_TEST_TMPDIR}/bin/timeout" <<'STUB'
#!/usr/bin/env bash
foreground=()
[[ "$1" != --foreground ]] || { foreground=("$1") && shift; }
shift 3
exec /usr/bin/timeout ${foreground[@]+"${foreground[@]}"} -k 1 2 "$@"
STUB
  cat >"${BATS_TEST_TMPDIR}/bin/sleep" <<'STUB'
#!/usr/bin/env bash
: >"${STUB_DIR}/waiting"
exec /usr/bin/sleep 0.05
STUB
  chmod +x "${BATS_TEST_TMPDIR}/bin/"*
}

# remote_project <CI.YML [SECOND.YML-TEXT]: a new bare repository with these workflows on main.
remote_project() {
  local seed="${BATS_TEST_TMPDIR}/seed"
  rm -rf "${seed:?}" "${STUB_REMOTE:?}"
  "${STUB_GIT}" init -q -b main "${seed}"
  mkdir -p "${seed}/.github/workflows"
  cat >"${seed}/.github/workflows/ci.yml"
  [[ -z "${1:-}" ]] || printf '%s\n' "$1" >"${seed}/.github/workflows/second.yaml"
  "${STUB_GIT}" -C "${seed}" add .github
  "${STUB_GIT}" -C "${seed}" -c user.name=seed -c user.email=seed@example.org commit -qm seed
  "${STUB_GIT}" clone -q --bare "${seed}" "${STUB_REMOTE}"
  # Keep what a push brought, so that a test can read the candidate after its branch is deleted.
  # shellcheck disable=SC2016 # the hook expands them, not this shell
  printf '#!/bin/sh\nwhile read -r old new ref; do case "$new" in *[!0]*) echo "$new" >"%s/pushed" ;; esac; done\n' \
    "${STUB_DIR}" >"${STUB_REMOTE}/hooks/post-receive"
  chmod +x "${STUB_REMOTE}/hooks/post-receive"
}

candidate() { run bash "${script}" --yes "$@"; }
calls() { cat "${STUB_DIR}/calls"; }
states() { sed -n 's/^gh api -X POST .*statuses.* -f state=\([a-z]*\).*/\1/p' "${STUB_DIR}/calls" | tr '\n' ' '; }
branch_left() { "${STUB_GIT}" -C "${STUB_REMOTE}" rev-parse -q --verify "refs/heads/${branch}" >/dev/null; }
pushed_file() { "${STUB_GIT}" -C "${STUB_REMOTE}" show "$(cat "${STUB_DIR}/pushed"):.github/workflows/$1"; }
untouched() {
  [[ ! -e "${STUB_DIR}/pushed" && ! -e "${STUB_DIR}/n-status" && ! -e "${STUB_DIR}/n-create" ]]
}
cleaned() {
  grep -q '^gh pr close https://github.com/lodestar-platform/fullstack_template/pull/99' "${STUB_DIR}/calls"
  ! branch_left || return 1
  [ -z "$(ls -A "${TMPDIR}")" ]
}

@test "candidate-run: the green path" {
  candidate
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"${project}"* && "${output}" == *"${branch}"* && "${output}" == *"green"* ]]
  [ "$(states)" = "pending success " ]
  cleaned
  want="pr list|pr view|contents|pipelines/commits|clone|ls-remote|api user|push|state=pending|pr create"
  want+="|actions/runs|check-runs|actions/runs|check-runs|pr view|state=success|pr close|ls-remote|--delete"
  i=0
  IFS='|' read -r -a order <<<"${want}"
  while IFS= read -r line; do
    [[ "${line}" == *"${order[i]:-none}"* ]] || { echo "call $i is not ${order[i]:-none}: ${line}"; false; }
    i=$((i + 1))
  done <"${STUB_DIR}/calls"
  [ "${i}" -eq "${#order[@]}" ]
  calls | grep -q "git .*clone .*--depth 1 .*git@github.com:${project}.git"
  calls | grep -q "statuses/${sha} -f state=success -f context=candidate .*target_url=https://github.com/.*/pull/99"
  calls | grep -q "pr create --repo ${project} --head ${branch} --base main --draft"
  run "${STUB_GIT}" -C "${STUB_REMOTE}" log -1 --format='%ae %ce' "$(cat "${STUB_DIR}/pushed")"
  [ "${output}" = "4242+octo@users.noreply.github.com 4242+octo@users.noreply.github.com" ]
  run pushed_file ci.yml
  [ "${lines[4]}" = "    uses: lodestar-platform/pipelines/.github/workflows/reusable-ci.yml@${sha} # v1.2.3" ]
}

@test "candidate-run: comments, quotes, a second file, and lines that must not change" {
  local p=lodestar-platform/pipelines/.github
  remote_project "jobs:
  c:
    uses: ${p}/workflows/reusable-chart.yml@v0.9.0   # the chart
    steps:
      - uses: ${p}/actions/check-chart@v0.9.0
      - uses: actions/checkout@v7 # other" <<YAML
# uses: ${p}/workflows/reusable-ci.yml@v0.1.0
jobs:
  a:
    uses: "${p}/workflows/reusable-ci.yml@v0.9.0"
  b:
    uses: '${p}/workflows/reusable-ci.yml@v0.9.0' # old
    with:
      text: ${p}/workflows/reusable-ci.yml@v0.9.0
YAML
  candidate
  [ "${status}" -eq 0 ]
  run pushed_file ci.yml
  [ "${lines[0]}" = "# uses: ${p}/workflows/reusable-ci.yml@v0.1.0" ]
  [ "${lines[3]}" = "    uses: \"${p}/workflows/reusable-ci.yml@${sha}\" # v1.2.3" ]
  [ "${lines[5]}" = "    uses: '${p}/workflows/reusable-ci.yml@${sha}' # v1.2.3" ]
  [ "${lines[7]}" = "      text: ${p}/workflows/reusable-ci.yml@v0.9.0" ]
  run pushed_file second.yaml
  [ "${lines[2]}" = "    uses: ${p}/workflows/reusable-chart.yml@${sha} # v1.2.3" ]
  [ "${lines[4]}" = "      - uses: ${p}/actions/check-chart@${sha} # v1.2.3" ]
  [ "${lines[5]}" = "      - uses: actions/checkout@v7 # other" ]
}

@test "candidate-run: a caller that cannot be rewritten stops it" {
  remote_project <<'YAML'
jobs:
  a:
    uses: lodestar-platform/pipelines/.github/workflows/reusable-ci.yml@v0.9.0
  b: { uses: lodestar-platform/pipelines/.github/workflows/reusable-ci.yml@v0.9.0 }
YAML
  candidate
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"cannot rewrite"* ]]
  untouched
}

@test "candidate-run: a project without a caller is refused" {
  remote_project <<<'jobs: {}'
  candidate
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"no caller"* ]]
  untouched
}

@test "candidate-run: misuse" {
  for args in "--project nonsense" "--project a/.." "--nope" "x" "7 8" "--project"; do
    # shellcheck disable=SC2086 # the words are the arguments
    run bash "${script}" ${args}
    [ "${status}" -eq 2 ] || { echo "${args}: ${status}"; false; }
  done
  CANDIDATE_MINUTES=0 candidate
  [ "${status}" -eq 2 ]
  [ ! -e "${STUB_DIR}/calls" ]
}

@test "candidate-run: none or several release pull requests" {
  echo '[{"number":8,"headRefName":"feat/x"}]' >"${STUB_DIR}/list.json"
  candidate
  [ "${status}" -eq 2 ]
  [[ "${output}" == *"0 open release pull requests"* ]]
  echo '[{"number":7,"headRefName":"release-please--a"},{"number":8,"headRefName":"release-please--b"}]' \
    >"${STUB_DIR}/list.json"
  candidate
  [ "${status}" -eq 2 ]
  [[ "${output}" == *"2 open release pull requests"* ]]
  untouched
}

@test "candidate-run: a closed pull request, a fork, red or missing CI, a bad version and a bad commit are refused" {
  refused() { # FILE CONTENT MESSAGE
    answers
    echo "$2" >"${STUB_DIR}/$1"
    candidate 7
    [[ "${status}" -eq 1 && "${output}" == *"$3"* ]] || { echo "$1: ${status} ${output}"; false; }
    untouched
  }
  refused view.json "$(pull CLOSED false "${sha}")" "not open"
  refused view.json "$(pull OPEN true "${sha}")" "fork"
  refused view.json "$(pull OPEN false abc)" "commit"
  refused release-checks.json "$(checks '{"name":"CI OK","status":"completed","conclusion":"failure"}')" "not green"
  refused release-checks.json "$(checks '{"name":"CI OK","status":"in_progress","conclusion":null}')" "not green"
  refused release-checks.json "$(checks)" "not green"
  refused manifest.json '{".":"1.2"}' "version"
  run ! grep -q '^git .*clone' "${STUB_DIR}/calls"
}

@test "candidate-run: a branch that exists stops it and stays" {
  "${STUB_GIT}" -C "${STUB_REMOTE}" branch "${branch}" main
  candidate
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"exists"* ]]
  untouched
  branch_left
}

@test "candidate-run: without a terminal and without --yes it changes nothing" {
  run bash "${script}" </dev/null
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"--yes"* ]]
  untouched
}

# typed ANSWER: run on a terminal and type ANSWER at the question.
typed() {
  run python3 -c 'import os, pty, sys
pid, fd = pty.fork()
if pid == 0:
    os.execvp("bash", ["bash", sys.argv[1]])
seen = b""
sent = False
while True:
    try:
        data = os.read(fd, 1024)
    except OSError:
        break
    if not data:
        break
    seen += data
    if not sent and b"to go on" in seen:
        os.write(fd, sys.argv[2].encode() + b"\n")
        sent = True
sys.stdout.write(seen.decode())
sys.exit(os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]))' "${script}" "$1"
}

@test "candidate-run: a wrong name typed changes nothing" {
  typed yes
  [ "${status}" -eq 1 ]
  untouched
}

@test "candidate-run: the project's name typed goes on" {
  typed "${project}"
  [ "${status}" -eq 0 ]
  [ "$(states)" = "pending success " ]
}

@test "candidate-run: green needs a successful run that called reusable-ci.yml at the candidate's commit" {
  local ran='{"status":"completed","conclusion":"success"}'
  local other=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
  for found in "$(called "${other}")" "${ran}" "$(called "${sha}" reusable-chart.yml)" \
    "$(called "${sha}" | sed 's/"conclusion":"success"/"conclusion":"skipped"/')"; do
    rm -f "${STUB_DIR}/calls"
    runs "${ran}" "${found}" >"${STUB_DIR}/runs.json"
    candidate
    [ "${status}" -eq 1 ] || { echo "${found}: ${status}"; false; }
    [[ "${output}" == *"no successful run called reusable-ci.yml"* ]]
    [ "$(states)" = "pending failure " ]
    cleaned
  done
}

@test "candidate-run: a red run is a failure" {
  runs "$(called "${sha}")" '{"status":"completed","conclusion":"failure"}' \
    >"${STUB_DIR}/runs.json"
  candidate
  [ "${status}" -eq 1 ]
  [ "$(states)" = "pending failure " ]
  cleaned
}

# check NAME [CONCLUSION]
check() { printf '{"name":"%s","status":"completed","conclusion":"%s"}' "$1" "${2:-success}"; }

@test "candidate-run: the project's own CI OK and the called one both green are green" {
  checks "$(check 'CI OK')" "$(check 'ci / CI OK')" >"${STUB_DIR}/checks.json"
  candidate
  [ "${status}" -eq 0 ]
  [ "$(states)" = "pending success " ]
}

# many N: N successful checks, one JSON object per line.
many() { jq -cn --argjson n "$1" 'range($n) | {name: "job \(.)", conclusion: "success"}'; }

@test "candidate-run: more than 100 checks are read to the last page" {
  for case in success failure; do
    many 100 | jq -cs '{total_count: 150, check_runs: .}' >"${STUB_DIR}/checks.json"
    { many 49; jq -cn --arg c "${case}" '{name: "ci / CI OK", conclusion: $c}'; } |
      jq -cs '{total_count: 150, check_runs: .}' >"${STUB_DIR}/checks-page2.json"
    rm -f "${STUB_DIR}/calls"
    candidate
    [ "$(states)" = "pending ${case} " ] || { echo "${case}: ${output}"; false; }
    calls | grep -q 'check-runs?per_page=100&page=2'
  done
}

@test "candidate-run: a second page that is missing or short is no answer, never green" {
  export CANDIDATE_MINUTES=2
  checks "$(check 'ci / CI OK')" | jq -c '.total_count = 150' >"${STUB_DIR}/checks.json"
  for page in '' '{"total_count":150,"check_runs":[]}'; do
    printf '%s' "${page}" >"${STUB_DIR}/checks-page2.json"
    rm -f "${STUB_DIR}/calls"
    candidate
    [ "${status}" -eq 1 ]
    [ "$(states)" = "pending error " ]
  done
}

@test "candidate-run: without a called CI OK, or with any CI OK not green, it is a failure" {
  for case in outer-only none red-called red-outer skipped other-name; do
    case "${case}" in
      outer-only) checks "$(check 'CI OK')" ;;
      none) checks "$(check lint)" ;;
      red-called) checks "$(check 'CI OK')" "$(check 'ci / CI OK' failure)" ;;
      red-outer) checks "$(check 'CI OK' failure)" "$(check 'ci / CI OK')" ;;
      skipped) checks "$(check 'ci / CI OK' skipped)" ;;
      other-name) checks "$(check 'NOT CI OK')" ;;
    esac >"${STUB_DIR}/checks.json"
    rm -f "${STUB_DIR}/calls"
    candidate
    [ "${status}" -eq 1 ] || { echo "${case}: ${status}"; false; }
    [ "$(states)" = "pending failure " ]
    cleaned
  done
}

@test "candidate-run: a run that still goes ends in error at the time limit" {
  runs '{"status":"in_progress","conclusion":null}' >"${STUB_DIR}/runs.json"
  CANDIDATE_MINUTES=2 candidate
  [ "${status}" -eq 1 ]
  [ "$(cat "${STUB_DIR}/n-runs")" -eq 4 ]
  [ "$(states)" = "pending error " ]
  cleaned
}

@test "candidate-run: a call that fails or hangs is asked again" {
  echo 1 >"${STUB_DIR}/hang-runs"
  echo 2 >"${STUB_DIR}/fail-checks"
  echo 1 >"${STUB_DIR}/fail-list"
  candidate
  [ "${status}" -eq 0 ]
  [ "$(states)" = "pending success " ]
}

@test "candidate-run: calls that are never answered are not green" {
  for key in runs checks; do
    rm -f "${STUB_DIR}/calls" "${STUB_DIR}"/fail-*
    echo 99 >"${STUB_DIR}/fail-${key}"
    CANDIDATE_MINUTES=2 candidate
    [ "${status}" -eq 1 ] || { echo "${key}: ${status}"; false; }
    [ "$(states)" = "pending error " ]
    cleaned
  done
}

@test "candidate-run: a draft that cannot be opened ends in error and leaves no branch" {
  echo 9 >"${STUB_DIR}/fail-create"
  candidate
  [ "${status}" -eq 1 ]
  [ "$(cat "${STUB_DIR}/n-create")" -eq 1 ]
  [ "$(states)" = "pending error " ]
  ! branch_left || return 1
}

@test "candidate-run: a moved head is named and is not success for the release" {
  pull OPEN false bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb >"${STUB_DIR}/view-2.json"
  candidate
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"old commit"* ]]
  [ "$(states)" = "pending error " ]
  calls | grep -q "statuses/${sha} -f state=error .*old commit"
  cleaned
}

@test "candidate-run: a clean-up that fails prints the commands" {
  : >"${STUB_DIR}/fail-delete"
  echo 9 >"${STUB_DIR}/fail-close"
  candidate
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"gh pr close https://github.com/${project}/pull/99"* ]]
  [[ "${output}" == *"git push git@github.com:${project}.git --delete ${branch}"* ]]
}

@test "candidate-run: a verdict that cannot be written prints the command and is not green" {
  cat >"${BATS_TEST_TMPDIR}/bin/gh-wrap" <<'STUB'
#!/usr/bin/env bash
[[ "$*" != *state=success* ]] || exit 1
exec "$(dirname "$0")/gh-stub" "$@"
STUB
  mv "${BATS_TEST_TMPDIR}/bin/gh" "${BATS_TEST_TMPDIR}/bin/gh-stub"
  mv "${BATS_TEST_TMPDIR}/bin/gh-wrap" "${BATS_TEST_TMPDIR}/bin/gh"
  chmod +x "${BATS_TEST_TMPDIR}/bin/gh"
  candidate
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"gh api -X POST repos/lodestar-platform/pipelines/statuses/${sha} -f state=success"* ]]
  cleaned
}

# seen FILE: wait, for at most ten seconds, until a stand-in made it.
seen() {
  for _ in {1..200}; do
    [[ ! -e "$1" ]] || return 0
    /usr/bin/sleep 0.05
  done
  return 1
}

# interrupted SIGNAL CODE: the signal during the wait, then again during the clean-up.
interrupted() {
  runs '{"status":"in_progress","conclusion":null}' >"${STUB_DIR}/runs.json"
  : >"${STUB_DIR}/block-close"
  (exec env --default-signal=INT,TERM,HUP bash "${script}" --yes >"${BATS_TEST_TMPDIR}/out" 2>&1 3>&-) &
  local pid=$! code=0
  seen "${STUB_DIR}/waiting"
  kill "-$1" "${pid}"
  seen "${STUB_DIR}/in-close"
  kill "-$1" "${pid}"
  kill -TERM "${pid}"
  rm -f "${STUB_DIR}/block-close"
  wait "${pid}" || code=$?
  cat "${BATS_TEST_TMPDIR}/out"
  [ "${code}" -eq "$2" ]
  [ "$(states)" = "pending error " ]
  cleaned
}

@test "candidate-run: INT during the wait cleans up, also when it is sent again" { interrupted INT 130; }
@test "candidate-run: TERM during the wait cleans up" { interrupted TERM 143; }
@test "candidate-run: HUP during the wait cleans up" { interrupted HUP 129; }

# in_group: the script in a process group of its own, as on a terminal; sets `pid`.
in_group() {
  (exec setsid env --default-signal=INT,TERM,HUP bash "${script}" --yes >"${BATS_TEST_TMPDIR}/out" 2>&1 3>&-) &
  pid=$!
  for _ in {1..200}; do
    [[ "$(ps -o pgid= -p "${pid}" | tr -d ' ')" != "${pid}" ]] || return 0
    /usr/bin/sleep 0.05
  done
  return 1
}

# to_group SIGNAL: to every process of that group, as a key on the terminal does.
to_group() {
  [[ "${pid}" =~ ^[1-9][0-9]+$ ]] && kill "-$1" -- "-${pid}"
}

@test "candidate-run: a signal during the last look at the pull request never writes success" {
  local signal code
  for signal in INT TERM HUP; do
    rm -f "${STUB_DIR}/calls" "${STUB_DIR}"/n-* "${STUB_DIR}"/in-*
    : >"${STUB_DIR}/block-view-2"
    in_group
    seen "${STUB_DIR}/in-view-2"
    to_group "${signal}"
    rm -f "${STUB_DIR}/block-view-2"
    code=0
    wait "${pid}" || code=$?
    [ "${code}" -gt 128 ] || { cat "${BATS_TEST_TMPDIR}/out"; false; }
    [ "$(states)" = "pending error " ]
    cleaned
  done
}

# hit_twice NAME: a green run; two INT to its whole group while the clean-up's call NAME goes.
hit_twice() {
  : >"${STUB_DIR}/block-$1"
  in_group
  seen "${STUB_DIR}/in-$1"
  to_group INT
  /usr/bin/sleep 0.2
  to_group INT
  /usr/bin/sleep 0.2
  rm -f "${STUB_DIR}/block-$1"
  local code=0
  wait "${pid}" || code=$?
  cat "${BATS_TEST_TMPDIR}/out"
  [ "${code}" -eq 0 ]
  [ "$(states)" = "pending success " ]
  cleaned
}

@test "candidate-run: Ctrl-C twice does not stop the deletion of the branch" { hit_twice delete; }
@test "candidate-run: Ctrl-C twice does not stop the closing of the draft" { hit_twice close; }

@test "candidate-run: without setsid the clean-up still has a group of its own" {
  mkdir "${BATS_TEST_TMPDIR}/system"
  cp -s /usr/bin/* "${BATS_TEST_TMPDIR}/system/" 2>/dev/null || true
  rm "${BATS_TEST_TMPDIR}/system/setsid"
  command -v jq >"${BATS_TEST_TMPDIR}/jq-path"
  ln -sf "$(cat "${BATS_TEST_TMPDIR}/jq-path")" "${BATS_TEST_TMPDIR}/system/jq"
  : >"${STUB_DIR}/block-delete"
  (exec setsid env --default-signal=INT,TERM,HUP PATH="${BATS_TEST_TMPDIR}/bin:${BATS_TEST_TMPDIR}/system" \
    bash "${script}" --yes >"${BATS_TEST_TMPDIR}/out" 2>&1 3>&-) &
  pid=$!
  seen "${STUB_DIR}/in-delete"
  to_group INT
  /usr/bin/sleep 0.2
  rm -f "${STUB_DIR}/block-delete"
  local code=0
  wait "${pid}" || code=$?
  cat "${BATS_TEST_TMPDIR}/out"
  [ "${code}" -eq 0 ]
  cleaned
}

@test "candidate-run: make passes the project and the number as options" {
  run make -n -C "${BATS_TEST_DIRNAME}/../.." candidate-run PROJECT=a/b PR=7
  [ "${status}" -eq 0 ]
  [[ "${output}" == *'scripts/candidate-run.sh --project "a/b" 7'* ]]
}
