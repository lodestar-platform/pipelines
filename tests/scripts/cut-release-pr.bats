#!/usr/bin/env bats
# -----------------------------------------------------------------------------
# cut-release-pr.bats — scripts/release/cut-release-pr.sh against a stub gh.
# -----------------------------------------------------------------------------

# shellcheck disable=SC2016 # stub bodies are single-quoted on purpose
bats_require_minimum_version 1.5.0

setup() {
  SCRIPT="$(dirname "${BATS_TEST_DIRNAME}")/../scripts/release/cut-release-pr.sh"
  B="${BATS_TEST_TMPDIR}/bin"
  mkdir -p "${B}"
  export BODY="${BATS_TEST_TMPDIR}/body.json"
  export LOG="${BATS_TEST_TMPDIR}/calls.log"
  : >"${LOG}"
  cat >"${B}/gh" <<'STUB'
#!/usr/bin/env bash
echo "gh $*" >> "$LOG"
case "$*" in
  *"-X PUT"*)
    [[ -z "${STUB_PUT_ERR-}" ]] || { echo "gh: Server Error (HTTP 500)" >&2; exit 1; }
    in="$*"; cp "${in##*--input }" "$BODY"; exit 0 ;;
esac
# A GET is served only for the release branch's ref, as the real API would not serve main's file.
case "$*" in
  *"?ref=release-please--branches--main"*) ;;
  *) echo "gh: Not Found (HTTP 404)" >&2; exit 1 ;;
esac
case "$*" in
  *manifest*)
    [[ "${STUB_MANIFEST_ERR-}" != long ]] || { printf 'gh: boom\n%s\n' "$(printf 'x%.0s' {1..400})" >&2; exit 1; }
    [[ "${STUB_MANIFEST_ERR-}" != pct ]] || { echo "gh: 100% sure" >&2; exit 1; }
    [[ -z "${STUB_MANIFEST_ERR-}" ]] || { echo "gh: Not Found (HTTP 404)" >&2; exit 1; }
    printf '%s' "${STUB_MANIFEST:-{\".\":\"4.3.0\"\}}" ;;
  *CHANGELOG.md*)
    case "$*" in
      *"Accept: application/vnd.github.raw+json"*) cat "$STUB_CHANGELOG" ;;
      *) [[ "$*" == *"--jq .sha"* ]] && echo blob123 || echo '{"sha":"blob123","content":""}' ;;
    esac ;;
esac
STUB
  chmod +x "${B}/gh"
  export PATH="${B}:${PATH}"
  export GH_TOKEN=t GH_REPO=o/r CUT_DATE=2026-12-05
  export RELEASE_PR='{"number":7,"headBranchName":"release-please--branches--main"}'
  export STUB_CHANGELOG="${BATS_TEST_TMPDIR}/CHANGELOG.md"
  unset STUB_MANIFEST_ERR STUB_PUT_ERR STUB_MANIFEST
  export GITHUB_STEP_SUMMARY="${BATS_TEST_TMPDIR}/summary"
  printf '%s\n' '## [Unreleased]' '' '<!-- notes -->' '' '### Added' '' '- thing' '' '## [4.2.0] — 2026-12-04' '' '- old' \
    >"${STUB_CHANGELOG}"
}

puts() { grep -c -e "-X PUT" "${LOG}" || true; }

@test "a cut PUTs the changelog to the release branch with the message and the blob sha" {
  run bash "${SCRIPT}"
  [ "${status}" -eq 0 ]
  [ "$(puts)" -eq 1 ]
  grep -q -e "-X PUT repos/o/r/contents/CHANGELOG.md --input " "${LOG}"
  [ "$(jq -r .message "${BODY}")" = "docs: cut the changelog for 4.3.0" ]
  [ "$(jq -r .sha "${BODY}")" = "blob123" ]
  [ "$(jq -r .branch "${BODY}")" = "release-please--branches--main" ]
  [[ "${output}" == *"::notice::"* ]]
  grep -q "Cut the changelog for 4.3.0" "${GITHUB_STEP_SUMMARY}"
}

@test "the PUT content is the cut changelog" {
  run bash "${SCRIPT}"
  [ "${status}" -eq 0 ]
  jq -r .content "${BODY}" | base64 -d | grep -qx "## \[4.3.0\] - 2026-12-05"
}

@test "a changelog over 200 KB is sent through --input, whole, with no big argument" {
  {
    cat "${STUB_CHANGELOG}"
    for _ in $(seq 1 3000); do printf -- '- %070d\n' 0; done
  } >"${BATS_TEST_TMPDIR}/big.md"
  mv "${BATS_TEST_TMPDIR}/big.md" "${STUB_CHANGELOG}"
  [ "$(wc -c <"${STUB_CHANGELOG}")" -gt 200000 ]
  run bash "${SCRIPT}"
  [ "${status}" -eq 0 ]
  grep -q -e "--input " "${LOG}"
  [ "$(wc -c <"${LOG}")" -lt 2000 ]
  jq -r .content "${BODY}" | base64 -d >"${BATS_TEST_TMPDIR}/sent.md"
  grep -qx "## \[4.3.0\] - 2026-12-05" "${BATS_TEST_TMPDIR}/sent.md"
  [ "$(wc -c <"${BATS_TEST_TMPDIR}/sent.md")" -gt 200000 ]
  cmp <(grep -v '^## \[4.3.0\]' "${BATS_TEST_TMPDIR}/sent.md" | sed '/^$/d') <(sed '/^$/d' "${STUB_CHANGELOG}")
}

@test "an already cut changelog makes no PUT and succeeds" {
  printf '%s\n' '## [Unreleased]' '' '<!-- notes -->' '' '## [4.3.0] — 2026-12-05' '' '- x' >"${STUB_CHANGELOG}"
  run bash "${SCRIPT}"
  [ "${status}" -eq 0 ]
  [ "$(puts)" -eq 0 ]
  [[ "${output}" == *"::notice::"*"already cut"* ]]
}

@test "an empty [Unreleased] fails with an error and makes no PUT" {
  printf '%s\n' '## [Unreleased]' '' '<!-- notes -->' '' '## [4.2.0] — 2026-12-04' '' '- old' >"${STUB_CHANGELOG}"
  run bash "${SCRIPT}"
  [ "${status}" -eq 1 ]
  [ "$(puts)" -eq 0 ]
  [[ "${output}" == *"::error::"*"nothing under [Unreleased]"* ]]
  grep -q "Add entries under" "${GITHUB_STEP_SUMMARY}"
}

@test "another refusal is reported without the add-entries hint" {
  printf '%s\n' '## [Unreleased]' '' '<!-- open' '' '- x' >"${STUB_CHANGELOG}"
  run bash "${SCRIPT}"
  [ "${status}" -eq 1 ]
  [ "$(puts)" -eq 0 ]
  grep -q "not cut for 4.3.0: cut_changelog: " "${GITHUB_STEP_SUMMARY}"
  [ "$(grep -c "Add entries under" "${GITHUB_STEP_SUMMARY}" || true)" -eq 0 ]
}

@test "contents are fetched raw and the blob sha from the JSON form" {
  run bash "${SCRIPT}"
  [ "${status}" -eq 0 ]
  grep -q "Accept: application/vnd.github.raw+json" "${LOG}"
  grep -q -e "--jq .sha" "${LOG}"
}

@test "a release PR without headBranchName exits 2" {
  RELEASE_PR='{"number":7}' run bash "${SCRIPT}"
  [ "${status}" -eq 2 ]
  [[ "${output}" == *"::error::"* ]]
  [ ! -s "${LOG}" ]
}

@test "an unreadable manifest fails with no PUT" {
  STUB_MANIFEST_ERR=1 run bash "${SCRIPT}"
  [ "${status}" -eq 1 ]
  [ "$(puts)" -eq 0 ]
  [[ "${output}" == *"::error::"* ]]
  grep -q "manifest" "${GITHUB_STEP_SUMMARY}"
}

@test "an unreadable manifest names gh's own message, on one line, capped" {
  STUB_MANIFEST_ERR=1 run bash "${SCRIPT}"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"unreadable"*"gh: Not Found (HTTP 404)"* ]]
  STUB_MANIFEST_ERR=long run bash "${SCRIPT}"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"…"* ]]
  [[ "${output}" != *"$(printf 'x%.0s' {1..301})"* ]]
  [ "$(grep -c '::error::' <<<"${output}")" -eq 1 ]
}

@test "gh's message is escaped for the workflow command" {
  STUB_MANIFEST_ERR=pct run bash "${SCRIPT}"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"100%25 sure"* ]]
}

@test "a manifest without a . version fails with an error and no PUT" {
  STUB_MANIFEST='{"x":"1"}' run bash "${SCRIPT}"
  [ "${status}" -eq 1 ]
  [ "$(puts)" -eq 0 ]
  [[ "${output}" == *"::error::"* ]]
  grep -q "manifest" "${GITHUB_STEP_SUMMARY}"
}

@test "every GET carries the release branch's ref" {
  run bash "${SCRIPT}"
  [ "${status}" -eq 0 ]
  [ "$(grep -c -v -e "-X PUT" "${LOG}")" -ge 2 ]
  [ "$(grep -v -e "-X PUT" "${LOG}" | grep -c -v -e "?ref=release-please--branches--main" || true)" -eq 0 ]
}

@test "a failing PUT exits non-zero and reports no cut" {
  STUB_PUT_ERR=1 run bash "${SCRIPT}"
  [ "${status}" -ne 0 ]
  [ "$(puts)" -eq 1 ]
  if grep -qs "Cut the changelog for" "${GITHUB_STEP_SUMMARY}"; then false; fi
}

# A python3 that stands in for the cutter: it leaves the file named by its last argument as STUB_PY says.
stub_python() {
  cat >"${B}/python3" <<'PY'
#!/usr/bin/env bash
f="${@: -1}"
case "$STUB_PY" in
  empty) : > "$f" ;;
  same) ;;
  loseone) { grep -v -e '^- old' "$f"; printf '\n## [4.3.0] - x\n'; } > "$f.x"; mv "$f.x" "$f" ;;
  loseall) { grep -v '^- ' "$f"; printf '\n## [4.3.0] - x\n'; } > "$f.x"; mv "$f.x" "$f" ;;
  h3) printf '\n### [4.3.0]\n' >> "$f" ;;
  short) printf '## [Unreleased]\n\n## [4.3.0]\n' > "$f" ;;
  nounreleased) printf '## [4.3.0] - x\n%s\n' "$(printf 'y%.0s' {1..200})" > "$f" ;;
esac
PY
  chmod +x "${B}/python3"
}

@test "a cutter that ends with 0 and an empty file: exit 1, nothing written" {
  stub_python
  STUB_PY=empty run bash "${SCRIPT}"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"empty, incomplete or lost lines"* ]]
  [ "$(puts)" -eq 0 ]
}

@test "a result without the new version's heading is not written" {
  stub_python
  STUB_PY=same run bash "${SCRIPT}"
  [ "${status}" -eq 1 ]
  [ "$(puts)" -eq 0 ]
}

@test "a result without an [Unreleased] heading is not written" {
  stub_python
  STUB_PY=nounreleased run bash "${SCRIPT}"
  [ "${status}" -eq 1 ]
  [ "$(puts)" -eq 0 ]
}

@test "a result much shorter than the old file is not written, though both headings are in it" {
  stub_python
  STUB_PY=short run bash "${SCRIPT}"
  [ "${status}" -eq 1 ]
  [ "$(puts)" -eq 0 ]
}

@test "RELEASE_PR that is no JSON: a message and exit 2" {
  RELEASE_PR='not json' run bash "${SCRIPT}"
  [ "${status}" -eq 2 ]
  [[ "${output}" == *"RELEASE_PR is not JSON"* ]]
  [ ! -s "${LOG}" ]
}

@test "an empty blob sha stops before the write" {
  printf '#!/usr/bin/env bash\necho "gh $*" >> "$LOG"\ncase "$*" in *"--jq .sha"*) ;; *) exec "%s/gh.real" "$@" ;; esac\n' "${B}" >"${B}/gh.new"
  mv "${B}/gh" "${B}/gh.real"
  mv "${B}/gh.new" "${B}/gh"
  chmod +x "${B}/gh"
  run bash "${SCRIPT}"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"no blob sha"* ]]
  [ "$(puts)" -eq 0 ]
}

@test "a missing tool is named, exit 127, and gh is not called" {
  mkdir "${BATS_TEST_TMPDIR}/only-gh"
  ln -s "${B}/gh" "${BATS_TEST_TMPDIR}/only-gh/gh"
  ln -s "$(command -v dirname)" "${BATS_TEST_TMPDIR}/only-gh/dirname"
  run -127 env PATH="${BATS_TEST_TMPDIR}/only-gh" "$(command -v bash)" "${SCRIPT}"
  [ "${status}" -eq 127 ]
  [[ "${output}" == *"missing tool(s): jq python3"* ]]
  [ ! -s "${LOG}" ]
}

@test "one lost entry is not written" {
  stub_python
  STUB_PY=loseone run bash "${SCRIPT}"
  [ "${status}" -eq 1 ]
  [ "$(puts)" -eq 0 ]
}

@test "all entries lost, both headings kept, is not written (the notes block is large)" {
  {
    printf '%s\n' '## [Unreleased]' '' '<!--'
    for _ in 1 2 3 4 5 6; do printf '%070d\n' 0; done
    printf '%s\n' '-->' '' '### Added' '' '- thing' '' '## [4.2.0] — 2026-12-04' '' '- old'
  } >"${STUB_CHANGELOG}"
  stub_python
  STUB_PY=loseall run bash "${SCRIPT}"
  [ "${status}" -eq 1 ]
  [ "$(puts)" -eq 0 ]
}

@test "a ### [VERSION] line or prose does not count as the version heading" {
  stub_python
  STUB_PY=h3 run bash "${SCRIPT}"
  [ "${status}" -eq 1 ]
  [ "$(puts)" -eq 0 ]
}

@test "a correct first release (no older version in the file) is written" {
  printf '%s\n' '## [Unreleased]' '' '<!-- notes -->' '' '### Added' '' '- thing' >"${STUB_CHANGELOG}"
  run bash "${SCRIPT}"
  [ "${status}" -eq 0 ]
  [ "$(puts)" -eq 1 ]
}

@test "a changelog without a final newline is cut and written (the real cutter)" {
  printf '%s\n' '## [Unreleased]' '' '<!-- notes -->' '' '### Added' '' '- thing' '' '## [4.2.0] — 2026-12-04' '' '- old' | head -c -1 >"${STUB_CHANGELOG}"
  [ "$(tail -c 1 "${STUB_CHANGELOG}")" = d ]
  run bash "${SCRIPT}"
  [ "${status}" -eq 0 ]
  [ "$(puts)" -eq 1 ]
}

@test "a line of blanks or a tab between the notes block and the first entry is cut and written (the real cutter)" {
  printf '%s\n' '## [Unreleased]' '' '<!-- notes -->' ' 	 ' '### Added' '' '- thing' '' '## [4.2.0] — 2026-12-04' '' '- old' >"${STUB_CHANGELOG}"
  run bash "${SCRIPT}"
  [ "${status}" -eq 0 ]
  [ "$(puts)" -eq 1 ]
}

@test "--help prints the usage on stdout, exits 0 and calls no tool" {
  load lib/stubs
  help_without_tools "${SCRIPT}"
}

@test "no GH_REPO, or an empty one: exit 2, the name in the error, no gh call" {
  for v in unset empty; do
    : >"${LOG}"
    if [ "${v}" = unset ]; then unset GH_REPO; else export GH_REPO=; fi
    run bash "${SCRIPT}"
    [ "${status}" -eq 2 ]
    [[ "${output}" == *"::error::GH_REPO is required"* ]]
    [ ! -s "${LOG}" ]
  done
}
