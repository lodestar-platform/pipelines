#!/usr/bin/env bats
# -----------------------------------------------------------------------------
# verify-image.bats — scripts/verify-image.sh: an image passes only when its signature and every statement asked
# for are proven. `gh` and `cosign` are stand-ins (fixtures/image-evidence/fake.py).
# -----------------------------------------------------------------------------

# shellcheck disable=SC2016 # stub bodies are single-quoted on purpose
bats_require_minimum_version 1.5.0

SHA=0123456789abcdef0123456789abcdef01234567
OTHER=89abcdef0123456789abcdef0123456789abcdef
WORKFLOW=https://github.com/lodestar-platform/pipelines/.github/workflows/reusable-build-sign-attest.yml
ATT=https://lodestar-platform.github.io/attestations
PROVENANCE=https://slsa.dev/provenance/v1
SBOM=https://cyclonedx.org/bom

setup() {
  load lib/stubs
  stubs_init
  REPO_ROOT="$(cd "${BATS_TEST_DIRNAME}/../.." && pwd)"
  SCRIPT="${REPO_ROOT}/scripts/verify-image.sh"
  IMAGE="ghcr.io/acme/shop/api@sha256:$(printf 'a%.0s' {1..64})"
  export STUB_FAKE="${BATS_TEST_DIRNAME}/fixtures/image-evidence/fake.py"
  export STUB_ATTESTATIONS="${BATS_TEST_TMPDIR}/attestations.json"
  export STUB_SIGNER="${WORKFLOW}@refs/tags/v1.2.3" STUB_PROJECT=acme/shop STUB_COMMIT="${SHA}"
  stub gh 'exec python3 "$STUB_FAKE" gh "$@"'
  stub cosign 'exec python3 "$STUB_FAKE" cosign "$@"'
  jq -n --arg att "${ATT}" --arg prov "${PROVENANCE}" --arg sbom "${SBOM}" --arg sha "${SHA}" '
    {result: "passed", commit: $sha, profile: "production"} as $good
    | {($prov): [{}], ($sbom): [{}], ($att + "/vulnerability-scan/v1"): [$good],
       ($att + "/test-summary/v1"): [$good, $good]}' >"${STUB_ATTESTATIONS}"
}

verify() {
  run --separate-stderr bash "${SCRIPT}" "${IMAGE}" --repository acme/shop --commit "${SHA}" --profile production \
    --required vulnerability-scan,test-summary "$@"
}
# edit JQ — change the statements that the stand-in holds
edit() {
  jq --arg att "${ATT}" --arg prov "${PROVENANCE}" "$1" "${STUB_ATTESTATIONS}" >"${STUB_ATTESTATIONS}.new"
  mv "${STUB_ATTESTATIONS}.new" "${STUB_ATTESTATIONS}"
}
refused() { grep -c '^REFUSED ' <<<"${output}"; }

@test "a signed image with every statement passes" {
  verify
  [ "${status}" -eq 0 ]
  [ "$(grep -c '^ok ' <<<"${output}")" -eq 5 ]
  [[ "${output}" != *candidate* ]]
}

@test "another workflow, repository, project or commit, or no final tag, is refused" {
  local signer
  for signer in \
    "${WORKFLOW%-sign-attest.yml}.yml@refs/tags/v1.2.3" \
    "${WORKFLOW/pipelines/pipelines-x}@refs/tags/v1.2.3" \
    "${WORKFLOW/lodestar-platform/evil}@refs/tags/v1.2.3" \
    "${WORKFLOW}@${SHA}" \
    "${WORKFLOW}@refs/heads/main" \
    "${WORKFLOW}@refs/tags/v1.0.0-rc.1" \
    "${WORKFLOW}@refs/tags/v1.0" \
    "${WORKFLOW}@refs/tags/v01.0.0" \
    "${WORKFLOW}@refs/tags/v1.0.0"$'\n' \
    "${WORKFLOW}@refs/tags/v1.0.0"$'\n'"x" \
    "${WORKFLOW}@refs/tags/v1.0.0 x" \
    "x${WORKFLOW}@refs/tags/v1.0.0"; do
    STUB_SIGNER="${signer}" verify
    [ "${status}" -eq 1 ]
    [ "$(refused)" -eq 5 ]
  done
  STUB_PROJECT=acme/other verify
  [ "${status}" -eq 1 ]
  [ "$(refused)" -eq 5 ]
  STUB_COMMIT="${OTHER}" verify
  [ "${status}" -eq 1 ]
  [ "$(refused)" -eq 5 ]
}

@test "the identity expression itself takes final tags only" {
  verify
  local expression
  expression="$(sed -n 's/^cosign .*--certificate-identity-regexp \([^ ]*\).*/\1/p' "${STUB_LOG}")"
  [ -n "${expression}" ]
  run python3 - "${expression}" "${WORKFLOW}" "${SHA}" <<'PY'
import re, sys
expression, workflow, sha = sys.argv[1:]
assert expression.startswith("^") and expression.endswith("$")
whole = expression[:-1] + r"\Z"  # as RE2 reads `$`
for tag in ("v0.0.0", "v1.2.3", "v10.20.30"):
    assert re.search(whole, f"{workflow}@refs/tags/{tag}"), tag
bad = [f"{workflow}@{sha}", f"{workflow}@refs/heads/main"]
bad += [f"{workflow}@refs/tags/{t}" for t in ("v1.0.0-rc.1", "v1.0", "v01.0.0", "v1.00.0", "v1.0.0\n", "v1.0.0\nx", "v1.0.0x")]
good = f"{workflow}@refs/tags/v1.0.0"
bad += ["x" + good, good.replace("github.com", "githubXcom"), good.replace(".github/", "xgithub/")]
bad += [good.replace("-sign-attest", ""), good.replace("/pipelines/", "/pipelines-x/"), good.replace("lodestar-platform", "evil")]
for one in bad:
    assert not re.search(whole, one), repr(one)
PY
  [ "${status}" -eq 0 ]
}

@test "a missing kind, a failed one, a second failed one, another commit or profile is refused, the rest checked" {
  local case
  cp "${STUB_ATTESTATIONS}" "${BATS_TEST_TMPDIR}/good.json"
  for case in \
    'del(.[$att + "/test-summary/v1"])' \
    'del(.[$prov])' \
    '.[$att + "/test-summary/v1"][0].result = "failed"' \
    '.[$att + "/test-summary/v1"][1].result = "failed"' \
    '.[$att + "/test-summary/v1"][1].profile = "fast"' \
    '.[$att + "/test-summary/v1"][0].commit = "other"' \
    '.[$att + "/test-summary/v1"][0].candidate = true' \
    'del(.[$att + "/test-summary/v1"][0].result)'; do
    cp "${BATS_TEST_TMPDIR}/good.json" "${STUB_ATTESTATIONS}"
    edit "${case}"
    verify
    [ "${status}" -eq 1 ]
    [ "$(refused)" -eq 1 ]
    [ "$(grep -c '^ok ' <<<"${output}")" -eq 4 ]
  done
}

@test "an advisory kind is not asked for" {
  edit '.[$att + "/dast/v1"] = [{result: "failed"}]'
  verify
  [ "${status}" -eq 0 ]
  run ! stub_called "${ATT}/dast/v1"
}

@test "a candidate identity replaces the final tags, and says so" {
  STUB_SIGNER="${WORKFLOW}@${OTHER}" verify --candidate "${WORKFLOW}@${OTHER}"
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"candidate: not admitted anywhere"* ]]
  run ! stub_called identity-regex
  edit '.[$att + "/test-summary/v1"][0].candidate = true'
  STUB_SIGNER="${WORKFLOW}@${OTHER}" verify --candidate "${WORKFLOW}@${OTHER}"
  [ "${status}" -eq 0 ]
  STUB_SIGNER="${WORKFLOW}@refs/tags/v1.2.3" verify --candidate "${WORKFLOW}@${OTHER}"
  [ "${status}" -eq 1 ]
}

@test "a candidate that is no full commit reference of the same workflow is misuse" {
  local candidate
  for candidate in "${WORKFLOW}@refs/heads/main" "${WORKFLOW}@refs/tags/v1.0.0" "${WORKFLOW}@${SHA:0:7}" \
    "${WORKFLOW/pipelines/pipelines-x}@${SHA}" "${WORKFLOW%-sign-attest.yml}.yml@${SHA}" "${WORKFLOW}@${SHA}"$'\n'x ""; do
    verify --candidate "${candidate}"
    [ "${status}" -eq 2 ]
  done
  run ! stub_called "cosign "
}

@test "a tool that cannot answer ends with 2, never refused and never ok" {
  STUB_COSIGN_DOWN=1 verify
  [ "${status}" -eq 2 ]
  [[ "${output}" == *"NO ANSWER signature"* ]]
  [ "$(refused)" -eq 0 ]
  STUB_GH_DOWN="${SBOM}" verify
  [ "${status}" -eq 2 ]
  [[ "${output}" == *"NO ANSWER sbom"* ]]
  [ "$(grep -c '^ok ' <<<"${output}")" -eq 4 ]
  stub gh 'echo not-json'
  verify
  [ "${status}" -eq 2 ]
  [ "$(refused)" -eq 0 ]
}

@test "an image by tag and other misuse end with 2 and ask nothing" {
  local image
  for image in ghcr.io/acme/shop/api:v1 ghcr.io/acme/shop/api "ghcr.io/acme/shop/api@sha256:abc" "-x@${IMAGE#*@}"; do
    IMAGE="${image}" verify
    [ "${status}" -eq 2 ]
  done
  verify --required nonsense
  [ "${status}" -eq 2 ]
  verify --what
  [ "${status}" -eq 2 ]
  run bash "${SCRIPT}" "${IMAGE}" --repository acme/shop --commit "${SHA}"
  [ "${status}" -eq 2 ]
  run ! stub_called "cosign "
  run ! stub_called "gh "
}

CHART_WORKFLOW=https://github.com/lodestar-platform/pipelines/.github/workflows/reusable-chart-release.yml

chart() {
  run --separate-stderr bash "${SCRIPT}" "${CHART_IMAGE:-ghcr.io/acme/shop/charts/api@${IMAGE#*@}}" --chart --repository acme/shop --commit "${SHA}" \
    --profile production "$@"
}

@test "a chart passes with its signature, provenance and test summary, without an SBOM" {
  STUB_SIGNER="${CHART_WORKFLOW}@refs/tags/v1.2.3" chart
  [ "${status}" -eq 0 ]
  [ "$(grep -c '^ok ' <<<"${output}")" -eq 3 ]
  run ! stub_called "${SBOM}"
  edit 'del(.[$att + "/test-summary/v1"])'
  STUB_SIGNER="${CHART_WORKFLOW}@refs/tags/v1.2.3" chart
  [ "${status}" -eq 1 ]
}

@test "an image's signature does not pass as a chart's, nor a chart's as an image's" {
  chart
  [ "${status}" -eq 1 ]
  [ "$(refused)" -eq 3 ]
  STUB_SIGNER="${CHART_WORKFLOW}@refs/tags/v1.2.3" verify
  [ "${status}" -eq 1 ]
  [ "$(refused)" -eq 5 ]
}

@test "a chart's candidate is of the chart workflow, and no image statement is asked of a chart" {
  STUB_SIGNER="${CHART_WORKFLOW}@${OTHER}" chart --candidate "${CHART_WORKFLOW}@${OTHER}"
  [ "${status}" -eq 0 ]
  chart --candidate "${WORKFLOW}@${OTHER}"
  [ "${status}" -eq 2 ]
  chart --required vulnerability-scan
  [ "${status}" -eq 2 ]
  chart --required test-summary
  [ "${status}" -ne 2 ]
}

# A chart of several: ghcr.io/OWNER/REPO/NAME, released on the tag NAME-vX.Y.Z.
of_one() { # NAME SIGNED_TAG VERIFY_ARGS...
  local name="$1" signed="$2"
  shift 2
  STUB_SIGNER="${CHART_WORKFLOW}@refs/tags/v1.2.3" STUB_REF="refs/tags/${signed}" \
    CHART_IMAGE="ghcr.io/acme/shop/${name}@${IMAGE#*@}" chart "$@"
}

@test "a chart of several passes only for the tag of its own name and version" {
  of_one app-lib app-lib-v1.0.0 --source-tag app-lib-v1.0.0
  [ "${status}" -eq 0 ]
  [ "$(grep -c '^ok ' <<<"${output}")" -eq 3 ]
  of_one app-lib tenant-v1.0.0 --source-tag app-lib-v1.0.0
  [ "${status}" -eq 1 ]
  [ "$(refused)" -eq 3 ]
  of_one app-lib app-lib-v1.0.1 --source-tag app-lib-v1.0.0
  [ "${status}" -eq 1 ]
  of_one app-lib app-lib-v1.0.0-rc.1 --source-tag app-lib-v1.0.0-rc.1
  [ "${status}" -eq 0 ]
}

@test "a chart of several needs its tag, of its own name and no other form" {
  local tag
  of_one app-lib app-lib-v1.0.0
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"--source-tag"* ]]
  for tag in "" tenant-v1.0.0 app-v1.0.0 v1.0.0 app-lib-v1.0 app-lib-v1.0.0-beta.1 app-lib-v01.0.0 \
    refs/tags/app-lib-v1.0.0 app-lib-v1.0.0$'\n'x; do
    of_one app-lib app-lib-v1.0.0 --source-tag "${tag}"
    [ "${status}" -eq 2 ] || { echo "taken: ${tag}"; return 1; }
  done
  verify --source-tag api-v1.0.0
  [ "${status}" -eq 2 ]
}

# at IMAGE_NAME REF VERIFY_ARGS... — a chart of the chart workflow whose certificates name REF, found at IMAGE_NAME.
at() {
  local image="$1" ref="$2"
  shift 2
  STUB_SIGNER="${CHART_WORKFLOW}@refs/tags/v1.2.3" STUB_REF="${ref}" CHART_IMAGE="${image}@${IMAGE#*@}" chart "$@"
}

@test "without --source-tag a chart passes for a version tag alone, and the line names it" {
  local ref
  for ref in refs/tags/v1.2.3 refs/tags/v1.2.3-rc.1 refs/tags/v1.2.3-beta.x-1; do
    at ghcr.io/acme/shop/charts/api "${ref}"
    [ "${status}" -eq 0 ] || { echo "refused: ${ref}"; return 1; }
    [[ "${output}" == *"ok provenance (${ref})"* && "${output}" == *"ok test-summary (${ref})"* ]]
  done
}

@test "without --source-tag another chart's tag is refused wherever the chart lies" {
  local image
  for image in ghcr.io/acme/shop/charts/api mirror.example/shop/app ghcr.io:443/acme/shop/tenant \
    ghcr.io/acme/shop/tenant:1.0.0; do
    at "${image}" refs/tags/tenant-v1.0.0
    [ "${status}" -eq 1 ] || { echo "taken: ${image}"; return 1; }
    [ "$(refused)" -eq 2 ]
    [[ "${output}" == *"give --source-tag"* ]]
  done
}

@test "a branch, another ref, no ref or two refs are refused; a branch passes for a candidate" {
  local ref
  for ref in refs/heads/main refs/tags/v1 refs/tags/v01.2.3 refs/tags/v1.2.3+b refs/pull/1/merge "" \
    "refs/tags/v1.2.3 refs/tags/v2.0.0"; do
    at ghcr.io/acme/shop/charts/api "${ref}"
    [ "${status}" -eq 1 ] || { echo "taken: ${ref}"; return 1; }
  done
  STUB_SIGNER="${CHART_WORKFLOW}@${OTHER}" STUB_REF=refs/heads/main chart --candidate "${CHART_WORKFLOW}@${OTHER}"
  [ "${status}" -eq 0 ]
  STUB_SIGNER="${CHART_WORKFLOW}@${OTHER}" STUB_REF=refs/tags/tenant-v1.0.0 chart --candidate "${CHART_WORKFLOW}@${OTHER}"
  [ "${status}" -eq 1 ]
}

@test "with --source-tag a certificate without the ref is refused" {
  at ghcr.io/acme/shop/api "" --source-tag api-v1.0.0
  [ "${status}" -eq 1 ]
}

@test "an image's check does not look at the ref" {
  STUB_REF=refs/tags/tenant-v1.0.0 verify
  [ "${status}" -eq 0 ]
  STUB_REF="" verify
  [ "${status}" -eq 0 ]
  [[ "${output}" != *"refs/"* ]]
}
