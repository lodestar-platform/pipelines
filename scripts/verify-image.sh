#!/usr/bin/env bash
# verify-image.sh — is this image or chart ours, and what is proven about it?
#
# It checks the image's signature, its provenance, its SBOM and each statement of --required, all made by this
# repository's reusable-build-sign-attest.yml at a final tag, for this project and commit. Each check prints one
# line: `ok`, `REFUSED` with the reason, or `NO ANSWER` when the tool could not say. It goes on to the end.
# Needs cosign, gh (signed in) and jq.
#
#   --required KIND,…     our own statements that must say `passed` for this commit and profile:
#                         vulnerability-scan, licences, dast, test-summary. An advisory kind is left out.
#   --chart               a chart, not an image: made by reusable-chart-release.yml. Its provenance and test
#                         summary are required, it has no SBOM, and no other kind may be asked for.
#   --candidate IDENTITY  take exactly this identity instead of a final tag: the same workflow file at a full
#                         commit id. The result says that such an image is not admitted anywhere.
#
# Exit codes: 0 all proven; 1 something is refused; 2 misuse, or a tool that could not answer (network,
# registry): then nothing is said about that check.
#
# Usage: verify-image.sh IMAGE@sha256:DIGEST --repository OWNER/REPO --commit SHA --profile P [--chart] [--required KIND,…] [--candidate IDENTITY]
set -euo pipefail

ISSUER=https://token.actions.githubusercontent.com
WORKFLOW=https://github.com/lodestar-platform/pipelines/.github/workflows/reusable-build-sign-attest.yml
CHART_WORKFLOW=https://github.com/lodestar-platform/pipelines/.github/workflows/reusable-chart-release.yml
NUMBER='(0|[1-9][0-9]*)'
TYPES=https://lodestar-platform.github.io/attestations
# What gh and cosign say when they looked and it is not proven. Anything else is no answer.
NOT_PROVEN='no matching (signatures|attestations)|no signatures (found|associated)|no attestations (found|were verified)'
NOT_PROVEN+='|verifying with issuer|(Sigstore|Policy) verification failed'
NOT_PROVEN+='|expected (SourceRepository[A-Za-z]*|BuildSignerDigest|Issuer) to be '

misuse() {
  echo "verify-image: $1" >&2
  exit 2
}

case "${1:-}" in
  -h | --help)
    sed -n '2,/^# Usage:/p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
    exit 0
    ;;
esac
image="" repository="" commit="" profile="" required="" candidate="" is_candidate=0 chart=0
while (($#)); do
  case "$1" in
    --repository | --commit | --profile | --required | --candidate)
      (($# >= 2)) || misuse "$1 needs a value"
      case "$1" in
        --repository) repository="$2" ;;
        --commit) commit="$2" ;;
        --profile) profile="$2" ;;
        --required) required="$2" ;;
        --candidate) candidate="$2" is_candidate=1 ;;
      esac
      shift 2
      ;;
    --chart)
      chart=1
      shift
      ;;
    -*) misuse "unknown option $1" ;;
    *)
      [[ -z "${image}" ]] || misuse "one image at a time"
      image="$1"
      shift
      ;;
  esac
done
[[ "${image}" =~ ^[a-z0-9][A-Za-z0-9._/:-]*@sha256:[0-9a-f]{64}$ ]] ||
  misuse "name the image by its digest: IMAGE@sha256:…"
[[ "${repository}" =~ ^[A-Za-z0-9][A-Za-z0-9-]*/[A-Za-z0-9._-]+$ ]] || misuse "--repository OWNER/REPO"
[[ "${commit}" =~ ^[0-9a-f]{40}$ ]] || misuse "--commit takes a full commit id"
[[ "${profile}" =~ ^[a-z][a-z-]*$ ]] || misuse "--profile names the gate profile"
[[ -z "${required}" || "${required}" =~ ^[a-z-]+(,[a-z-]+)*$ ]] || misuse "--required KIND,KIND"
kinds=()
IFS=, read -r -a kinds <<<"${required}"
for kind in "${kinds[@]}"; do
  case "${kind}" in
    vulnerability-scan | licences | dast | test-summary) ;;
    *) misuse "unknown kind: ${kind}" ;;
  esac
done
if ((chart)); then
  WORKFLOW="${CHART_WORKFLOW}"
  for kind in "${kinds[@]}"; do [[ "${kind}" == test-summary ]] || misuse "a chart has no ${kind} statement"; done
  kinds=(test-summary)
fi
FINAL_TAG="^${WORKFLOW//./\\.}@refs/tags/v${NUMBER}\\.${NUMBER}\\.${NUMBER}\$"

if ((is_candidate)); then
  [[ "${candidate%@*}" == "${WORKFLOW}" && "${candidate##*@}" =~ ^[0-9a-f]{40}$ ]] ||
    misuse "--candidate takes ${WORKFLOW}@ and a full commit id"
  cosign_identity=(--certificate-identity "${candidate}")
  gh_identity=(--cert-identity "${candidate}")
else
  cosign_identity=(--certificate-identity-regexp "${FINAL_TAG}")
  gh_identity=(--cert-identity-regex "${FINAL_TAG}")
fi

work="$(mktemp -d)"
trap 'rm -rf "${work:?}"' EXIT
refused=0 unanswered=0

first_line() { grep -m 1 . "$1" || echo "no message"; }
no_answer() { # NAME WHY
  echo "NO ANSWER $1: $2"
  unanswered=1
}
# failed NAME — a tool ended with an error: refused only when it says that nothing is proven.
failed() {
  if grep -qE "${NOT_PROVEN}" "${work}/error"; then
    echo "REFUSED $1: $(first_line "${work}/error")"
    refused=1
  else
    no_answer "$1" "$(first_line "${work}/error")"
  fi
}

if cosign verify "${image}" --certificate-oidc-issuer "${ISSUER}" "${cosign_identity[@]}" \
  --certificate-github-workflow-repository "${repository}" --certificate-github-workflow-sha "${commit}" \
  >/dev/null 2>"${work}/error"; then
  echo "ok signature"
else
  failed signature
fi

# statement NAME TYPE OURS — every verified statement of TYPE; one of our own must also say passed.
statement() {
  local why
  if ! gh attestation verify "oci://${image}" --bundle-from-oci --repo "${repository}" \
    "${gh_identity[@]}" --cert-oidc-issuer "${ISSUER}" --source-digest "${commit}" \
    --predicate-type "$2" --limit 1000 --format json >"${work}/found" 2>"${work}/error"; then
    failed "$1"
    return
  fi
  if ! why="$(jq -r --arg type "$2" --arg commit "${commit}" --arg profile "${profile}" --argjson ours "$3" \
    --argjson candidate "$((is_candidate))" '
    if type != "array" then error("not a list") elif length >= 1000 then error("too many statements") else . end
    | if length == 0 then "no statement" else
      [.[] | .verificationResult.statement
        | if .predicateType != $type then "a statement of another type"
          elif $ours | not then empty
          elif .predicate.candidate and $candidate == 0 then "a statement made with a candidate of the CI"
          elif .predicate.result != "passed" then "a statement does not say passed"
          elif .predicate.commit != $commit then "a statement of another commit"
          elif .predicate.profile != $profile then "a statement of another profile"
          else empty end]
      | unique | join(", ") end' "${work}/found" 2>"${work}/error")"; then
    no_answer "$1" "its answer cannot be read"
  elif [[ -n "${why}" ]]; then
    echo "REFUSED $1: ${why}"
    refused=1
  else
    echo "ok $1"
  fi
}

statement provenance https://slsa.dev/provenance/v1 false
((chart)) || statement sbom https://cyclonedx.org/bom false
for kind in "${kinds[@]}"; do
  statement "${kind}" "${TYPES}/${kind}/v1" true
done

((is_candidate == 0)) || echo "candidate: not admitted anywhere"
((unanswered == 0)) || exit 2
exit "${refused}"
