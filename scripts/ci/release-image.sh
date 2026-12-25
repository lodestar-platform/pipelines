#!/usr/bin/env bash
# release-image.sh — the registry steps of the image workflow. Every image is named by a digest.
#
# Usage: release-image.sh pushed REPOSITORY DIGEST           the registry has the pushed DIGEST
#        release-image.sh index REPOSITORY TAG DIGEST...     make the index of the platforms; prints its digest
#        release-image.sh release REPOSITORY TAG DIGEST      put the release tag on DIGEST; never moves it
#        release-image.sh latest REPOSITORY DIGEST           move `latest` to DIGEST and read it back
#        release-image.sh unused REPOSITORY TAG              TAG names nothing yet (before a push that overwrites)
# Needs docker with buildx, and python3 for `index`. Exit codes: 0 done, 1 refused or failed, 2 misuse.
set -Eeuo pipefail

own="$(CDPATH='' cd -- "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
retry="${own}/scripts/ci/retry.sh"

misuse() {
  echo "release-image: $1" >&2
  exit 2
}
fail() {
  echo "::error::$1" >&2
  exit 1
}
is_digest() { [[ "$1" =~ ^sha256:[0-9a-f]{64}$ ]]; }
is_tag() { [[ "$1" =~ ^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$ && "$1" != latest ]]; }

# digest_of REFERENCE: the digest the registry has for it. The registry can answer "not found" for a moment after
# a push: ask again for up to 25 seconds.
digest_of() {
  bash "${retry}" 6 5 60 docker buildx imagetools inspect "$1" --format '{{.Manifest.Digest}}'
}

# named REFERENCE: the digest under a tag, or nothing when the registry says it has no such tag. Any other answer,
# three times, is a failure: it is not "nothing".
named() {
  local attempt out
  for attempt in 1 2 3; do
    if out="$(bash "${retry}" 1 0 60 docker buildx imagetools inspect "$1" --format '{{.Manifest.Digest}}' 2>"${errors}")"; then
      is_digest "${out}" || return 1
      echo "${out}"
      return 0
    fi
    ! grep -qxF "ERROR: $1: not found" "${errors}" || return 0
    cat "${errors}" >&2
    printf 'release-image: no answer about %s (attempt %s)\n' "$1" "${attempt}" >&2
    ((attempt == 3)) || sleep 5
  done
  return 1
}

(($# >= 1)) || misuse "pushed, index or latest"
command="$1"
shift
(($# >= 2)) || misuse "${command} needs a repository and more"
repository="$1"
[[ "${repository}" =~ ^ghcr\.io/[a-z0-9._/-]+$ ]] || misuse "not a repository of ghcr.io"
shift

case "${command}" in
  pushed)
    (($# == 1)) || misuse "one digest"
    is_digest "$1" || misuse "not a digest"
    found="$(digest_of "${repository}@$1")" || fail "the registry does not have ${repository}@$1"
    [[ "${found}" == "$1" ]] || fail "digest mismatch for ${repository}: pushed $1, registry ${found}"
    ;;
  index)
    (($# >= 2)) || misuse "a tag and the digests"
    tag="$1"
    shift
    is_tag "${tag}" || misuse "not an immutable tag"
    sources=()
    for digest in "$@"; do
      is_digest "${digest}" || misuse "not a digest"
      sources+=("${repository}@${digest}")
    done
    # An index from exact digests: repeating the call is safe, and ghcr.io token timeouts are transient.
    metadata="$(mktemp)"
    trap 'rm -f "${metadata:?}"' EXIT
    bash "${retry}" 3 10 300 docker buildx imagetools create --metadata-file "${metadata}" \
      --tag "${repository}:${tag}" "${sources[@]}" >&2 || fail "cannot create the index of ${repository}"
    # The digest of what this call made, not of what the tag names now.
    made="$(METADATA_FILE="${metadata}" python3 "${own}/scripts/image_release.py" metadata-digest)" ||
      fail "no digest of the index of ${repository}"
    is_digest "${made}" || fail "no digest of the index of ${repository}"
    found="$(digest_of "${repository}@${made}")" || fail "the registry does not have the index ${made}"
    [[ "${found}" == "${made}" ]] || fail "digest mismatch for ${repository}: made ${made}, registry ${found}"
    echo "${made}"
    ;;
  release)
    (($# == 2)) || misuse "a tag and one digest"
    is_tag "$1" || misuse "not a release tag"
    is_digest "$2" || misuse "not a digest"
    reference="${repository}:$1"
    errors="$(mktemp)"
    trap 'rm -f "${errors:?}"' EXIT
    found="$(named "${reference}")" || fail "the registry did not say what ${reference} names: nothing was tagged"
    if [[ -n "${found}" ]]; then
      [[ "${found}" == "$2" ]] || fail "${reference} already names ${found}, not $2: this commit was released \
before. That image stays. Release a new commit, or delete that version of the package and run again"
      exit 0
    fi
    bash "${retry}" 3 10 300 docker buildx imagetools create --tag "${reference}" "${repository}@$2" >&2 ||
      fail "cannot set ${reference}"
    found="$(digest_of "${reference}")" || fail "cannot read ${reference}"
    [[ "${found}" == "$2" ]] || fail "${reference} is ${found}, not $2"
    ;;
  unused)
    (($# == 1)) || misuse "one tag"
    is_tag "$1" || misuse "not a version tag"
    reference="${repository}:$1"
    errors="$(mktemp)"
    trap 'rm -f "${errors:?}"' EXIT
    found="$(named "${reference}")" || fail "the registry did not say what ${reference} names: nothing was pushed"
    [[ -z "${found}" ]] || fail "${reference} already exists (${found}): a version is pushed once. Release a new \
version, or delete that version of the package and run the failed jobs again"
    ;;
  latest)
    (($# == 1)) || misuse "one digest"
    is_digest "$1" || misuse "not a digest"
    bash "${retry}" 3 10 300 docker buildx imagetools create --tag "${repository}:latest" "${repository}@$1" >&2 ||
      fail "cannot move latest of ${repository}"
    found="$(digest_of "${repository}:latest")" || fail "cannot read latest of ${repository}"
    [[ "${found}" == "$1" ]] || fail "latest of ${repository} is ${found}, not $1"
    ;;
  *) misuse "unknown command" ;;
esac
