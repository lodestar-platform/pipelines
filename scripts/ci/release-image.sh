#!/usr/bin/env bash
# release-image.sh — the registry steps of the image workflow. Every image is named by a digest.
#
# Usage: release-image.sh pushed REPOSITORY DIGEST           the registry has the pushed DIGEST
#        release-image.sh index REPOSITORY TAG DIGEST...     make the index of the platforms; prints its digest
#        release-image.sh latest REPOSITORY DIGEST           move `latest` to DIGEST and read it back
# Needs docker with buildx. Exit codes: 0 done, 1 refused or failed, 2 misuse.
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

# digest_of REFERENCE: the digest the registry has for it. The registry can answer "not found" for a moment after
# a push: ask again for up to 25 seconds.
digest_of() {
  bash "${retry}" 6 5 60 docker buildx imagetools inspect "$1" --format '{{.Manifest.Digest}}'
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
    [[ "${tag}" =~ ^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$ && "${tag}" != latest ]] || misuse "not an immutable tag"
    sources=()
    for digest in "$@"; do
      is_digest "${digest}" || misuse "not a digest"
      sources+=("${repository}@${digest}")
    done
    # An index from exact digests: repeating the call is safe, and ghcr.io token timeouts are transient.
    bash "${retry}" 3 10 300 docker buildx imagetools create --tag "${repository}:${tag}" "${sources[@]}" >&2 ||
      fail "cannot create the index of ${repository}"
    found="$(digest_of "${repository}:${tag}")" || fail "cannot read the index of ${repository}"
    is_digest "${found}" || fail "no valid index digest for ${repository}:${tag}"
    echo "${found}"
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
