#!/usr/bin/env bats
# -----------------------------------------------------------------------------
# sha256.bats — scripts/lib/sha256.sh, the sha256 helper of kubeconform.sh: GNU
# sha256sum where there is one, shasum -a 256 where there is not (macOS). Without sha256sum kubeconform.sh uses it: kubeconform.bats.
# -----------------------------------------------------------------------------

setup() {
  REPO_ROOT="$(cd "${BATS_TEST_DIRNAME}/../.." && pwd)"
  printf 'abc' >"${BATS_TEST_TMPDIR}/f"
  ABC=ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad
  # macOS has shasum, not GNU sha256sum: every tool of /usr/bin but sha256sum, and a shasum that calls it.
  NOSHA="${BATS_TEST_TMPDIR}/nosha"
  mkdir -p "${NOSHA}"
  for f in /usr/bin/*; do [ "${f##*/}" = sha256sum ] || ln -sf "${f}" "${NOSHA}/"; done
  rm -f "${NOSHA}/shasum"
  # shellcheck disable=SC2016 # the shim expands its own arguments
  printf '#!/bin/sh\n[ "$1" = -a ] && [ "$2" = 256 ] || exit 2\nshift 2\nexec /usr/bin/sha256sum "$@"\n' >"${NOSHA}/shasum"
  chmod +x "${NOSHA}/shasum"
}

# shellcheck disable=SC2016 # the inner bash expands its own arguments
@test "the helper hashes a file and stdin with sha256sum" {
  run bash -c 'source "$1"; sha256::hash "$2"; sha256::hash < "$2"' _ "${REPO_ROOT}/scripts/lib/sha256.sh" "${BATS_TEST_TMPDIR}/f"
  [ "${status}" -eq 0 ]
  [ "${output}" = "${ABC}"$'\n'"${ABC}" ]
}

# shellcheck disable=SC2016 # the inner bash expands its own arguments
@test "without sha256sum on PATH the helper uses shasum -a 256" {
  [ ! -e "${NOSHA}/sha256sum" ]
  run env PATH="${NOSHA}" bash -c 'source "$1"; sha256::hash "$2"; sha256::hash < "$2"' _ "${REPO_ROOT}/scripts/lib/sha256.sh" "${BATS_TEST_TMPDIR}/f"
  [ "${status}" -eq 0 ]
  [ "${output}" = "${ABC}"$'\n'"${ABC}" ]
}
