#!/usr/bin/env bash
# Verify that a built image's captured immutable digest (from verify:registry's
# image-digests.env) matches the digest of an image actually present somewhere
# (a deployed/pulled `repository@sha256:…`). This is a Compose/main-flavour aid:
# that flavour has no helm `deploy:verify` to pin the deploy by digest, so this
# is how you confirm a running image is the one that was signed + attested — it
# is NOT admission enforcement (see wiki/ROADMAP-supply-chain.md for the Kyverno
# control that would enforce this at deploy time).
#
# Usage:
#   verify-image-digest.sh --digest <KEY> --actual <repository@sha256:...> [--env <file>]
#     --digest KEY   the <ID>_IMAGE_DIGEST key to read from the digest env
#     --actual REF   the image reference to check (tag or digest form)
#     --env FILE     the digest env (default: image-digests.env in $PWD)
#
# The digest env is read as data, never run: each line is KEY=VALUE (KEY a variable
# name, VALUE only letters, digits and @ : . _ / + -), a comment, or blank. Any other
# line is exit 2, naming the file and line number (not its content).
#
# Exit 0 if the captured digest equals the digest in --actual; 1 on a mismatch, a
# missing key or a value without a digest; 2 on misuse (a flag with no value, a KEY
# that is not a variable name, a missing or malformed digest env, an --actual
# without a digest) — each with a clear message.
set -Eeuo pipefail

# -h or --help as the only argument: print the usage and stop. This runs before the library is
# sourced, so it needs no other command, no trap and no banner.
if [ "$#" -eq 1 ]; then
  case "$1" in
    -h|--help)
      printf '%s\n' \
        'verify-image-digest.sh: check that an image reference carries the digest captured at build time.' \
        '' \
        'Usage: verify-image-digest.sh --digest <KEY> --actual <repository@sha256:...> [--env <file>]' \
        '  --digest KEY   the variable to read from the digest env (letters, digits, _)' \
        '  --actual REF   the image reference to check (repository@sha256:... or a bare sha256:...)' \
        '  --env FILE     the digest env, KEY=VALUE lines read as data (default: image-digests.env)' \
        '' \
        'Environment:' \
        '  DIGEST_ENV  the digest env when --env is not given (default: image-digests.env)' \
        '  NO_COLOR    switch colour off' \
        '  LIB_TS=0    no time stamp on log lines' \
        '' \
        'Exit codes:' \
        '  0  the digests match' \
        '  1  a mismatch, a missing key, or a captured value without a digest' \
        '  2  misuse: a missing value or argument, an unknown argument, a bad KEY, a missing or' \
        '     malformed digest env, or an --actual without a digest' \
        '' \
        'Example:' \
        '  verify-image-digest.sh --digest BACKEND_IMAGE_DIGEST --actual '"'"'registry.example.test/app@sha256:<64 hex digits>'"'"''
      exit 0 ;;
  esac
fi

# Shared security runtime: CI-clean logging/banners (colour degrades off on a
# non-TTY, so piped CI logs stay clean text) and the ERR trap. This is a
# read-only verification *aid* — it compares the captured digest against a
# running image's digest as a plain string check: no crypto, no deploy-time
# blocking (see wiki/ROADMAP-supply-chain.md for the Kyverno control that would
# enforce this at deploy time).
# shellcheck source=/dev/null
source "$(dirname "$0")/_helpers.sh"
trap 'trap_err' ERR

DIGEST_ENV="${DIGEST_ENV:-image-digests.env}"
KEY=""
ACTUAL=""

lib_banner "verify-image-digest" "Confirm a running image matches the captured digest"

USAGE="usage: verify-image-digest.sh --digest <KEY> --actual <repository@sha256:...> [--env <file>]"
while [ $# -gt 0 ]; do
  case "$1" in
    --digest|--actual|--env)
      if [ $# -lt 2 ]; then error "verify-image-digest: $1 needs a value; ${USAGE}"; exit 2; fi
      case "$1" in
        --digest) KEY="$2" ;;
        --actual) ACTUAL="$2" ;;
        --env)    DIGEST_ENV="$2" ;;
      esac
      shift 2 ;;
    *) error "verify-image-digest: unknown argument: $1"; exit 2 ;;
  esac
done

if [ -z "${KEY}" ] || [ -z "${ACTUAL}" ]; then
  error "${USAGE}"
  exit 2
fi
if ! [[ "${KEY}" =~ ^[A-Za-z_][A-Za-z0-9_]*$ ]]; then
  error "verify-image-digest: --digest must be a variable name (letters, digits, _; not starting with a digit)"
  exit 2
fi
if [ ! -f "${DIGEST_ENV}" ]; then
  error "digest env not found: ${DIGEST_ENV}"
  exit 2
fi

# Read the captured digest for KEY from the dotenv as data: nothing in the file runs,
# and KEY is only compared, never expanded. The last line for KEY wins, as a shell
# would have it.
CAPTURED_RAW=""
lineno=0
while IFS= read -r line || [ -n "${line}" ]; do
  lineno=$((lineno + 1))
  if [[ "${line}" =~ ^[[:space:]]*(#.*)?$ ]]; then continue; fi
  if [[ "${line}" =~ ^([A-Za-z_][A-Za-z0-9_]*)=([A-Za-z0-9@:._/+-]+)$ ]]; then
    if [ "${BASH_REMATCH[1]}" = "${KEY}" ]; then CAPTURED_RAW="${BASH_REMATCH[2]}"; fi
    continue
  fi
  hint="KEY=VALUE, a comment, or blank"
  if [[ "${line}" == *$'\r' ]]; then hint="the line ends in a carriage return (CRLF): convert the file to LF line endings"; fi
  error "${DIGEST_ENV}:${lineno}: not a KEY=VALUE line (the digest env is read as data: ${hint})"
  exit 2
done < "${DIGEST_ENV}"
CAPTURED="$(printf '%s' "${CAPTURED_RAW}" | sed -n 's/^.*\(sha256:[0-9a-f]\{64\}\).*/\1/p' | head -n1)"
if [ -z "${CAPTURED}" ]; then
  error "no captured digest for ${KEY} in ${DIGEST_ENV}"
  exit 1
fi

# The digest is the part after '@' in a canonical ref; tolerate a bare sha256:… too.
ACTUAL_DIGEST="$(printf '%s' "${ACTUAL}" | sed -n 's/^.*\(sha256:[0-9a-f]\{64\}\).*/\1/p' | head -n1)"
if [ -z "${ACTUAL_DIGEST}" ]; then
  error "--actual has no sha256 digest: ${ACTUAL}"
  exit 2
fi

if [ "${CAPTURED}" = "${ACTUAL_DIGEST}" ]; then
  success "OK: ${KEY} digest matches ${ACTUAL}"
  exit 0
fi
error "MISMATCH: ${KEY} captured ${CAPTURED} but --actual is ${ACTUAL_DIGEST}"
exit 1
