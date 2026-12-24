#!/usr/bin/env bats
# -----------------------------------------------------------------------------
# helpers-redact.bats — the scanner scripts' own messages hide a registered
# secret: helpers_redact_add / helpers_redact_add_url, the log functions of
# _helpers.sh, trap_err, safe_load_env and mask_conn.
# Every value here is made up.
# -----------------------------------------------------------------------------
# shellcheck disable=SC2016 # stub bodies and fixtures are single-quoted on purpose

bats_require_minimum_version 1.5.0

setup() {
  H="${BATS_TEST_DIRNAME}/../../infra/security/_helpers.sh"
  export LIB_TS=0 NO_COLOR=1
}

# The URL rows: URL, then what must be registered ("|" between values, "-" for nothing),
# then what mask_conn prints.
_row() {
  case "$1" in
    1)
      URL='postgresql+asyncpg://app:aB3/xY9quartz@db/app'
      WANT='aB3/xY9quartz'
      MASKED='postgresql+asyncpg://app:****@db/app'
      ;;
    2)
      URL='postgresql://app:zephyr@quartz@db/app'
      WANT='zephyr@quartz|zephyr'
      MASKED='postgresql://app:****@db/app'
      ;;
    3)
      URL='postgresql+asyncpg://:quartz-pass@db/app'
      WANT='quartz-pass'
      MASKED='postgresql+asyncpg://:****@db/app'
      ;;
    4)
      URL='postgresql+asyncpg://app@db:5432/app?password=quartz-pass'
      WANT='quartz-pass'
      MASKED='postgresql+asyncpg://app@db:5432/app?password=****'
      ;;
    5)
      URL='postgresql://app:ab\cquartz%2Fx@db/app'
      WANT='ab\cquartz%2Fx|ab\cquartz/x'
      MASKED='postgresql://app:****@db/app'
      ;;
    6)
      URL='https://host.example.test:8443/a@b'
      WANT='-'
      MASKED='https://host.example.test:****@b'
      ;;
    7)
      URL='postgresql://db:5432/app'
      WANT='-'
      MASKED='postgresql://db:5432/app'
      ;;
    8)
      URL='postgresql://app:marble-pw@db/app'
      WANT='marble-pw'
      MASKED='postgresql://app:****@db/app'
      ;;
    9)
      URL='postgresql+asyncpg://app@tenant:quartz-pass@db/app'
      WANT='quartz-pass'
      MASKED='postgresql+asyncpg://app@tenant:****@db/app'
      ;;
    10)
      URL='https://abcdefghijklmnopqrstuvwx:@host/a'
      WANT='abcdefghijklmnopqrstuvwx'
      MASKED='https://abcdefghijklmnopqrstuvwx:****@host/a'
      ;;
    11)
      URL='postgresql://app@db/a?password=abcd#quartz'
      WANT='abcd#quartz'
      MASKED='postgresql://app@db/a?password=****'
      ;;
    12)
      URL='postgresql://db:5432/app?user=app&password=zephyr@quartz'
      WANT='5432/app?user=app&password=zephyr|zephyr@quartz'
      MASKED='postgresql://db:5432/app?user=app&password=****'
      ;;
    13)
      URL='postgresql://app:100%quartz%21x@db/a'
      WANT='100%quartz%21x|100%quartz!x'
      MASKED='postgresql://app:****@db/a'
      ;;
    14)
      URL='postgresql://app@db/a?SSLPassword=quartz-pass'
      WANT='quartz-pass'
      MASKED='postgresql://app@db/a?SSLPassword=****'
      ;;
  esac
}

@test "each _helpers.sh print function hides a registered value" {
  run --separate-stderr bash -c '
    source "$1"; helpers_redact_add quartz-secret-77
    log "a quartz-secret-77 b"; success "c quartz-secret-77 d"
    warn "e quartz-secret-77 f"; error "g quartz-secret-77 h"
    ( die "i quartz-secret-77 j" ) || echo "die rc=$?"' _ "${H}"
  [ "${output}" = $'a *** b\nc *** d\ndie rc=2' ]
  [ "${stderr}" = $'e *** f\ng *** h\ni *** j' ]
}

@test "with nothing registered every print function prints the same bytes as before" {
  run --separate-stderr bash -c '
    source "$1"
    log "a  b"; success "c d"; warn "e f"; error "g h"; ( die "i j" ) || echo "rc=$?"' _ "${H}"
  [ "${output}" = $'a  b\nc d\nrc=2' ]
  [ "${stderr}" = $'e f\ng h\ni j' ]
}

@test "with nothing registered no redaction runs; once a value is registered it does" {
  run bash -c '
    source "$1"
    M="$2"; _sec_redact_stream() { : > "$M"; cat; }
    log x; warn x; error x; success x; ( die x ) 2>/dev/null; [[ ! -e "$2" ]] && echo untouched
    helpers_redact_add quartz-secret-77; log x; [[ -e "$2" ]] && echo ran' _ "${H}" "${BATS_TEST_TMPDIR}/marker"
  [[ "${output}" == *untouched* ]]
  [[ "${output}" == *ran* ]]
}

@test "helpers_redact_add skips a short value with a warning and takes each long line of a multi-line value" {
  run --separate-stderr bash -c '
    source "$1"
    helpers_redact_add abc; echo "rc=$?"
    helpers_redact_add ""; echo "empty rc=$?"
    helpers_redact_add $'"'"'line-one-77\nab\nline-two-88'"'"'; echo "multi rc=$?"
    log "line-one-77 ab line-two-88"' _ "${H}"
  [[ "${output}" == *"rc=1"* ]]
  [[ "${output}" == *"empty rc=0"* ]]
  [[ "${output}" == *"multi rc=0"* ]]
  [[ "${output}" == *"*** ab ***"* ]]
  [[ "${stderr}" == *"shorter than 4 characters"* ]]
}

@test "a registered value needs no digit boundary mix-up: 10.0.0.1 leaves 10.0.0.11 alone" {
  run bash -c 'source "$1"; helpers_redact_add 10.0.0.1; log "10.0.0.1 and 10.0.0.11"' _ "${H}"
  [ "${output}" = "*** and 10.0.0.11" ]
}

@test "trap_err hides a registered value in the failed command" {
  run --separate-stderr bash -c '
    source "$1"; set -Eeuo pipefail; trap trap_err ERR
    helpers_redact_add quartz-secret-77
    false quartz-secret-77 now' _ "${H}"
  [ "${status}" -eq 1 ]
  [[ "${stderr}" == *"false *** now (exit 1)"* ]]
  [[ "${stderr}" != *quartz-secret-77* ]]
}

@test "trap_err with nothing registered still names the command" {
  run --separate-stderr bash -c '
    source "$1"; set -Eeuo pipefail; trap trap_err ERR
    false plain-arg' _ "${H}"
  [ "${status}" -eq 1 ]
  [[ "${stderr}" == *"false plain-arg (exit 1)"* ]]
}

@test "safe_load_env hides a token, and keeps REGISTRY and GITHUB_REPOSITORY readable" {
  printf 'TOKEN=quartz-token-99\nREGISTRY=ghcr.io\nGITHUB_REPOSITORY=owner/name\n' >"${BATS_TEST_TMPDIR}/.env.local"
  run bash -c '
    source "$1"; declare -A E=(); safe_load_env "$2" E
    log "t=${E[TOKEN]} r=${E[REGISTRY]} g=${E[GITHUB_REPOSITORY]}"' _ "${H}" "${BATS_TEST_TMPDIR}/.env.local"
  [ "${output}" = "t=*** r=ghcr.io g=owner/name" ]
}

@test "safe_load_env registers by the key rule" {
  cat >"${BATS_TEST_TMPDIR}/e" <<'ENV'
CORS_ALLOW_CREDENTIALS=true
ACCESS_TOKEN_EXPIRE_MINUTES=1440
SECRETS_DIR=/run/secrets/app
SECRET_STORE_NAME=my-store
API_KEY_HEADER=X-API-Key
CORS_ALLOW_HEADERS=Content-Type
RATE_LIMIT_STORAGE=redis://:pw-marble@host
DATABASE_URI=postgresql://app:marble-pw@db/app
OPENAI_APIKEY=marble-apikey
OTEL_EXPORTER_OTLP_HEADERS=authorization=Bearer marble-token
ENV
  run bash -c '
    source "$1"; declare -A E=(); safe_load_env "$2" E
    log "true 1440 /run/secrets/app my-store X-API-Key Content-Type"
    log "pw-marble marble-pw marble-apikey marble-token"' _ "${H}" "${BATS_TEST_TMPDIR}/e"
  [ "${lines[0]}" = "true 1440 /run/secrets/app my-store X-API-Key Content-Type" ]
  [ "${lines[1]}" = "*** *** *** ***" ]
}

@test "safe_load_env keeps its warnings, its array and its return value" {
  printf 'GOOD=one-two-three\nnot a line\n9BAD=x\nTOKEN="quoted-secret-5"\n' >"${BATS_TEST_TMPDIR}/e"
  run --separate-stderr bash -c '
    source "$1"; declare -A E=(); safe_load_env "$2" E; echo "rc=$?"; echo "${E[GOOD]}|${E[TOKEN]}"' _ "${H}" "${BATS_TEST_TMPDIR}/e"
  [[ "${output}" == *"rc=0"* ]]
  [[ "${output}" == *"one-two-three|quoted-secret-5"* ]]
  [[ "${stderr}" == *"skipping malformed line"* ]]
  [[ "${stderr}" == *"skipping invalid key"*"/e:3 (its text is not printed)"* ]]
  [[ "${stderr}" != *9BAD* ]]
}

@test "helpers_redact_add_url registers what T8a's table lists, for every row" {
  local n
  for n in 1 2 3 4 5 6 7 8 9 10 11 12 13 14; do
    _row "${n}"
    run bash -c '
      source "$1"; helpers_redact_add_url "$2"
      if [[ ${#_SEC_REDACT_VALUES[@]} -eq 0 ]]; then echo "-"; else (IFS="|"; echo "${_SEC_REDACT_VALUES[*]}"); fi' _ "${H}" "${URL}"
    [ "${output}" = "${WANT}" ] || {
      echo "row ${n}: got [${output}] want [${WANT}]"; return 1
    }
  done
}

@test "helpers_redact_add_url does nothing for a text without ://, and returns 0" {
  run bash -c 'source "$1"; helpers_redact_add_url "app:quartz-pass@db"; echo "rc=$? n=${#_SEC_REDACT_VALUES[@]}"' _ "${H}"
  [ "${output}" = "rc=0 n=0" ]
}

@test "helpers_redact_add_url hides the query password and the token user of an https URL" {
  run bash -c '
    source "$1"
    helpers_redact_add_url "https://abcdefghijklmnop12345@host.example.test/x"
    helpers_redact_add_url "https://host.example.test/x?sslpassword=quartz-ssl&pwd=quartz-pwd#f"
    log "abcdefghijklmnop12345 quartz-ssl quartz-pwd"' _ "${H}"
  [ "${output}" = "*** *** ***" ]
}

@test "mask_conn gives T8a's output for every row" {
  local n
  for n in 1 2 3 4 5 6 7 8 9 10 11 12 13 14; do
    _row "${n}"
    run bash -c 'source "$1"; mask_conn "$2"' _ "${H}" "${URL}"
    [ "${output}" = "${MASKED}" ] || {
      echo "row ${n}: got [${output}] want [${MASKED}]"; return 1
    }
  done
}

@test "mask_conn prints an ordinary URL as before" {
  run bash -c 'source "$1"; mask_conn "https://example.test/path"; echo; mask_conn "postgresql://u:p@host/db"' _ "${H}"
  [ "${lines[0]}" = "https://example.test/path" ]
  [ "${lines[1]}" = "postgresql://u:****@host/db" ]
}

@test "the invalid-key warning names the file and the line, never the key" {
  printf 'postgresql://app:marble-pw@db/app?sslmode=require\n' >"${BATS_TEST_TMPDIR}/e"
  run --separate-stderr bash -c 'source "$1"; declare -A E=(); safe_load_env "$2" E' _ "${H}" "${BATS_TEST_TMPDIR}/e"
  [[ "${stderr}" == *"skipping invalid key ${BATS_TEST_TMPDIR}/e:1 (its text is not printed)"* ]]
  [[ "${stderr}" != *marble-pw* ]]
}

@test "run, _show_run and confirm hide a registered value in a dry run" {
  run bash -c '
    source "$1"; DRY_RUN=true; helpers_redact_add quartz-secret-77
    run docker login quartz-secret-77; confirm "push quartz-secret-77?"' _ "${H}"
  [[ "${output}" == *"docker login ***"* ]]
  [[ "${output}" == *"would confirm: push ***?"* ]]
  [[ "${output}" != *quartz* ]]
  run bash -c '
    source "$1"; helpers_redact_add quartz-secret-77; _show_run docker login quartz-secret-77' _ "${H}"
  [[ "${output}" == *"docker login ***"* ]]
  [[ "${output}" != *quartz* ]]
}
