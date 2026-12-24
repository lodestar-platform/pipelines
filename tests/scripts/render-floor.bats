#!/usr/bin/env bats
# -----------------------------------------------------------------------------
# render-floor.sh — a render with fewer `kind:` documents than the floor fails, with a clear message.
# -----------------------------------------------------------------------------

setup() {
  SCRIPT="$(dirname "${BATS_TEST_DIRNAME}")/../scripts/ci/render-floor.sh"
}

@test "an empty render (0 documents) fails below any floor" {
  run bash -c "printf '' | bash '${SCRIPT}' 1"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"has 0 resources, below the floor of 1"* ]]
}

@test "a render under the floor fails and names the render" {
  run bash -c "printf 'kind: A\n---\nkind: B\n' | bash '${SCRIPT}' 3 'default values'"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"default values has 2 resources, below the floor of 3"* ]]
}

@test "a render at the floor passes" {
  run bash -c "printf 'kind: A\n---\nkind: B\n' | bash '${SCRIPT}' 2"
  [ "${status}" -eq 0 ]
}

@test "indented kind: lines (a field of a resource) are not counted" {
  run bash -c "printf 'kind: A\nspec:\n  kind: B\n' | bash '${SCRIPT}' 2"
  [ "${status}" -eq 1 ]
}

@test "no floor given: usage error" {
  run bash "${SCRIPT}" </dev/null
  [ "${status}" -eq 2 ]
}

@test "-h and --help print the usage and exit 0" {
  run bash "${SCRIPT}" -h
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"usage: render-floor.sh MIN [NAME]"* ]]
  run bash "${SCRIPT}" --help
  [ "${status}" -eq 0 ]
}

@test "a minimum that is not a whole number from 1 to four digits is exit 2, before stdin is read" {
  local m
  for m in '' 0 00 -1 abc 1.5 ' 3' 12345 +2 0x10; do
    run bash -c "printf 'kind: A\n' | bash '${SCRIPT}' '${m}' x"
    [ "${status}" -eq 2 ] || {
      echo "minimum '${m}' gave ${status}"; return 1
    }
    [[ "${output}" == *"usage: render-floor.sh MIN [NAME]"* ]] || [[ "${output}" == *"whole number"* ]]
  done
}

@test "an empty render with no stdin does not pass a bad minimum" {
  run bash "${SCRIPT}" 08 x </dev/null
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"below the floor of 8"* ]]
}

@test "a leading zero is decimal: 08 is 8, 010 is 10" {
  run bash -c "printf 'kind: A\n' | bash '${SCRIPT}' 010 x"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"below the floor of 10"* ]]
}

@test "a minimum of four digits is accepted" {
  run bash -c "printf 'kind: A\n' | bash '${SCRIPT}' 9999 x"
  [ "${status}" -eq 1 ]
}

@test "more than two arguments is exit 2" {
  run bash -c "printf 'kind: A\n' | bash '${SCRIPT}' 1 name extra"
  [ "${status}" -eq 2 ]
}

@test "a read error of grep is not 'no resources': exit 2 with a message" {
  # grep is replaced by one that fails with 2, as an unreadable stdin would
  mkdir -p "${BATS_TEST_TMPDIR}/bin"
  printf '#!/bin/sh\nexit 2\n' >"${BATS_TEST_TMPDIR}/bin/grep"
  chmod +x "${BATS_TEST_TMPDIR}/bin/grep"
  run env PATH="${BATS_TEST_TMPDIR}/bin:${PATH}" bash "${SCRIPT}" 1 x </dev/null
  [ "${status}" -eq 2 ]
  [[ "${output}" == *"could not read the render"* ]]
}
