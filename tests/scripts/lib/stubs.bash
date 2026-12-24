# stubs.bash — one shared setup for bats files that must reach only stubs (load lib/stubs).
#
#   stubs_init           call from setup(). Makes $STUB_BIN first on PATH, with a "deny" stub for every tool
#                        that could reach a cluster, a registry, a database or the network: an unstubbed call
#                        logs itself and exits 97, it never runs the real tool.
#   stub NAME 'BODY'     replace NAME with a stub: it logs "NAME ARGS" to $STUB_LOG, then runs BODY (bash).
#   stub_id_nonroot      stub id so root-guarded scripts pass in a root container ("id -u" prints 1000).
#   stub_calls           print the log; stub_called TEXT: succeeds when a logged line contains TEXT.

# yq stays real: the bootstrap goldens read the repo's config files with it (a pure reader, no network).
STUB_DENIED="kubectl helm docker podman curl wget pg_dump psql gh kind ssh scp sudo aws gcloud tofu terraform openssl cosign skopeo npm pnpm mise az nc"
# The system tools a script under test may need when PATH is curated (stubs_path_without).
STUB_SYSTOOLS="bash env sh sed awk grep cat date seq mktemp id sleep head tail tr sort cut basename dirname rm mkdir touch cp ls kill readlink uname wc python3"

stub() {
  printf '%s\n' '#!/usr/bin/env bash' "echo \"$1 \$*\" >> \"\$STUB_LOG\"" "${2:-:}" > "$STUB_BIN/$1"
  chmod +x "$STUB_BIN/$1"
}

stubs_init() {
  STUB_BIN="$BATS_TEST_TMPDIR/stubbin"
  export STUB_LOG="$BATS_TEST_TMPDIR/stub-calls.log"
  mkdir -p "$STUB_BIN"
  : > "$STUB_LOG"
  local t
  for t in $STUB_DENIED; do
    stub "$t" 'echo "unstubbed call to '"$t"'" >&2; exit 97'
  done
  PATH="$STUB_BIN:$PATH"
  export PATH
}

stub_id_nonroot() {
  # shellcheck disable=SC2016 # the stub body is expanded by the stub, not here
  stub id 'if [[ "${1:-}" == "-u" ]]; then echo "${STUB_UID:-1000}"; else echo "uid=${STUB_UID:-1000}(tester)"; fi'
}

# stubs_path_without TOOL... — set PATH to a per-test directory of symlinks: the system tools above plus every
# stub in $STUB_BIN, minus TOOL... So a tool is missing for real, and nothing else on the machine is reachable
# (a bare /usr/bin:/bin would drop the deny stubs and could run a real kubectl).
stubs_path_without() {
  local d="$BATS_TEST_TMPDIR/curated-path" t src
  rm -rf "$d"; mkdir -p "$d"
  for t in $STUB_SYSTOOLS; do
    src="$(PATH=/usr/bin:/bin command -v "$t" || true)"
    [[ "$src" == /* ]] && ln -sf "$src" "$d/$t"
  done
  for src in "$STUB_BIN"/*; do ln -sf "$src" "$d/${src##*/}"; done
  for t in "$@"; do rm -f "$d/$t"; done
  PATH="$d"
  export PATH
}

# stub_nosleep — sleep returns at once (retry loops take no real time); the calls are still logged.
stub_nosleep() { stub sleep 'exit 0'; }

stub_calls() { cat "$STUB_LOG"; }

stub_called() { grep -qF -- "$1" "$STUB_LOG"; }

# help_without_tools SCRIPT — SCRIPT --help under a PATH of bash, sed, grep, awk, cat, dirname and basename only (no
# other tool is reachable, so none can be called): it exits 0 and prints the usage on stdout. Needs bats 1.5 (--separate-stderr).
# shellcheck disable=SC2154 # run sets status and output
help_without_tools() {
  local sb="$BATS_TEST_TMPDIR/help-path" t ln
  ln="$(PATH=/usr/bin:/bin command -v ln)"
  mkdir -p "$sb"
  for t in bash sed grep awk cat dirname basename; do "$ln" -sf "$(PATH=/usr/bin:/bin command -v "$t")" "$sb/$t"; done
  run --separate-stderr env -i HOME="$BATS_TEST_TMPDIR" PATH="$sb" "$sb/bash" "$1" --help
  [ "$status" -eq 0 ]
  [[ "${output,,}" == *usage* ]]
}
