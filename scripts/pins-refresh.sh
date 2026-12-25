#!/usr/bin/env bash
# Refresh (default) or check (--check, read-only) a project's pinned checksums against the vendors' published ones; see
# scripts/pins_refresh.py. The project is PROJECT_ROOT (default: the current folder).
# Usage: pins-refresh.sh [--check] [--base REF] [name...] | -h | --help
# Settings, each a path in the project (default): PINS (tools/pins.tsv), SECURITY_CONFIG (infra/security/config.yaml),
# REQS (tools/requirements), CRD_SOURCES (charts/app/ci/crds/sources.tsv), MISE_TOML (mise.toml), MISE_LOCK (mise.lock),
# PNPM_DOCKERFILE (Dockerfile.frontend), PNPM_DOCKERFILE_ASTRO (Dockerfile.frontend-astro). A default that is not there
# is named as not checked; a setting that names nothing is an error; an empty one counts as not set. GITHUB_TOKEN (read-only) goes to api.github.com only.
# Exit codes: 0 all pins match (or --help), 1 a difference or an error (also: no pin at all), 2 a bad command line or a
# PROJECT_ROOT that is no folder, 127 a tool is missing (uv, python3 3.11 or newer).
set -Eeuo pipefail
case "${1:-}" in -h | --help)
  sed -n '/^# Usage:/,/^# PROJECT_ROOT/s/^# \{0,1\}//p' "$0"
  exit 0
  ;;
esac
own="$(CDPATH='' cd -- "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
if [[ ! -d "${PROJECT_ROOT:-.}" ]]; then
  echo "pins-refresh: PROJECT_ROOT is not a folder: ${PROJECT_ROOT}" >&2
  exit 2
fi
command -v python3 >/dev/null 2>&1 || {
  echo "pins-refresh: missing tool: python3" >&2
  exit 127
}
exec python3 -I "${own}/scripts/pins_refresh.py" "$@"
