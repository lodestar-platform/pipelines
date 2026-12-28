#!/usr/bin/env bash
# Install the pinned toolchain into ./.tools (never system-wide, never through a piped installer).
#
# Usage: scripts/tools.sh [--dry-run] install|checkov|guarddog|pip-audit|kubescape
#        scripts/tools.sh [--dry-run] k8s-openapi|kyverno-chart
#        scripts/tools.sh [--dry-run] only TOOL...  (mise and these of mise.toml, by the first name in MISE_TOOLS)
#        scripts/tools.sh mise ARG...   (the pinned mise, with the settings below; pins-refresh.sh runs `mise lock`)
#
# install:
# 1. mise, from tools/pins.tsv: downloaded, then checked against its sha256.
# 2. The tools of mise.toml: `mise install --locked` from mise.lock, checked as a tree (scripts/safe_extract.py),
#    then linked into .tools/bin.
# 3. Python (tools/pins.tsv) through uv, and a venv with tools/requirements/dev.txt, installed with --require-hashes.
# 4. The data file of tools/pins.tsv (k8s-openapi), checked against its sha256, into .tools/opt.
# checkov, guarddog, pip-audit: that scanner, after install: a venv of its own from tools/requirements/<name>.txt (--require-hashes),
#    linked into .tools/bin.
# k8s-openapi: the data file alone, for a job that installs single tools with `only`.
# kyverno-chart: the chart that policy/tests/kind-proof.sh installs, into .tools/opt.
# kubescape: the framework files that scan-k8s.sh uses (tools/pins.tsv), checked against their sha256, into .tools/opt.
#    The program itself comes from infra/security/tools-install.sh.
# Env (used by the tests): PINS, TOOLS_DIR, TOOLS_PROTO (curl --proto, default =https).
# Exit codes: 0 done, 1 an error, 2 misuse; curl's own status when a download fails.
#
# It does not source scripts/lib/common.sh: it runs first, also on a stock macOS with bash 3.2.
set -Eeuo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PINS="${PINS:-${REPO_ROOT}/tools/pins.tsv}"
TOOLS_DIR="${TOOLS_DIR:-${REPO_ROOT}/.tools}"
# "<tool in mise.toml> <executable>[:<link name>]..." in install order (uv first: Python needs it).
MISE_TOOLS=(
  "aqua:astral-sh/uv uv uvx"
  "aqua:rhysd/actionlint actionlint"
  "aqua:zizmorcore/zizmor zizmor"
  "aqua:gitleaks/gitleaks gitleaks"
  "aqua:koalaman/shellcheck shellcheck"
  "aqua:mvdan/sh shfmt"
  "aqua:bats-core/bats-core bats"
  "aqua:jqlang/jq jq"
  "aqua:mikefarah/yq yq"
  "aqua:sigstore/cosign cosign"
  "aqua:hadolint/hadolint hadolint"
  "github:sbdchd/squawk squawk"
  "github:oasdiff/oasdiff oasdiff"
  "aqua:helm/helm helm"
  "helm3 helm:helm3" # the second Helm, an alias in mise.toml
  "aqua:yannh/kubeconform kubeconform"
  "github:prometheus/prometheus promtool"
  "node node"
  "aqua:helm/chart-testing ct"
  "github:helm-unittest/helm-unittest -" # a helm plugin: its folder is linked, by the tool's name
  "aqua:kyverno/kyverno kyverno"
  "aqua:kubernetes-sigs/kind kind"
)
TMP=""

die() {
  echo "tools: $*" >&2
  exit 1
}
cleanup() { rm -rf "${TMP:-}"; }
trap cleanup EXIT

dry_run=false
if [[ "${1:-}" == --dry-run ]]; then
  dry_run=true
  shift
fi
case "$#:${1:-}" in
  1:install | 1:checkov | 1:guarddog | 1:pip-audit | 1:kubescape | 1:k8s-openapi | 1:kyverno-chart | *:mise) ;;
  [2-9]:only | [1-9][0-9]:only)
    rows=()
    for name in "${@:2}"; do
      found=""
      for row in "${MISE_TOOLS[@]}"; do
        read -r _ exe _ <<<"${row}"
        [[ "${exe}" != - ]] || exe="${row%% *}"
        [[ "${exe##*[/:]}" == "${name}" ]] && found="${row}"
      done
      [[ -n "${found}" ]] || {
        echo "tools: no tool ${name} in mise.toml" >&2
        exit 2
      }
      rows+=("${found}")
    done
    MISE_TOOLS=("${rows[@]}")
    ;;
  *)
    echo "usage: tools.sh [--dry-run] install|checkov|guarddog|pip-audit|kubescape|k8s-openapi|kyverno-chart|only TOOL..." >&2
    exit 2
    ;;
esac

case "$(uname -s)-$(uname -m)" in
  Linux-x86_64) platform=linux-amd64 ;;
  Linux-aarch64) platform=linux-arm64 ;;
  Darwin-arm64) platform=darwin-arm64 ;;
  *) die "unsupported platform $(uname -s)-$(uname -m)" ;;
esac

# The environment every mise run gets. No MISE_ variable of the caller and no token gets through.
for v in $(compgen -e | grep '^MISE_' || true); do unset "${v}"; done
export MISE_DATA_DIR="${TOOLS_DIR}/mise/data" MISE_CACHE_DIR="${TOOLS_DIR}/mise/cache" MISE_STATE_DIR="${TOOLS_DIR}/mise/state"
export MISE_CONFIG_DIR="${TOOLS_DIR}/mise/config" MISE_TMP_DIR="${TOOLS_DIR}/mise/tmp" MISE_SYSTEM_DATA_DIR="${TOOLS_DIR}/mise/system"
export MISE_SYSTEM_CONFIG_DIR="${TOOLS_DIR}/mise/system-config"
export MISE_GLOBAL_CONFIG_FILE="${TOOLS_DIR}/mise/no-global.toml" MISE_SYSTEM_CONFIG_FILE="${TOOLS_DIR}/mise/no-system.toml"
MISE_CEILING_PATHS="$(dirname "${REPO_ROOT}")"
export MISE_CEILING_PATHS MISE_OVERRIDE_CONFIG_FILENAMES=mise.toml
export MISE_TRUSTED_CONFIG_PATHS="${REPO_ROOT}" MISE_GITHUB_GH_CLI_TOKENS=false
# No UV_ or PIP_ variable of the caller gets through either; every uv call also gets --no-config and runs here.
for v in $(compgen -e | grep -E '^(UV|PIP)_' || true); do unset "${v}"; done
export UV_CACHE_DIR="${TOOLS_DIR}/uv/cache" UV_PYTHON_INSTALL_DIR="${TOOLS_DIR}/uv/python"
unset GITHUB_TOKEN GITHUB_API_TOKEN GH_TOKEN MISE_GITHUB_TOKEN MISE_GITHUB_ENTERPRISE_TOKEN

pin() { # name platform column
  awk -F'\t' -v n="$1" -v p="$2" -v c="$3" '!/^#/ && $1==n && $3==p {print $c; exit}' "${PINS}"
}

# download URL SHA256 NAME: into ${TMP}/NAME; another checksum ends the run.
download() {
  local got
  TMP="${TMP:-$(mktemp -d)}"
  # Eight tries over about two minutes: the file server of GitHub answers 503 for a minute at times.
  curl -fsSL --retry 7 --retry-connrefused --connect-timeout 15 --max-time 300 \
    --proto "${TOOLS_PROTO:-=https}" --proto-redir =https -o "${TMP}/$3" "$1"
  got="$(if command -v sha256sum >/dev/null 2>&1; then sha256sum "${TMP}/$3"; else shasum -a 256 "${TMP}/$3"; fi)"
  [[ "${got%% *}" == "$2" ]] || die "$3: checksum mismatch: expected $2, got ${got%% *}; refusing to install"
}

install_data() { # NAME
  local version url sha
  version="$(pin "$1" any 2)"
  url="$(pin "$1" any 4)"
  sha="$(pin "$1" any 5)"
  [[ -n "${url}" && "${sha}" =~ ^[0-9a-f]{64}$ ]] || die "$1: no pin with a sha256 in ${PINS}"
  echo "==> $1 ${version} (data)"
  if [[ "${dry_run}" == true ]]; then
    return
  fi
  download "${url}" "${sha}" "$1"
  mkdir -p "${TOOLS_DIR}/opt/$1-${version}"
  mv "${TMP}/$1" "${TOOLS_DIR}/opt/$1-${version}/$1"
}

install_mise() {
  local url sha
  url="$(pin mise "${platform}" 4)"
  sha="$(pin mise "${platform}" 5)"
  [[ -n "${url}" && "${sha}" =~ ^[0-9a-f]{64}$ ]] || die "mise: no pin with a sha256 for ${platform} in ${PINS}"
  echo "==> mise $(pin mise "${platform}" 2)"
  if [[ "${dry_run}" == true ]]; then
    return
  fi
  download "${url}" "${sha}" mise
  mkdir -p "${TOOLS_DIR}/bin"
  chmod +x "${TMP}/mise"
  mv "${TMP}/mise" "${TOOLS_DIR}/bin/mise"
}

mise_run() { (cd "${REPO_ROOT}" && "${TOOLS_DIR}/bin/mise" "$@"); }
uv_run() { (cd "${REPO_ROOT}" && "${TOOLS_DIR}/bin/uv" "$@" --no-config); }

install_tools() {
  local row key exes exe link bp found dir keys=() dirs=()
  for row in "${MISE_TOOLS[@]}"; do
    keys+=("${row%% *}")
    exes="${row#* }"
    [[ "${exes}" != - ]] || {
      exes="${row%% *}"
      exes="${exes##*/}"
    }
    echo "==> ${exes##*:} (${row%% *}: mise, locked)"
  done
  if [[ "${dry_run}" == true ]]; then
    return
  fi
  mise_run install --locked "${keys[@]}" || die "mise install failed; nothing was linked"
  for key in "${keys[@]}"; do
    dir="$(mise_run where "${key}")" || die "mise where ${key} failed; nothing was linked"
    [[ -n "${dir}" ]] || die "mise where ${key} printed no directory; nothing was linked"
    dirs+=("${dir}")
  done
  python3 -I "${REPO_ROOT}/scripts/safe_extract.py" --check "${MISE_DATA_DIR}/installs" "${dirs[@]}" ||
    die "an installed tool failed the tree check; nothing was linked"
  for row in "${MISE_TOOLS[@]}"; do
    read -r key exes <<<"${row}"
    if [[ "${exes}" == - ]]; then
      mkdir -p "${TOOLS_DIR}/helm-plugins"
      dir="$(mise_run where "${key}")" || die "mise where ${key} failed"
      ln -sfn "${dir}" "${TOOLS_DIR}/helm-plugins/${key##*/}"
      continue
    fi
    for exe in ${exes}; do
      link="${exe##*:}"
      exe="${exe%%:*}"
      found=""
      for bp in $(mise_run bin-paths "${key}"); do
        [[ -x "${bp}/${exe}" ]] && found="${bp}/${exe}" && break
      done
      [[ -n "${found}" ]] || die "'${exe}' not found in what mise installed"
      ln -sfn "${found}" "${TOOLS_DIR}/bin/${link}"
    done
  done
}

install_python() { # VENV REQUIREMENTS
  local version venv="$1"
  version="$(pin python any 2)"
  [[ -n "${version}" ]] || die "no pin for python in ${PINS}"
  echo "==> python ${version} (uv) and $2 (--require-hashes)"
  if [[ "${dry_run}" == true ]]; then
    return
  fi
  uv_run python install --no-bin "${version}"
  rm -rf "${venv}"
  uv_run venv --quiet --managed-python --python "${version}" "${venv}"
  uv_run pip install --quiet --python "${venv}/bin/python" --require-hashes --no-deps \
    -r "${REPO_ROOT}/$2"
}

if [[ "$1" == mise ]]; then
  [[ "${dry_run}" == true ]] || mise_run "${@:2}"
  exit
elif [[ "$1" == install ]]; then
  install_mise
  install_tools
  install_python "${TOOLS_DIR}/venv" tools/requirements/dev.txt
  install_data k8s-openapi
elif [[ "$1" == only ]]; then
  install_mise
  install_tools
elif [[ "$1" == k8s-openapi || "$1" == kyverno-chart ]]; then
  install_data "$1"
elif [[ "$1" == kubescape ]]; then
  for name in nsa mitre inputs; do install_data "kubescape-${name}"; done
else
  [[ "${dry_run}" == true || -x "${TOOLS_DIR}/bin/uv" ]] || die "$1 needs uv: run make tools first"
  install_python "${TOOLS_DIR}/venv-$1" "tools/requirements/$1.txt"
  [[ "${dry_run}" == true ]] || ln -sfn "${TOOLS_DIR}/venv-$1/bin/$1" "${TOOLS_DIR}/bin/$1"
fi
if [[ "${dry_run}" == true ]]; then echo "dry-run: nothing was installed"; else echo "done: tools in ${TOOLS_DIR}"; fi
