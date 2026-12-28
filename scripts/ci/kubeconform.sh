#!/usr/bin/env bash
# kubeconform.sh — validate every render of the chart and of the admin bootstrap, strictly and offline.
#
# The render matrix (the template chart's; an env variable below turns a part off): each environment's values file (values.<env>.yaml) x each edge mode
# (ci/<mode>-values.yaml) x each monitoring flavour, with the monitors and the rules on (the gmp
# column also renders the cluster-scoped ClusterRules); then each environment with every optional
# object on (the WAF, the GKE Gateway policies, the ExternalSecret, the Namespaces, the RBAC, the
# external database stub, the Grafana dashboards), with the Cloud SQL Auth Proxy, and the bootstrap
# (scripts/k8s-bootstrap.sh <env>, and once with its GMP ClusterRules); then the External Secrets
# stores the docs apply (deploy/external-secrets/secretstore-*.yaml) and the Cloudflare Tunnel connector's
# manifests (deploy/cloudflared/*.yaml).
#
# kubeconform -strict reads local schemas only, never the network: the Kubernetes kinds from the gates'
# .tools/k8s-schemas (generated once from the pinned OpenAPI spec, tools/pins.tsv row k8s-openapi, by
# kube_schemas.py core), the CRDs from <chart>/ci/crds (committed in the project). A kind with no schema fails
# (no -ignore-missing-schemas).
#
# Usage: kubeconform.sh [-h|--help]. Needs helm, kubeconform, yq (the bootstrap) and python3 >= 3.10 (make tools;
# the pinned tools come first on PATH). The project is PROJECT_ROOT (default: the current folder).
# Env, each path relative to PROJECT_ROOT:
#   CHART             the chart's folder (default charts/app)
#   BOOTSTRAP_SCRIPT  the admin bootstrap, run with an environment's name (default scripts/k8s-bootstrap.sh)
#   SECRETSTORE_DIR   the folder of the secretstore-*.yaml manifests (default deploy/external-secrets)
#   CLOUDFLARED_DIR   the folder of the tunnel connector's manifests (default deploy/cloudflared)
#   RENDER_FLOOR      the least resources of the default render (default 27)
#   DEPLOY_RELEASE    the release name (default: the name in project.yaml)
#   BOOTSTRAP_GMP_ENV the environments of the bootstrap with the GMP ClusterRules (default prod; empty: none)
#   CHART_RULE_FLAVOURS  the monitoring flavours that the chart has rules for (default: prometheus-operator gmp).
#                     Each is a column of the matrix; a render with a rule object of another one fails.
#   CHART_SWITCHES    false: none of the monitoring --set flags below (default true)
#   CHART_TEMPLATE_RENDERS  false: no render with every optional object or the Cloud SQL proxy (default true)
#   CHART_CRDS        false: no schema is read from <chart>/ci/crds (default true)
#   CHART_FLOOR_NOTICE  true: the floor was not set; a default render of over 10 resources says so (default false)
#   CHART_EVERY_VALUES  true: no matrix; the default values, each values.<env>.yaml and each ci/*.yaml (after
#                     ci/identity.yaml) render and are validated, then the manifests (default false)
#   K8S_VERSION       the Kubernetes version, N.N.N; tools/pins.tsv must hold its spec (default: the pinned one)
#   CHART_MONITOR_SET, CHART_GMP_SET, CHART_FEATURE_SET, CHART_PROXY_SET
#                     the helm --set flags (k=v,k=v) for the monitors, the gmp flavour, every optional object and the
#                     Cloud SQL proxy (defaults: the template chart's; empty: none)
# BOOTSTRAP_SCRIPT, SECRETSTORE_DIR or CLOUDFLARED_DIR given empty turns it off. Else a folder or file that is missing fails,
# a default one too, and so does a render or a manifest without a resource.
# Without a ci/<mode>-values.yaml the default values are rendered too; without any values.<env>.yaml that is the only
# render, unless the bootstrap or a mode needs environments, which then fails.
# Exit codes: 0 every render valid; 1 no chart folder, a render or a validation failed, a canary validated, the render
# is below its floor, or the pin row or the spec is missing or wrong; 2 an argument, a PROJECT_ROOT that is no folder or
# an unreadable project.yaml or a K8S_VERSION of another form; 127 a tool is missing.
set -Eeuo pipefail

own="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck source=/dev/null
source "${own}/scripts/lib/common.sh"
# shellcheck source=/dev/null
source "${own}/scripts/lib/chart.sh"
# shellcheck source=/dev/null
source "${own}/scripts/lib/sha256.sh"
trap 'lib_err_trap "kubeconform" "${LINENO}" "${BASH_COMMAND}" "$?"' ERR

case "${1:-}" in
  "") ;;
  -h | --help)
    sed -n '2,/^set -/p' "${BASH_SOURCE[0]}" | sed -e '/^set -/d' -e 's/^# \{0,1\}//'; exit 0
    ;;
  *)
    fail "unknown argument: $1; run kubeconform.sh --help"; exit 2
    ;;
esac

PROJECT_ROOT="${PROJECT_ROOT:-.}"
if [[ ! -d "${PROJECT_ROOT}" ]]; then
  echo "kubeconform: PROJECT_ROOT is not a folder: ${PROJECT_ROOT}" >&2
  exit 2
fi
PROJECT_ROOT="$(CDPATH='' cd -- "${PROJECT_ROOT}" && pwd)"
# in_project PATH: a setting's path; a relative one is below PROJECT_ROOT.
in_project() { [[ "$1" == /* ]] && printf '%s\n' "$1" || printf '%s\n' "${PROJECT_ROOT}/$1"; }
CHART="$(in_project "${CHART:-charts/app}")"
# Unset is the default; empty turns it off.
BOOTSTRAP="${BOOTSTRAP_SCRIPT-scripts/k8s-bootstrap.sh}"
[[ -z "${BOOTSTRAP}" ]] || BOOTSTRAP="$(in_project "${BOOTSTRAP}")"
SECRETSTORES="${SECRETSTORE_DIR-deploy/external-secrets}"
CLOUDFLARED="${CLOUDFLARED_DIR-deploy/cloudflared}"
[[ -z "${SECRETSTORES}" ]] || SECRETSTORES="$(in_project "${SECRETSTORES}")"
[[ -z "${CLOUDFLARED}" ]] || CLOUDFLARED="$(in_project "${CLOUDFLARED}")"
if [[ -n "${K8S_VERSION:-}" && ! "${K8S_VERSION}" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  fail "kubeconform: K8S_VERSION must be N.N.N, not ${K8S_VERSION}"; exit 2
fi
TOOLS_DIR="${own}/.tools"
export PATH="${TOOLS_DIR}/bin:${PATH}"
[[ -d "${CHART}" ]] || die "kubeconform: no chart folder ${CHART}"
# shellcheck disable=SC2034 # read by lib_default_release
LIB_REPO_ROOT="${PROJECT_ROOT}"
lib_default_release
: "${DEPLOY_RELEASE?set by lib_default_release}"
RELEASE="${DEPLOY_RELEASE}"
WORK="$(mktemp -d)"
exit_hook_add rm -rf "${WORK}"

# The pinned Kubernetes OpenAPI spec (the chart's kubeVersion floor), checked against its pin.
# No row: read fails at once, so `|| true` lets the next line say why.
read -r KUBERNETES_VERSION SPEC_SHA < <(awk -F'\t' -v v="${K8S_VERSION:-}" \
  '$1 == "k8s-openapi" && (v == "" || $2 == v) {print $2, $5; exit}' "${own}/tools/pins.tsv") || true
[[ -n "${KUBERNETES_VERSION:-}" ]] ||
  die "kubeconform: tools/pins.tsv has no k8s-openapi row${K8S_VERSION:+ for ${K8S_VERSION}}"
# Without K8S_VERSION the schemas are those of the chart's kubeVersion floor, or none.
floor="$(sed -n "s/^kubeVersion:[[:space:]]*[\"']\{0,1\}>=[[:space:]]*v\{0,1\}\([0-9]*\.[0-9]*\).*/\1/p" "${CHART}/Chart.yaml" 2>/dev/null || true)"
[[ -z "${floor}" || -n "${K8S_VERSION:-}" || "${KUBERNETES_VERSION}" == "${floor}".* ]] ||
  die "kubeconform: the chart's kubeVersion floor is ${floor}, the pinned schemas are ${KUBERNETES_VERSION}; the shared CI needs a k8s-openapi row for ${floor} in its tools/pins.tsv"
SPEC="${TOOLS_DIR}/opt/k8s-openapi-${KUBERNETES_VERSION}/k8s-openapi"
[[ -f "${SPEC}" ]] || die "kubeconform: ${SPEC} is missing: run make tools"
[[ "$(sha256::hash "${SPEC}")" == "${SPEC_SHA:-}" ]] || die "kubeconform: ${SPEC} does not match its pin; reinstall it"
need_tool helm kubeconform yq python3
link="$(chart::link_out "${CHART}")"
[[ -z "${link}" ]] || die "kubeconform: a link leads out of the chart, or its Chart.yaml is a link, and Helm would read what it leads to: ${link#"${PROJECT_ROOT}"/}"

# The Kubernetes schemas, generated once per spec and generator (the stamp holds both hashes).
SCHEMAS="${TOOLS_DIR}/k8s-schemas"
CORE="${SCHEMAS}/v${KUBERNETES_VERSION}-standalone-strict"
stamp="$(cat "${SPEC}" "${own}/scripts/ci/kube_schemas.py" | sha256::hash)"
if [[ "$(cat "${CORE}/.stamp" 2>/dev/null || true)" != "${stamp}" ]]; then
  rm -rf "${CORE}" "${CORE}.part"
  python3 -I "${own}/scripts/ci/kube_schemas.py" core "${SPEC}" "${CORE}.part"
  echo "${stamp}" >"${CORE}.part/.stamp"
  mv "${CORE}.part" "${CORE}"
fi

# The only schema locations: two local path templates. Never `default` or a URL.
KUBECONFORM_ARGS=(
  -strict -summary -output text -kubernetes-version "${KUBERNETES_VERSION}"
  -schema-location "${SCHEMAS}/{{ .NormalizedKubernetesVersion }}-standalone{{ .StrictSuffix }}/{{ .ResourceKind }}{{ .KindSuffix }}.json"
  -schema-location "${CHART}/ci/crds/{{ .Group }}/{{ .ResourceKind }}_{{ .ResourceAPIVersion }}.json"
)
# Without them the last pair goes: a schema that no source vouches for is not read.
[[ "${CHART_CRDS:-true}" != false ]] ||
  KUBECONFORM_ARGS=("${KUBECONFORM_ARGS[@]:0:${#KUBECONFORM_ARGS[@]}-2}")
read -r -a flavours <<<"${CHART_RULE_FLAVOURS-prometheus-operator gmp}"

cd "${PROJECT_ROOT}"
renders=0 failed=()
# other_rules FILE: whether it holds a rule object of a flavour that is not named, at any depth and however
# written. A file yq cannot read counts as holding one.
other_rules() {
  local kinds refused=""
  [[ " ${flavours[*]-} " == *" prometheus-operator "* ]] || refused="PrometheusRule"
  [[ " ${flavours[*]-} " == *" gmp "* ]] || refused+="${refused:+|}Rules|ClusterRules|GlobalRules"
  [[ -n "${refused}" ]] || return 1
  kinds="$(yq ea -N '.. | select(tag == "!!map" and has("apiVersion")) | .kind' "$1")" || return 0
  grep -qxE "${refused}" <<<"${kinds}"
}
# check NAME COMMAND...: render with COMMAND, then validate the output.
check() {
  local name="$1" out="${WORK}/render.yaml" summary
  shift
  renders=$((renders + 1))
  if ! "$@" >"${out}" 2>"${WORK}/render.err"; then
    echo "FAIL ${name}: the render failed"
    cat "${WORK}/render.err"
    failed+=("${name}"); return 0
  fi
  # Nothing to validate is valid to kubeconform, so it is refused here.
  if ! grep -q '^kind:' "${out}"; then
    echo "FAIL ${name}: no resource (no line starts with kind:)"
    failed+=("${name}"); return 0
  fi
  if other_rules "${out}"; then
    echo "FAIL ${name}: the render holds rules of a flavour that chart.rules in project.yaml does not name"
    failed+=("${name}"); return 0
  fi
  if summary="$(kubeconform "${KUBECONFORM_ARGS[@]}" "${out}" 2>&1)"; then
    echo "ok   ${name}: ${summary##*- }"
  else
    echo "FAIL ${name}"
    echo "${summary}"
    failed+=("${name}")
  fi
}

# The schemas must catch a mistake: an unknown field in a core kind and in a CRD, and a kind
# without a schema, each fail. Otherwise every pass below would mean nothing.
canary() {
  printf '%s\n' "$2" >"${WORK}/canary.yaml"
  if kubeconform "${KUBECONFORM_ARGS[@]}" "${WORK}/canary.yaml" >/dev/null 2>&1; then
    die "kubeconform: the $1 canary validated; the schemas are not strict"
  fi
}
canary "core kind" $'apiVersion: v1\nkind: ConfigMap\nmetadata: {name: c}\ndata: {a: b}\nunknownField: 1'
canary "CRD" $'apiVersion: gateway.networking.k8s.io/v1\nkind: HTTPRoute\nmetadata: {name: r}\nspec: {unknownField: 1}'
canary "missing schema" $'apiVersion: example.test/v1\nkind: Widget\nmetadata: {name: w}'

# A floor on the default render's resource count: a render that produced nothing validates clean.
# When the default render gains or loses objects on purpose, set the floor to the new count:
#   helm template myservice charts/app -f charts/app/ci/identity.yaml | grep -c '^kind:'
DEFAULT_RENDER_FLOOR="${RENDER_FLOOR:-27}"
# values.yaml and the ci/ files hold no host or repository: ci/identity.yaml gives the placeholder ones.
# It goes first, so an environment's own values win over it.
identity=()
[[ ! -e "${CHART}/ci/identity.yaml" ]] || identity=(-f "${CHART}/ci/identity.yaml")
{ helm template "${RELEASE}" "${CHART}" ${identity[@]+"${identity[@]}"} >"${WORK}/default.yaml" &&
  "${own}/scripts/ci/render-floor.sh" "${DEFAULT_RENDER_FLOOR}" "the default render" <"${WORK}/default.yaml"; } ||
  die "kubeconform: the default render is below its resource floor"
! other_rules "${WORK}/default.yaml" ||
  die "kubeconform: the default render holds rules of a flavour that chart.rules in project.yaml does not name"
count="$(grep -c '^kind:' "${WORK}/default.yaml" || true)"
if [[ "${CHART_FLOOR_NOTICE:-false}" == true ]] && ((count > 10)); then
  echo "::notice title=No resource floor::the default render has ${count} resources; add \`resource_floor: ${count}\` under chart: in project.yaml, so that losing one is red"
fi

# One --set list each; an empty one gives no flag.
monitors=() gmp=() features=() proxy=()
if ((${#flavours[@]})) && [[ "${CHART_SWITCHES:-true}" != false ]]; then
  value="${CHART_MONITOR_SET-monitoring.serviceMonitor=true,monitoring.prometheusRule=true}"
  [[ -z "${value}" ]] || monitors=(--set "${value}")
  value="${CHART_GMP_SET-monitoring.flavour=gmp,monitoring.gmp.clusterRules.enabled=true}"
  [[ -z "${value}" ]] || gmp=(--set "${value}")
fi
# The secret sources are exclusive: the ExternalSecret replaces the preview's existingSecret, and the
# in-cluster database takes its password from a named Secret here (the environments' own renders
# above sync it through a second ExternalSecret instead).
default_features=waf.enabled=true,edge.gateway.gke.enabled=true,rbac.create=true
default_features+=,namespaces.create=true,externalDatabase.manageSecret=true
default_features+=,secrets.externalSecret.enabled=true,secrets.existingSecret=
default_features+=,postgresql.existingSecret=pg-credentials
default_features+=,observability.tracing.enabled=true
default_features+=,observability.tracing.endpoint=http://collector.monitoring.svc:4318
default_features+=,monitoring.dashboards.enabled=true,monitoring.dashboards.folder=Services
value="${CHART_FEATURE_SET-${default_features}}"
[[ -z "${value}" ]] || features=(--set "${value}")
default_proxy='postgresql.enabled=false,config.DB_SSLMODE=disable,cloudSqlProxy.enabled=true'
default_proxy+=',cloudSqlProxy.egressCIDRs[0]=199.36.153.8/30'
value="${CHART_PROXY_SET-${default_proxy}}"
[[ -z "${value}" ]] || proxy=(--set "${value}")
# Both renders have the monitors on.
features+=(${monitors[@]+"${monitors[@]}"})
proxy+=(${monitors[@]+"${monitors[@]}"})
envs=()
for f in "${CHART}"/values.*.yaml; do
  [[ -e "${f}" ]] || continue
  env="${f##*/values.}"
  envs+=("${env%.yaml}")
done
modes=()
for f in "${CHART}"/ci/*-values.yaml; do
  [[ -e "${f}" ]] || continue
  mode="${f##*/}"
  modes+=("${mode%-values.yaml}")
done
# One of several charts has no matrix: each values file it has, alone.
if [[ "${CHART_EVERY_VALUES:-false}" == true ]]; then
  t=(helm template "${RELEASE}" "${CHART}" ${identity[@]+"${identity[@]}"})
  for f in "${CHART}"/values.*.yaml "${CHART}"/ci/*.yaml; do
    [[ ! -e "${f}" || "${f##*/}" == identity.yaml ]] || check "${f#"${CHART}"/}" "${t[@]}" -f "${f}"
  done
  check "default values" "${t[@]}"
  envs=() modes=() BOOTSTRAP=""
else
  # Losing every environment must not lose their renders without a word.
  ((${#envs[@]})) || { [[ -z "${BOOTSTRAP}" ]] && ((! ${#modes[@]})); } ||
    die "kubeconform: no ${CHART#"${PROJECT_ROOT}"/}/values.<env>.yaml: the render modes and the bootstrap render per environment"
  ((${#modes[@]})) || check "default values" helm template "${RELEASE}" "${CHART}" ${identity[@]+"${identity[@]}"}
fi

# columns NAME COMMAND...: the render in each named flavour; one without rules.
columns() {
  local name="$1" flavour set
  shift
  ((${#flavours[@]})) || check "${name}" "$@"
  for flavour in ${flavours[@]+"${flavours[@]}"}; do
    set=(${monitors[@]+"${monitors[@]}"})
    [[ "${flavour}" != gmp ]] || set+=(${gmp[@]+"${gmp[@]}"})
    check "${name} ${flavour}" "$@" ${set[@]+"${set[@]}"}
  done
}

for env in ${envs[@]+"${envs[@]}"}; do
  t=(helm template "${RELEASE}" "${CHART}" -n "${RELEASE}-${env}" ${identity[@]+"${identity[@]}"} -f "${CHART}/values.${env}.yaml")
  for mode in ${modes[@]+"${modes[@]}"}; do
    columns "${env} ${mode}" "${t[@]}" -f "${CHART}/ci/${mode}-values.yaml"
  done
  ((${#modes[@]})) || columns "${env}" "${t[@]}"
  if [[ "${CHART_TEMPLATE_RENDERS:-true}" != false ]]; then
    check "${env} every optional object" "${t[@]}" -f "${CHART}/ci/gateway-values.yaml" ${features[@]+"${features[@]}"}
    check "${env} cloud sql proxy" "${t[@]}" ${proxy[@]+"${proxy[@]}"}
  fi
  [[ -z "${BOOTSTRAP}" ]] || check "${env} bootstrap" "${BOOTSTRAP}" "${env}"
done
printf 'gmpClusterRules: true\n' >"${WORK}/bootstrap-gmp.yaml"
# A stand-in runbook URL (no scheme: this script names no URL): the production bootstrap refuses
# ClusterRules with the placeholder one.
printf 'monitoring: {flavour: gmp, runbookUrl: "git.svc.test/ops/runbook.md"}\n' \
  >"${WORK}/chart-gmp.yaml"
read -r -a gmp_envs <<<"${BOOTSTRAP_GMP_ENV-prod}"
[[ -n "${BOOTSTRAP}" ]] || gmp_envs=()
for gmp_env in ${gmp_envs[@]+"${gmp_envs[@]}"}; do
  check "${gmp_env} bootstrap with the gmp ClusterRules" "${BOOTSTRAP}" "${gmp_env}" \
    --values "${WORK}/bootstrap-gmp.yaml" --chart-values "${WORK}/chart-gmp.yaml"
done
manifests=()
if [[ -n "${SECRETSTORES}" ]]; then
  manifests+=("${SECRETSTORES}"/secretstore-*.yaml)
else
  echo "off  SECRETSTORE_DIR is empty: no secretstore manifest is checked"
fi
if [[ -n "${CLOUDFLARED}" ]]; then
  manifests+=("${CLOUDFLARED}"/*.yaml)
else
  echo "off  CLOUDFLARED_DIR is empty: no tunnel manifest is checked"
fi
for f in ${manifests[@]+"${manifests[@]}"}; do
  check "manifest ${f#"${PROJECT_ROOT}"/}" cat "${f}"
done

if ((${#failed[@]})); then
  die "kubeconform: ${#failed[@]} of ${renders} renders failed: ${failed[*]}"
fi
echo "kubeconform: all ${renders} renders valid (strict, offline, Kubernetes ${KUBERNETES_VERSION})"
