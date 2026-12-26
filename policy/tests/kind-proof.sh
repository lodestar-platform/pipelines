#!/usr/bin/env bash
# kind-proof.sh — proves the generated admission policies on a throwaway kind cluster.
#
# It makes the cluster adm-proof and the registry container adm-registry, installs the pinned Kyverno,
# and runs kind_proof.py. It refuses to start when one of the two exists, and removes only what it
# made, also after INT or TERM. The kubeconfig stays in its own temporary folder. Needs docker,
# kind, kubectl, helm, cosign, openssl, `make tools` and the network (images, the Kyverno chart).
#
# Usage: policy/tests/kind-proof.sh
# Exit codes: 0 every case as expected; 1 not; 2 it cannot start.
set -Eeuo pipefail

tests="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
root="$(cd "${tests}/../.." && pwd -P)"
export PATH="${root}/.tools/bin:${PATH}"
cluster=adm-proof
registry=adm-registry
registry_image=docker.io/library/registry:3.1.2@sha256:82f6ff4a7f982960c8aa51617fea3aabc485df6e55cce80d22deb1de36f1bc3c

stop() {
  echo "kind-proof: $1" >&2
  exit 2
}
for tool in docker kind kubectl helm cosign openssl timeout; do
  command -v "${tool}" >/dev/null || stop "${tool} is not installed"
done
python="${root}/.tools/venv/bin/python"
[[ -x "${python}" ]] || stop "run make tools first"
node="$(awk -F'\t' '$1 == "floor" {print $2}' "${root}/tools/kind-nodes.tsv")"
chart_version="$(awk -F'\t' '$1 == "kyverno-chart" {print $2}' "${root}/tools/pins.tsv")"
[[ -n "${node}" && -n "${chart_version}" ]] || stop "no pin of the node image or the chart"
clusters="$(timeout --foreground 60 kind get clusters)" || stop "kind does not answer"
! grep -qx "${cluster}" <<<"${clusters}" || stop "the cluster ${cluster} exists"
containers="$(timeout --foreground 60 docker ps -a --format '{{.Names}}')" || stop "docker does not answer"
! grep -qx "${registry}" <<<"${containers}" || stop "the container ${registry} exists"
chart="${root}/.tools/opt/kyverno-chart-${chart_version}/kyverno-chart"
[[ -f "${chart}" ]] || bash "${root}/scripts/tools.sh" kyverno-chart

work="$(mktemp -d)"
made_cluster=0 made_registry=0
cleanup() {
  local status=$?
  trap '' INT TERM
  ((made_registry == 0)) || timeout 60 docker rm -f -v "${registry}" >/dev/null 2>&1 ||
    echo "kind-proof: could not remove the container ${registry}" >&2
  ((made_cluster == 0)) || timeout 180 kind delete cluster --name "${cluster}" --kubeconfig "${work}/kubeconfig" ||
    echo "kind-proof: could not delete the cluster ${cluster}" >&2
  rm -rf "${work:?}"
  exit "${status}"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
export KUBECONFIG="${work}/kubeconfig" HELM_CACHE_HOME="${work}/helm/cache" \
  HELM_CONFIG_HOME="${work}/helm/config" HELM_DATA_HOME="${work}/helm/data"

# A throwaway CA and the registry's certificate.
mkdir "${work}/tls"
ec=(-newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes)
openssl req "${ec[@]}" -x509 -days 1 -subj /CN=adm-ca -addext basicConstraints=critical,CA:TRUE \
  -addext keyUsage=critical,keyCertSign,cRLSign -keyout "${work}/ca.key" -out "${work}/tls/ca.crt" 2>/dev/null
openssl req "${ec[@]}" -subj "/CN=${registry}" -keyout "${work}/tls/tls.key" -out "${work}/tls.csr" 2>/dev/null
printf '%s\n' "subjectAltName=DNS:${registry},IP:127.0.0.1" basicConstraints=critical,CA:FALSE \
  keyUsage=critical,digitalSignature extendedKeyUsage=serverAuth authorityKeyIdentifier=keyid \
  subjectKeyIdentifier=hash >"${work}/ext.cnf"
openssl x509 -req -days 1 -in "${work}/tls.csr" -CA "${work}/tls/ca.crt" -CAkey "${work}/ca.key" \
  -CAcreateserial -extfile "${work}/ext.cnf" -out "${work}/tls/tls.crt" 2>/dev/null
chmod 0755 "${work}/tls"
chmod 0644 "${work}/tls/"* # read by the registry container's user

# Image volumes are off before Kubernetes 1.35.
printf '%s\n' 'kind: Cluster' 'apiVersion: kind.x-k8s.io/v1alpha4' 'featureGates:' '  ImageVolume: true' \
  >"${work}/kind.yaml"

made_cluster=1
timeout --foreground 360 kind create cluster --name "${cluster}" --image "${node}" \
  --config "${work}/kind.yaml" --kubeconfig "${KUBECONFIG}" --wait 180s
timeout --foreground 60 docker update --memory 3g --memory-swap 3g "${cluster}-control-plane" >/dev/null
made_registry=1
timeout --foreground 180 docker run -d --name "${registry}" --network kind --memory 256m \
  -p 127.0.0.1::5000 -v "${work}/tls:/certs:ro" -e REGISTRY_HTTP_TLS_CERTIFICATE=/certs/tls.crt \
  -e REGISTRY_HTTP_TLS_KEY=/certs/tls.key "${registry_image}" >/dev/null
address="$(timeout --foreground 30 docker port "${registry}" 5000/tcp)"
address="${address%%$'\n'*}"

timeout --foreground 360 helm install kyverno "${chart}" -n kyverno --create-namespace \
  -f "${tests}/kyverno-values.yaml" --set-file "admissionController.caCertificates.data=${work}/tls/ca.crt" \
  --wait --timeout 5m >/dev/null

timeout --foreground 420 "${python}" "${tests}/kind_proof.py" \
  --registry "${address}" --name "${registry}:5000" --ca "${work}/tls/ca.crt" --work "${work}"
