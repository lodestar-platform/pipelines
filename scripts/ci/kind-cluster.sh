#!/usr/bin/env bash
# kind-cluster.sh — the throwaway kind cluster of the kind gate, for the project in the current folder.
#
# The kubeconfig is always .local/kind/kubeconfig of the project; nothing writes ~/.kube/config. kind is this
# repository's pinned one, and the node image that of the leg in tools/kind-nodes.tsv, by digest.
#
# Usage: kind-cluster.sh create NAME LEG | state NAME | delete NAME
#   create   create the cluster and wait until its nodes are Ready
#   state    show nodes, Pods, Jobs and events (from inside the node, so the kubectl is the cluster's own)
#   delete   delete the cluster
# Exit codes: 0 done (state: always); 1 a kubeconfig is already there; 2 misuse; else kind's or docker's.
set -Eeuo pipefail

own="$(CDPATH='' cd -- "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
kind="${own}/.tools/bin/kind"
kubeconfig="${PWD}/.local/kind/kubeconfig"

usage() {
  echo "usage: kind-cluster.sh create NAME LEG | state NAME | delete NAME" >&2
  exit 2
}
(($# >= 2)) || usage
action="$1" name="$2"
[[ "${name}" =~ ^[a-z][a-z0-9-]*$ ]] || usage

# In the node: the API server's own kubectl and admin kubeconfig.
in_node() { docker exec "${name}-control-plane" kubectl --kubeconfig /etc/kubernetes/admin.conf "$@"; }

case "${action}:$#" in
  create:3)
    image="$(awk -F'\t' -v leg="$3" '!/^#/ && $1 == leg {print $2}' "${own}/tools/kind-nodes.tsv")"
    [[ -n "${image}" ]] || usage
    # A file of the pull request there could hold another cluster's address.
    [[ ! -e "${kubeconfig}" && ! -L "${kubeconfig}" ]] || {
      echo "::error::the project already holds .local/kind/kubeconfig"
      exit 1
    }
    umask 077
    mkdir -p "$(dirname "${kubeconfig}")"
    "${kind}" create cluster --name "${name}" --kubeconfig "${kubeconfig}" --image "${image}" --wait 300s
    # kind only warns when its wait runs out.
    in_node wait --for=condition=Ready nodes --all --timeout=120s
    ;;
  state:2)
    in_node get nodes -o wide || true
    in_node get pods,jobs -A -o wide || true
    in_node get events -A --sort-by=.lastTimestamp | tail -n 60 || true
    ;;
  delete:2)
    "${kind}" delete cluster --name "${name}" --kubeconfig "${kubeconfig}"
    ;;
  *) usage ;;
esac
