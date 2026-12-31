#!/usr/bin/env bash
# Checks of the Helm chart that need no cluster: scripts/test-helm-chart.sh
# HELM can be another command, for example one that runs helm in a container.
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."
CHART=k8s/charts/corex-manager
read -ra HELM <<<"${HELM:-helm}"
OUT=$(mktemp -d)
trap 'rm -rf "$OUT"' EXIT

SETTINGS=(--set "secrets.secretKey=ci-secret,secrets.adminPassword=ci-admin,secrets.remoteNodeApiPassword=ci-node"
    --set "postgres.password=ci p@ss/word,cap.adminKey=ci-cap-key-0123")
HA=(--set "ha.enabled=true,ha.sentinel.enabled=true,corexPod.replicas=2,valkey.replicas=2,ha.peerPort=9200")
MCP=(--set "mcpGateway.enabled=true,mcpGateway.secretsKey=ci,mcpGateway.adminToken=ci"
    --set "mcpServer.enabled=true,mcpServer.corexMcpToken=ci,mcpServer.mcpServiceToken=ci")

fail() {
    printf 'FAIL: %s\n' "$*" >&2
    exit 1
}

render() {
    local file="$OUT/$1.yaml" duplicates
    shift
    "${HELM[@]}" lint "$CHART" "${SETTINGS[@]}" "$@" >"$OUT/lint.log" || { cat "$OUT/lint.log" >&2; fail "helm lint: $*"; }
    "${HELM[@]}" template corex "$CHART" --namespace edge "${SETTINGS[@]}" "$@" >"$file"
    # Kubernetes refuses the second of two objects with one name.
    duplicates=$(awk '/^kind:/ {kind = $2} /^  name:/ {if (kind) print kind, $2; kind = ""}' "$file" | sort | uniq -d)
    [ -z "$duplicates" ] || fail "rendered twice: $duplicates"
}

has() {
    grep -Fq -- "$2" "$OUT/$1.yaml" || fail "the $1 chart has no: $2"
}

has_not() {
    ! grep -Fq -- "$2" "$OUT/$1.yaml" || fail "the $1 chart has: $2"
}

refuses() {
    local reason="$1"
    shift
    if "${HELM[@]}" template corex "$CHART" "${SETTINGS[@]}" "$@" >/dev/null 2>"$OUT/refused.log"; then
        fail "accepted without a word: $*"
    fi
    grep -Fq -- "$reason" "$OUT/refused.log" || { cat "$OUT/refused.log" >&2; fail "no reason given for: $*"; }
}

render default
render full "${HA[@]}" "${MCP[@]}"
render haproxy --set proxy.engine=haproxy

for chart in default full; do
    # The names of the pods in DNS come from the headless service.
    has "$chart" 'serviceName: corex-corex-headless'
    # The variables of the service "valkey" would override the api's settings.
    has "$chart" 'enableServiceLinks: false'
    # Angie does not use the search domains of the pod.
    has "$chart" 'value: "corex-api.edge.svc.cluster.local:8000"'
    has "$chart" 'postgresql+psycopg2://haproxy:ci%20p%40ss%2Fword@postgres:5432/haproxy_manager'
    has "$chart" 'claimName: angie-data'
    # A signal to process 1 has to reach the program of the container.
    has "$chart" 'shareProcessNamespace: false'
    # A node refuses these unless its kubelet allows them.
    has_not "$chart" 'net.core.somaxconn'
done
has default 'name: dataplane'
has default 'corex-plat-angie'
has default 'COREX_PROXY_ENGINE: "angie"'
has_not default 'corex-plat-haproxy'
has haproxy 'corex-plat-haproxy'
has haproxy 'COREX_PROXY_ENGINE: "haproxy"'
has_not haproxy 'corex-plat-angie'
has default 'resourceNames: ["corex-corex-0"]'
has default 'value: "127.0.0.1:9100"'
has_not default 'HAPROXY_INSTANCES'
has full 'resourceNames: ["corex-corex-0","corex-corex-1"]'
has full 'value: "0.0.0.0:9200"'
node=corex-corex-headless.edge.svc.cluster.local:9200
has full "value: \"corex-corex-0=http://corex-corex-0.$node;corex-corex-1=http://corex-corex-1.$node\""

refuses 'postgres.password is required' --set postgres.password=
refuses 'cap.adminKey must have at least 12 characters' --set cap.adminKey=short
refuses 'secrets.remoteNodeApiPassword is required' "${HA[@]}" --set secrets.remoteNodeApiPassword=
refuses 'needs angieData.persistence.enabled' "${HA[@]}" --set angieData.persistence.enabled=false

printf 'Helm chart tests passed\n'
