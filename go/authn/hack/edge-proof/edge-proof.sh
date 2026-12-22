#!/usr/bin/env bash
# CI proof that the chart's NetworkPolicies are ENFORCED on authn's edge port
# (authn#252), on a kind cluster (needs docker, kind, kubectl, helm).
#
#   CI=true go/authn/hack/edge-proof/edge-proof.sh
#
# It renders the real chart (helm/authn) and applies its Service and
# NetworkPolicies to stand-in pods that carry authn's selector labels and listen
# on its three named ports (http 8082, internal 8090, edge 8092), then connects
# from pods that are, and are not, the proxy. A policy nobody enforces proves
# nothing, so every denial is preceded by the same client connecting (the
# control), and each denied client is polled until it is blocked, then asked
# again several times.
#
# It creates a kind cluster of its own and deletes it on exit; it refuses to run
# outside CI (CI=true), because it must never create a cluster on a developer's
# machine. Every kubectl call carries --kubeconfig and --context.
set -uo pipefail

if [[ ${CI:-} != true ]]; then
  echo "edge-proof.sh creates a kind cluster: it runs in CI only (CI=true)." >&2
  exit 2
fi

HERE=$(cd "$(dirname "$0")" && pwd)
CHART_SRC=$(cd "$HERE/../../../../helm/authn" && pwd)
IMAGE=${EDGE_PROOF_IMAGE:-registry.k8s.io/e2e-test-images/agnhost:2.68.0}
CURL_IMAGE=${EDGE_PROOF_CURL_IMAGE:-docker.io/curlimages/curl:8.24.0}
FORGED=203.0.113.9
CLUSTER=edge-proof
T=$(mktemp -d "${TMPDIR:-/tmp}/edge-proof.XXXXXX")
KC=$T/kubeconfig
CTX=kind-$CLUSTER
FAILED=0

# shellcheck disable=SC2329 # run by the EXIT trap
cleanup() {
  kind delete cluster --name "$CLUSTER" >/dev/null 2>&1
  rm -rf "$T"
}
trap cleanup EXIT

k() { kubectl --kubeconfig "$KC" --context "$CTX" "$@"; }
step() { printf '\n===== %s  [%s]\n' "$*" "$(date -u +%H:%M:%S)"; }
bad() { echo "PROOF FAILED: $*" >&2; FAILED=1; }
ok() { echo "  ok: $*"; }

# The chart, with Chart.yaml's placeholders filled as the release workflow does.
CHART=$T/authn
cp -R "$CHART_SRC" "$CHART"
sed -i.bak 's/CHART_VERSION/0.0.0/; s/APP_VERSION/0.0.0/' "$CHART/Chart.yaml"
rm -f "$CHART/Chart.yaml.bak"

AUTHN_NS=authn-ns
PROXY_NS=gw-ns
OTHER_NS=other-ns
PROXY_PEERS=(
  --set "edge.networkPolicy.from[0].namespaceSelector.matchLabels.kubernetes\\.io/metadata\\.name=$PROXY_NS"
  --set 'edge.networkPolicy.from[0].podSelector.matchLabels.gateway\.networking\.k8s\.io/gateway-name=gw'
)

# render <template> [helm args...]: one template of the chart, as helm renders it.
render() {
  local tpl=$1; shift
  helm template authn "$CHART" --namespace "$AUTHN_NS" --show-only "templates/$tpl" "$@"
}

# pod <namespace> <name> <labels as k=v,k=v> [containers: name:port ...]
# Clients have no ports: they only run /agnhost connect.
client() {
  local ns=$1 name=$2 labels=$3
  k -n "$ns" run "$name" --image "$IMAGE" --labels "$labels" --restart=Never \
    --command -- /agnhost pause >/dev/null || bad "creating client $name"
}

forger() {
  k -n "$1" run "$2" --image "$CURL_IMAGE" --labels "$3" --restart=Never \
    --command -- sleep 3600 >/dev/null || bad "creating forger $2"
}

standin() {
  # authn's pod, as far as the policies can tell: its selector labels and its
  # three named container ports, each answering on its own port.
  cat <<YAML | k -n "$AUTHN_NS" apply -f - >/dev/null || bad "creating the stand-in authn pod"
apiVersion: v1
kind: Pod
metadata:
  name: authn-0
  labels:
    app.kubernetes.io/name: authn
    app.kubernetes.io/instance: authn
spec:
  containers:
    - {name: http, image: $IMAGE, args: [netexec, --http-port=8082, --udp-port=-1], ports: [{name: http, containerPort: 8082}]}
    - {name: internal, image: $IMAGE, args: [netexec, --http-port=8090, --udp-port=-1], ports: [{name: internal, containerPort: 8090}]}
    - {name: edge, image: $IMAGE, args: [netexec, --http-port=8092, --udp-port=-1], ports: [{name: edge, containerPort: 8092}]}
YAML
}

# reach <ns> <pod> <host:port> -> 0 connected, 1 not
# The forger pods (curl) send the header an attacker would write, over HTTP; the
# others only open the connection.
reach() {
  case $2 in
    forger*) k -n "$1" exec "$2" -- curl -sS -m 3 -o /dev/null -H "X-Krateo-Client-Address: $FORGED" "http://$3/hostname" >/dev/null 2>&1 ;;
    *) k -n "$1" exec "$2" -- /agnhost connect --timeout=3s "$3" >/dev/null 2>&1 ;;
  esac
}

# expect_open <ns> <pod> <host:port> <what>: connects within 60s.
expect_open() {
  local _
  for _ in $(seq 1 20); do
    reach "$1" "$2" "$3" && { ok "$4"; return 0; }
    sleep 3
  done
  bad "$4 (never connected)"
}

# expect_blocked <ns> <pod> <host:port> <what>: blocked within 90s (the policy
# may still be propagating), then blocked five more times in a row.
expect_blocked() {
  local _
  for _ in $(seq 1 30); do
    if ! reach "$1" "$2" "$3"; then
      for _ in 1 2 3 4 5; do
        if reach "$1" "$2" "$3"; then bad "$4 (blocked, then connected again)"; return 1; fi
      done
      ok "$4"
      return 0
    fi
    sleep 3
  done
  bad "$4 (still connects: the policy is not enforced for it)"
}

step "kind cluster"
kind create cluster --name "$CLUSTER" --kubeconfig "$KC" >/dev/null 2>&1 || { echo "kind create cluster failed" >&2; exit 1; }
k wait --for=condition=Ready node --all --timeout=180s >/dev/null || { echo "nodes not Ready" >&2; exit 1; }
for ns in "$AUTHN_NS" "$PROXY_NS" "$OTHER_NS"; do k create namespace "$ns" >/dev/null; done

step "pods"
standin
# the proxy: the gateway label, in the proxy's namespace
client "$PROXY_NS" proxy gateway.networking.k8s.io/gateway-name=gw
# the same label in another namespace, and in authn's own: a pod label is not proof
client "$OTHER_NS" label-elsewhere gateway.networking.k8s.io/gateway-name=gw
client "$AUTHN_NS" label-same-ns gateway.networking.k8s.io/gateway-name=gw
# not the proxy: an ordinary pod in authn's namespace, and one in another namespace,
# both writing a forged address
forger "$AUTHN_NS" forger app=forger
forger "$OTHER_NS" forger-other app=forger
client "$AUTHN_NS" plain app=plain
# the internal port's default peer
client "$AUTHN_NS" idl app.kubernetes.io/name=identity-lifecycle,app.kubernetes.io/instance=identity-lifecycle
k -n "$AUTHN_NS" wait --for=condition=Ready pod --all --timeout=180s >/dev/null || bad "pods not Ready"
k -n "$PROXY_NS" wait --for=condition=Ready pod --all --timeout=180s >/dev/null || bad "proxy pod not Ready"
k -n "$OTHER_NS" wait --for=condition=Ready pod --all --timeout=180s >/dev/null || bad "other pod not Ready"
IP=$(k -n "$AUTHN_NS" get pod authn-0 -o jsonpath='{.status.podIP}')
[[ -n $IP ]] || { echo "no pod IP" >&2; exit 1; }
render service-edge.yaml | k -n "$AUTHN_NS" apply -f - >/dev/null || bad "applying the edge Service"
EDGE_SVC=authn-edge.$AUTHN_NS.svc:8092

step "control: with no policy every client reaches every port"
for p in 8082 8090 8092; do expect_open "$AUTHN_NS" plain "$IP:$p" "plain -> $p, no policy"; done
expect_open "$AUTHN_NS" forger "$IP:8092" "forger (same namespace) -> 8092, no policy"
expect_open "$OTHER_NS" forger-other "$IP:8092" "forger-other (another namespace) -> 8092, no policy"
expect_open "$PROXY_NS" proxy "$EDGE_SVC" "the proxy -> the edge Service (a named targetPort resolves)"

step "default values: the edge port is open like the public one, the internal one is restricted"
render networkpolicy-internal.yaml | k -n "$AUTHN_NS" apply -f - >/dev/null || bad "applying the internal policy"
expect_blocked "$AUTHN_NS" plain "$IP:8090" "plain -> 8090 is blocked (the policy is enforced)"
expect_open "$AUTHN_NS" plain "$IP:8082" "plain -> 8082 (public) still connects"
expect_open "$AUTHN_NS" plain "$IP:8092" "plain -> 8092 (edge) connects: the switch is off, so it is open like the public port"
expect_open "$AUTHN_NS" forger "$IP:8092" "forger (same namespace) -> 8092 connects before the switch (control)"
expect_open "$OTHER_NS" forger-other "$IP:8092" "forger-other (another namespace) -> 8092 connects before the switch (control)"
expect_open "$AUTHN_NS" forger "$IP:8082" "forger -> 8082 (public) connects"
expect_open "$OTHER_NS" forger-other "$IP:8082" "forger-other -> 8082 (public) connects"
expect_open "$AUTHN_NS" idl "$IP:8090" "the internal peer -> 8090"

step "switch on: edge.clientAddress.enabled with the proxy as the only peer"
render networkpolicy-internal.yaml --set edge.clientAddress.enabled=true "${PROXY_PEERS[@]}" | k -n "$AUTHN_NS" apply -f - >/dev/null || bad "applying the internal policy"
render networkpolicy-edge.yaml --set edge.clientAddress.enabled=true "${PROXY_PEERS[@]}" | k -n "$AUTHN_NS" apply -f - >/dev/null || bad "applying the edge policy"
expect_blocked "$AUTHN_NS" plain "$IP:8092" "plain -> 8092 is now blocked (it connected before the switch)"
expect_blocked "$AUTHN_NS" forger "$IP:8092" "forger (same namespace, forged header) -> 8092 is now blocked"
expect_blocked "$OTHER_NS" forger-other "$IP:8092" "forger-other (another namespace, forged header) -> 8092 is now blocked"
expect_open "$AUTHN_NS" forger "$IP:8082" "forger -> 8082 (public) still connects"
expect_open "$OTHER_NS" forger-other "$IP:8082" "forger-other -> 8082 (public) still connects"
expect_open "$AUTHN_NS" plain "$IP:8082" "plain -> 8082 (public) still connects"
expect_open "$PROXY_NS" proxy "$IP:8092" "the proxy -> 8092 connects"
expect_open "$PROXY_NS" proxy "$EDGE_SVC" "the proxy -> the edge Service connects"
expect_blocked "$AUTHN_NS" plain "$EDGE_SVC" "plain -> the edge Service is blocked"
expect_blocked "$OTHER_NS" label-elsewhere "$IP:8092" "the proxy's label in another namespace -> 8092 is blocked"
expect_blocked "$AUTHN_NS" label-same-ns "$IP:8092" "the proxy's label in authn's namespace -> 8092 is blocked"
expect_blocked "$AUTHN_NS" idl "$IP:8092" "the internal peer -> 8092 is blocked"
expect_blocked "$AUTHN_NS" plain "$IP:8090" "plain -> 8090 is still blocked"
expect_blocked "$PROXY_NS" proxy "$IP:8090" "the proxy -> 8090 is blocked: it is no internal peer"
expect_open "$AUTHN_NS" idl "$IP:8090" "the internal peer -> 8090 still connects"
expect_open "$PROXY_NS" proxy "$IP:8082" "the proxy -> 8082 (public) connects"

step "the trap: another policy that allows every port to authn's pods makes the edge policy restrict nothing"
cat <<YAML | k -n "$AUTHN_NS" apply -f - >/dev/null || bad "applying the allow-all policy"
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: allow-all-ports
spec:
  podSelector:
    matchLabels:
      app.kubernetes.io/name: authn
      app.kubernetes.io/instance: authn
  policyTypes: [Ingress]
  ingress:
    - {}
YAML
expect_open "$AUTHN_NS" forger "$IP:8092" "with an allow-all policy present, the ordinary pod DOES reach 8092 (the operator check would fail)"
expect_open "$OTHER_NS" forger-other "$IP:8092" "with an allow-all policy present, the pod in another namespace reaches 8092 too"
k -n "$AUTHN_NS" delete networkpolicy allow-all-ports >/dev/null || bad "deleting the allow-all policy"
expect_blocked "$AUTHN_NS" forger "$IP:8092" "after removing it, the ordinary pod no longer reaches 8092 (the operator check passes)"
expect_blocked "$OTHER_NS" forger-other "$IP:8092" "after removing it, the pod in another namespace no longer reaches 8092"

step "internal policy off, switch on: the edge policy alone leaves the public and internal ports as they were"
k -n "$AUTHN_NS" delete networkpolicy authn-internal >/dev/null || bad "deleting the internal policy"
render networkpolicy-edge.yaml --set edge.clientAddress.enabled=true --set internal.networkPolicy.enabled=false "${PROXY_PEERS[@]}" | k -n "$AUTHN_NS" apply -f - >/dev/null || bad "applying the edge policy"
expect_open "$AUTHN_NS" plain "$IP:8082" "plain -> 8082 connects"
expect_open "$AUTHN_NS" plain "$IP:8090" "plain -> 8090 connects: no internal policy, as without any policy"
expect_blocked "$AUTHN_NS" plain "$IP:8092" "plain -> 8092 is blocked"
expect_open "$PROXY_NS" proxy "$IP:8092" "the proxy -> 8092 connects"

step "managedExternally: this chart renders no edge rule, so nothing here admits the proxy"
k -n "$AUTHN_NS" delete networkpolicy authn-edge >/dev/null || bad "deleting the edge policy"
if render networkpolicy-edge.yaml --set edge.clientAddress.enabled=true --set edge.networkPolicy.managedExternally=true 2>/dev/null | grep -q 'kind: NetworkPolicy'; then
  bad "managedExternally rendered an edge policy"
else
  ok "no edge policy is rendered"
fi
render networkpolicy-internal.yaml --set edge.clientAddress.enabled=true --set edge.networkPolicy.managedExternally=true | k -n "$AUTHN_NS" apply -f - >/dev/null || bad "applying the internal policy"
expect_blocked "$PROXY_NS" proxy "$IP:8092" "the proxy -> 8092 is blocked until the external rule exists"
expect_blocked "$AUTHN_NS" plain "$IP:8092" "plain -> 8092 is blocked"
expect_open "$AUTHN_NS" plain "$IP:8082" "plain -> 8082 connects"

echo
if [[ $FAILED -ne 0 ]]; then echo "EDGE PROOF: FAIL"; exit 1; fi
echo "EDGE PROOF: PASS"
