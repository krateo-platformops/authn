#!/usr/bin/env bash
# CI proof for cluster-check.sh, on kind clusters (needs docker, kind, kubectl, openssl).
#
#   go/authn/hack/cluster-check/kind-proof.sh          every part, one after another
#   go/authn/hack/cluster-check/kind-proof.sh <part>   one part
#   go/authn/hack/cluster-check/kind-proof.sh list     the names of the parts
#
# A part creates and deletes its own cluster and needs no other part, so CI runs them side by side.
# A new part is a part_<name> function, its name in PARTS and in the case at the end (and in the CI workflows' groups).
#
# A check script that can't fail proves nothing, so this runs it on several clusters and asserts on
# the specific lines, not only the exit code:
#   ok        a default kind cluster (kindnet enforces NetworkPolicy): every check PASSes, exit 0.
#             Then cluster DNS is stopped (C4 FAILs) and started late (C4 retries and PASSes).
#   shortttl  a controller manager with --cluster-signing-duration=1h: C2 FAILs naming the granted
#             lifetime, the rest PASS, exit 1. With --cert-ttl 30m on the same cluster everything
#             PASSes, so C2 compares, it does not always fail.
#   ok        also: one node, so C5 says node-to-node was NOT tested; then every node tainted NoSchedule: the
#             early note, and C4 and C5 FAIL "never scheduled" with the scheduler's message.
#   nodes     a control plane and two workers: C5 PASSes with both paths tested, server and a denied client on different nodes.
#   nonp      a plain CNI config instead of kindnet, which enforces no policy: C5 FAILs "NetworkPolicy is not enforced",
#             the rest PASS, exit 1.
#   cilium    Cilium as the CNI: every check PASSes, and the note says the apiserver is reachable by port only.
set -uo pipefail

PARTS="ok nodes shortttl nonp cilium"
if [[ $# -gt 1 ]]; then echo "kind-proof.sh: at most one argument" >&2; exit 2; fi
if [[ $# -eq 1 ]]; then
  # shellcheck disable=SC2086 # one name per line
  if [[ $1 == list ]]; then printf '%s\n' $PARTS; exit 0; fi
  # A whole word of PARTS: "" and "ok nodes" are not names.
  if [[ -z $1 || $1 == *[[:space:]]* || " $PARTS " != *" $1 "* ]]; then echo "kind-proof.sh: unknown part '$1' (parts: $PARTS)" >&2; exit 2; fi
  RUN=$1
else
  RUN=$PARTS
fi

HERE=$(cd "$(dirname "$0")" && pwd)
CHECK=$HERE/cluster-check.sh
T=$(mktemp -d "${TMPDIR:-/tmp}/cluster-check-proof.XXXXXX")
FAILED=0
CLUSTERS=""

# shellcheck disable=SC2329 # run by the EXIT trap
cleanup() {
  local c
  for c in $CLUSTERS; do kind delete cluster --name "$c" >/dev/null 2>&1; done
  rm -rf "$T"
}
trap cleanup EXIT

step() { printf '\n===== %s  [%s]\n' "$*" "$(date -u +%H:%M:%S)"; }
bad() { echo "PROOF FAILED: $*" >&2; FAILED=1; }

# expect <output file> <regex> <what>: the output must contain a line matching the regex.
expect() { if grep -Eq -- "$2" "$1"; then echo "  ok: $3"; else bad "$3 (no line matching: $2)"; fi; }
expect_rc() { if [[ $1 -eq $2 ]]; then echo "  ok: exit status $1"; else bad "exit status $1, wanted $2"; fi; }

# every check but the listed ones must PASS.
expect_passes_except() {
  local out=$1 skip=" $2 " id
  for id in C0 C1 C2 C3 C4 C5 C6; do
    [[ $skip == *" $id "* ]] && continue
    expect "$out" "^PASS $id " "$id passes"
  done
}

# one_note <output file> <cluster>: exactly one "NOTE apiserver-egress:" line, printed for the record.
one_note() {
  local n
  n=$(grep -c '^NOTE apiserver-egress: ' "$1")
  if [[ $n -eq 1 ]]; then echo "  ok: exactly one apiserver-egress NOTE ($(grep '^NOTE apiserver-egress: ' "$1" | cut -c 1-200))"; else bad "$2: $n apiserver-egress NOTE lines, wanted 1"; fi
}

make_cluster() { # name [config file]
  CLUSTERS="$CLUSTERS $1"
  kind create cluster --name "$1" --kubeconfig "$T/$1.kc" ${2:+--config "$2"} >/dev/null 2>&1 \
    || { bad "kind create cluster $1"; return 1; }
  # kind returns before the nodes are Ready; the check counts only Ready nodes.
  if [[ $1 != nonp && $1 != cilium ]]; then
    kubectl --kubeconfig "$T/$1.kc" --context "kind-$1" wait --for=condition=Ready node --all --timeout=180s >/dev/null \
      || { bad "the nodes of $1 did not become Ready"; return 1; }
    # A node turns Ready before the node lifecycle controller takes its startup taint
    # (node.kubernetes.io/not-ready) away, and the check rightly counts a tainted node as
    # accepting no ordinary pod. The control plane's own taint has another prefix and stays.
    local taints
    for _ in $(seq 1 60); do
      taints=$(kubectl --kubeconfig "$T/$1.kc" --context "kind-$1" get nodes -o jsonpath='{.items[*].spec.taints[*].key}') \
        && [[ $taints != *node.kubernetes.io/* ]] && return 0
      sleep 1
    done
    bad "the nodes of $1 kept a startup taint for 60s: ${taints:-could not read the nodes}"; return 1
  fi
}

run_check() { # cluster, then arguments for the script; writes $T/<cluster>.out, sets RC
  local c=$1; shift
  KUBECONFIG=$T/$c.kc "$CHECK" --context "kind-$c" "$@" 2>&1 | tee "$T/$c.out"
  RC=${PIPESTATUS[0]}
}

part_ok() {
step "ok: a default kind cluster passes"
if make_cluster ok; then
  run_check ok --timeout 120s
  expect_rc "$RC" 0
  expect_passes_except "$T/ok.out" ""
  expect "$T/ok.out" '^CLUSTER CHECK: PASS$' "the last verdict is PASS"
  [[ $(tail -n 1 "$T/ok.out") == "CLUSTER CHECK: PASS" ]] || bad "CLUSTER CHECK is not the last line"
  if kubectl --kubeconfig "$T/ok.kc" --context kind-ok get csr,ns -o name | grep -q authn-cluster-check; then bad "the run left objects behind"; else echo "  ok: nothing left behind"; fi
  expect "$T/ok.out" '^nodes that accept ordinary pods: 1$' "the node count is printed (1)"
  one_note "$T/ok.out" ok
  expect "$T/ok.out" '^NOTE apiserver-egress: by address works: ' "the default cluster: an ipBlock rule reaches the apiserver"
  expect "$T/ok.out" '^PASS C5 .*Paths tested: same node\. Node-to-node enforcement was NOT tested' "a single node: C5 PASS says node-to-node was NOT tested"
  if grep -q '^NOTE no node accepts' "$T/ok.out"; then bad "the no-node note appeared on a cluster with a node"; fi

  step "dns: cluster DNS down, then late (the same cluster)"
  KO="kubectl --kubeconfig $T/ok.kc --context kind-ok -n kube-system"
  $KO scale deploy/coredns --replicas=0 >/dev/null || bad "scale coredns to 0"
  $KO wait --for=delete pod -l k8s-app=kube-dns --timeout=90s >/dev/null || bad "coredns did not stop"
  run_check ok --timeout 60s
  expect_rc "$RC" 1
  expect "$T/ok.out" '^FAIL C4 apiserver-name: (https://kubernetes.default.svc did not resolve from a pod in 30s of retries|could not reach .*Resolving timed out)' "C4 FAILs when cluster DNS never answers"
  expect_passes_except "$T/ok.out" "C4"
  # Late means after C4's first try has failed, so it is counted from the start of C4's container: a fixed delay
  # from here is over before a slow runner has started the pod, and the first try then succeeds. One try takes at
  # most 15s (curl --max-time in cluster-check.sh); the retries go on for 90s (half of --timeout).
  (
    for _ in $(seq 1 120); do
      [[ -n $($KO get pods -A -l app=cc-tls -o jsonpath='{.items[*].status.containerStatuses[*].state.running.startedAt}' 2>/dev/null) ]] && break
      sleep 1
    done
    sleep 20
    $KO scale deploy/coredns --replicas=1 >/dev/null
  ) &
  run_check ok --timeout 180s
  wait $!
  expect_rc "$RC" 0
  expect "$T/ok.out" '^PASS C4 .*after [0-9]+ retries: cluster DNS or the network was still starting' "C4 PASSes when cluster DNS starts late, and says so"
  expect_passes_except "$T/ok.out" ""

  step "unschedulable: every node tainted NoSchedule (the same cluster)"
  kubectl --kubeconfig "$T/ok.kc" --context kind-ok taint nodes --all proof=none:NoSchedule >/dev/null || bad "taint the nodes"
  run_check ok --timeout 40s
  expect_rc "$RC" 1
  expect "$T/ok.out" '^nodes that accept ordinary pods: 0$' "the node count is printed (0)"
  expect "$T/ok.out" '^NOTE no node accepts ordinary pods: C4 and C5 will wait up to 40s for one' "the early note appears"
  expect "$T/ok.out" '^FAIL C4 apiserver-name: could not run: the test pod was never scheduled within 40s: .*taint.*This is not a network result' "C4 FAILs: never scheduled, with the scheduler's message"
  expect "$T/ok.out" '^FAIL C5 networkpolicy: could not run: pod server was never scheduled within 40s: .*taint.*This is not a network result' "C5 FAILs: never scheduled, with the scheduler's message"
  expect_passes_except "$T/ok.out" "C4 C5"
  one_note "$T/ok.out" tainted
  expect "$T/ok.out" '^NOTE apiserver-egress: could not be determined: pod egress was never scheduled' "the egress note says the pod was never scheduled"
  expect "$T/ok.out" '^CLUSTER CHECK: FAIL$' "the last verdict is FAIL"
  kind delete cluster --name ok >/dev/null 2>&1
fi
}

part_nodes() {
step "nodes: a control plane and two workers; the clients are placed on both paths"
cat > "$T/nodes.yaml" <<'YAML'
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
nodes:
  - role: control-plane
  - role: worker
  - role: worker
YAML
if make_cluster nodes "$T/nodes.yaml"; then
  run_check nodes --timeout 120s
  expect_rc "$RC" 0
  expect_passes_except "$T/nodes.out" ""
  expect "$T/nodes.out" '^nodes that accept ordinary pods: 2$' "two nodes accept ordinary pods (the control plane is tainted)"
  one_note "$T/nodes.out" nodes
  expect "$T/nodes.out" '^PASS C5 .*Paths tested: same node and node to node\.$' "C5 PASS tested both paths"
  SRV=$(sed -n 's/^PASS C5 .*Nodes: server=\([^ ]*\) allowed=.*/\1/p' "$T/nodes.out")
  FAR=$(sed -n 's/^PASS C5 .* denied-other=\([^ ]*\)\. Paths.*/\1/p' "$T/nodes.out")
  if [[ -n $SRV && -n $FAR && $SRV != "$FAR" ]]; then echo "  ok: the server ($SRV) and a denied client ($FAR) ran on different nodes"; else bad "server '$SRV' and denied-other '$FAR' are not on different nodes"; fi
  kind delete cluster --name nodes >/dev/null 2>&1
fi
}

part_shortttl() {
step "shortttl: a signer capped at 1h fails C2 and only C2"
cat > "$T/shortttl.yaml" <<'YAML'
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
kubeadmConfigPatches:
  - |
    kind: ClusterConfiguration
    controllerManager:
      extraArgs:
        cluster-signing-duration: "1h"
YAML
if make_cluster shortttl "$T/shortttl.yaml"; then
  run_check shortttl --timeout 120s
  expect_rc "$RC" 1
  expect "$T/shortttl.out" '^FAIL C2 csr-lifetime: the signer granted less than the requested 24h: (about [0-9]+h[0-9]+m left|notAfter )' "C2 FAILs and names the granted lifetime"
  expect_passes_except "$T/shortttl.out" "C2"
  expect "$T/shortttl.out" '^CLUSTER CHECK: FAIL$' "the last verdict is FAIL"
  run_check shortttl --cert-ttl 30m --timeout 120s
  expect_rc "$RC" 0
  expect_passes_except "$T/shortttl.out" ""
  kind delete cluster --name shortttl >/dev/null 2>&1
fi
}

part_nonp() {
step "nonp: a network that does not enforce NetworkPolicy fails C5 and only C5"
# kind's own kindnetd has no switch for its NetworkPolicy engine, so this cluster has no kindnet at
# all: the node gets the plain CNI config old kindnet wrote (ptp + host-local, from the node's pod
# CIDR), which connects pods on one node and enforces nothing.
cat > "$T/nonp.yaml" <<'YAML'
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
networking:
  disableDefaultCNI: true
YAML
if make_cluster nonp "$T/nonp.yaml"; then
  K="kubectl --kubeconfig $T/nonp.kc --context kind-nonp"
  NODE=nonp-control-plane
  CIDR=""
  for _ in $(seq 1 30); do
    CIDR=$($K get node "$NODE" -o jsonpath='{.spec.podCIDR}' 2>/dev/null); [[ -n $CIDR ]] && break; sleep 2
  done
  [[ -n $CIDR ]] || bad "the node has no pod CIDR"
  docker exec "$NODE" ls /opt/cni/bin | tr '\n' ' '; echo
  docker exec -i "$NODE" sh -c 'cat > /etc/cni/net.d/10-plain.conflist' <<JSON || bad "write the CNI config"
{"cniVersion":"0.3.1","name":"plain","plugins":[
 {"type":"ptp","ipMasq":false,"ipam":{"type":"host-local","dataDir":"/run/cni-ipam-state","routes":[{"dst":"0.0.0.0/0"}],"ranges":[[{"subnet":"$CIDR"}]]},"mtu":1500},
 {"type":"portmap","capabilities":{"portMappings":true}}]}
JSON
  $K wait --for=condition=Ready node/"$NODE" --timeout=180s >/dev/null || bad "the node did not become Ready with the plain CNI config"
  $K -n kube-system rollout status deploy/coredns --timeout=180s >/dev/null || bad "coredns did not start"
  # --keep: the namespace stays so a failure can be diagnosed; the cluster is deleted below anyway.
  run_check nonp --timeout 120s --keep
  if [[ $RC -ne 1 ]] || ! grep -q '^PASS C4 ' "$T/nonp.out"; then
    echo "--- diagnostics"; $K get pods -A -o wide; docker exec "$NODE" sh -c "ls /etc/cni/net.d; journalctl -u containerd --no-pager 2>/dev/null | tail -n 15"
    for ns in $($K get ns -o name | grep authn-cluster-check); do $K -n "${ns#namespace/}" describe pods | tail -n 60; done
  fi
  expect_rc "$RC" 1
  expect "$T/nonp.out" "^FAIL C5 networkpolicy: NetworkPolicy is not enforced: authn's internal port would be reachable from any pod" "C5 FAILs: NetworkPolicy is not enforced"
  one_note "$T/nonp.out" nonp
  expect "$T/nonp.out" '^NOTE apiserver-egress: could not be determined: egress policies are not enforced for the apiserver' "nonp: egress policies are not enforced for the apiserver"
  expect "$T/nonp.out" "^FAIL C5 .*over the same-node path" "C5 names the path that was not enforced (same node)"
  grep -q 'positive control failed' "$T/nonp.out" && bad "C5 failed on the positive control, not on enforcement"
  expect_passes_except "$T/nonp.out" "C5"
  expect "$T/nonp.out" '^CLUSTER CHECK: FAIL$' "the last verdict is FAIL"
  kind delete cluster --name nonp >/dev/null 2>&1
fi
}

part_cilium() {
step "cilium: a CNI whose apiserver endpoint can have the host identity"
# Pinned: the chart version and the sha256 of its tarball; the chart pins its images by digest.
CILIUM_VERSION=1.20.6
CILIUM_SHA256=f7039072dc5b78e038aa6327deb37f6e74f9a0a659b9a2113e9616aab750d46a
cat > "$T/cilium.yaml" <<'YAML'
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
networking:
  disableDefaultCNI: true
YAML
if curl -fsSL -o "$T/cilium.tgz" "https://helm.cilium.io/cilium-$CILIUM_VERSION.tgz" \
   && echo "$CILIUM_SHA256  $T/cilium.tgz" | sha256sum -c - >/dev/null; then
  if make_cluster cilium "$T/cilium.yaml"; then
    K="kubectl --kubeconfig $T/cilium.kc --context kind-cilium"
    if helm --kubeconfig "$T/cilium.kc" --kube-context kind-cilium install cilium "$T/cilium.tgz" --namespace kube-system \
         --set operator.replicas=1 --set ipam.mode=kubernetes --wait --timeout 6m >/dev/null; then
      $K wait --for=condition=Ready node --all --timeout=180s >/dev/null || bad "cilium: the nodes did not become Ready"
      $K -n kube-system rollout status deploy/coredns --timeout=180s >/dev/null || bad "cilium: coredns did not start"
      run_check cilium --timeout 120s
      expect_rc "$RC" 0
      expect_passes_except "$T/cilium.out" ""
      one_note "$T/cilium.out" cilium
      expect "$T/cilium.out" '^NOTE apiserver-egress: by address is BLOCKED, by port only works: charts that limit egress to the apiserver with an ipBlock will not work on this cluster' "cilium: by address is BLOCKED, by port only works"
      expect "$T/cilium.out" '^CLUSTER CHECK: PASS$' "the verdict is unchanged: PASS"
    else
      bad "helm install cilium"
      $K -n kube-system get pods -o wide
    fi
    kind delete cluster --name cilium >/dev/null 2>&1
  fi
else
  bad "download or checksum of the cilium chart"
fi
}

for part in $RUN; do
  case $part in
    ok) part_ok ;;
    nodes) part_nodes ;;
    shortttl) part_shortttl ;;
    nonp) part_nonp ;;
    cilium) part_cilium ;;
    *) bad "part $part is listed and never run" ;;
  esac
done

echo
if [[ $FAILED -eq 0 ]]; then echo "cluster-check proof: all assertions held"; exit 0; fi
echo "cluster-check proof: FAILED"; exit 1
