#!/usr/bin/env bash
# CI proof for cluster-check.sh, on kind clusters (needs docker, kind, kubectl, openssl).
#
#   go/authn/hack/cluster-check/kind-proof.sh
#
# A check script that can't fail proves nothing, so this runs it on three clusters and asserts on
# the specific lines, not only the exit code:
#   ok        a default kind cluster (kindnet enforces NetworkPolicy): every check PASSes, exit 0.
#   shortttl  a controller manager with --cluster-signing-duration=1h: C2 FAILs naming the granted
#             lifetime, the rest PASS, exit 1. With --cert-ttl 30m on the same cluster everything
#             PASSes, so C2 compares, it does not always fail.
#   nonp      kindnet started with --network-policy=false: C5 FAILs "NetworkPolicy is not enforced",
#             the rest PASS, exit 1.
set -uo pipefail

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

make_cluster() { # name [config file]
  CLUSTERS="$CLUSTERS $1"
  kind create cluster --name "$1" --kubeconfig "$T/$1.kc" ${2:+--config "$2"} >/dev/null 2>&1 \
    || { bad "kind create cluster $1"; return 1; }
}

run_check() { # cluster, then arguments for the script; writes $T/<cluster>.out, sets RC
  local c=$1; shift
  KUBECONFIG=$T/$c.kc "$CHECK" --context "kind-$c" "$@" 2>&1 | tee "$T/$c.out"
  RC=${PIPESTATUS[0]}
}

step "ok: a default kind cluster passes"
if make_cluster ok; then
  run_check ok --timeout 120s
  expect_rc "$RC" 0
  expect_passes_except "$T/ok.out" ""
  expect "$T/ok.out" '^CLUSTER CHECK: PASS$' "the last verdict is PASS"
  [[ $(tail -n 1 "$T/ok.out") == "CLUSTER CHECK: PASS" ]] || bad "CLUSTER CHECK is not the last line"
  if kubectl --kubeconfig "$T/ok.kc" --context kind-ok get csr,ns -o name | grep -q authn-cluster-check; then bad "the run left objects behind"; else echo "  ok: nothing left behind"; fi
  kind delete cluster --name ok >/dev/null 2>&1
fi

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

step "nonp: a network that does not enforce NetworkPolicy fails C5 and only C5"
if make_cluster nonp; then
  K="kubectl --kubeconfig $T/nonp.kc --context kind-nonp"
  # kindnet enforces NetworkPolicy. Its image says how to turn that off: find the flag in its own help
  # (the flag set differs between kindnet versions; a flag that does not exist crash-loops it).
  KIMG=$($K -n kube-system get ds kindnet -o jsonpath='{.spec.template.spec.containers[0].image}')
  docker run --rm --entrypoint /bin/kindnetd "$KIMG" -h > "$T/kindnetd-help.txt" 2>&1
  echo "kindnet image $KIMG; flags that mention policy or enforcement:"
  grep -i -B0 -A1 'polic\|enforc' "$T/kindnetd-help.txt" | head -n 20
  NPFLAG=$(grep -Eo '^ +-[a-z-]*network-?polic[a-z-]*' "$T/kindnetd-help.txt" | head -n 1 | tr -d ' ')
  if [[ -z $NPFLAG ]]; then bad "no network-policy flag in $KIMG's help: $(grep -c . "$T/kindnetd-help.txt") lines"; cat "$T/kindnetd-help.txt" | grep -v '^ *-\(add_dir\|also\|legacy\|log\|one_\|skip\|stderr\|v \|vmodule\)' | head -n 60; fi
  if [[ -n $NPFLAG ]]; then
    $K -n kube-system patch ds kindnet --type=json \
      -p "[{\"op\":\"add\",\"path\":\"/spec/template/spec/containers/0/command\",\"value\":[\"/bin/kindnetd\",\"$NPFLAG=false\"]}]" >/dev/null \
      || bad "patch kindnet"
  fi
  $K -n kube-system rollout status ds/kindnet --timeout=180s >/dev/null || bad "kindnet rollout"
  $K -n kube-system get ds kindnet -o jsonpath='{.spec.template.spec.containers[0].command}{"\n"}'
  $K -n kube-system logs ds/kindnet --tail=-1 2>&1 | grep -i 'network-policy\|networkpolic' | head -n 5
  # --keep: the namespace stays so a failure can be diagnosed; the cluster is deleted below anyway.
  run_check nonp --timeout 120s --keep
  if [[ $RC -ne 1 ]] || ! grep -q '^PASS C4 ' "$T/nonp.out"; then
    echo "--- diagnostics"; $K get pods -A -o wide; $K -n kube-system logs ds/kindnet --tail=30
    for ns in $($K get ns -o name | grep authn-cluster-check); do $K -n "${ns#namespace/}" describe pods | tail -n 60; done
  fi
  expect_rc "$RC" 1
  expect "$T/nonp.out" "^FAIL C5 networkpolicy: NetworkPolicy is not enforced: authn's internal port would be reachable from any pod" "C5 FAILs: NetworkPolicy is not enforced"
  grep -q 'positive control failed' "$T/nonp.out" && bad "C5 failed on the positive control, not on enforcement"
  expect_passes_except "$T/nonp.out" "C5"
  expect "$T/nonp.out" '^CLUSTER CHECK: FAIL$' "the last verdict is FAIL"
  kind delete cluster --name nonp >/dev/null 2>&1
fi

echo
if [[ $FAILED -eq 0 ]]; then echo "cluster-check proof: all assertions held"; exit 0; fi
echo "cluster-check proof: FAILED"; exit 1
