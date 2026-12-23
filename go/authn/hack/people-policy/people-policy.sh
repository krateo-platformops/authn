#!/usr/bin/env bash
# The admission policy of the people namespace, on a real apiserver: who may write a Person object, who may delete one,
# and that nobody deletes a Blocked one, while the namespace itself can still be deleted (authn#260).
#
# It renders people.namespace from the chart and applies the CRD, the namespace, the Roles and the policy. authn is
# impersonated by its ServiceAccount's name; "admin" is kind's cluster-admin.
#
# It runs in CI (chart-tests.yaml) and refuses to run elsewhere: it creates and deletes the kind cluster people-policy.
# Needs helm, kind, kubectl, jq.
set -uo pipefail
[[ ${CI:-} == true ]] || { echo "people-policy.sh runs in CI only" >&2; exit 2; }
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../../../.." && pwd)
NS=authn-people
AUTHN=system:serviceaccount:krateo-system:authn
T=$(mktemp -d); FAILED=0
trap 'kind delete cluster --name people-policy >/dev/null 2>&1; rm -rf "$T"' EXIT
export KUBECONFIG=$T/kubeconfig
die() { echo "people-policy: $*" >&2; exit 1; }

kind create cluster --name people-policy --kubeconfig "$KUBECONFIG" --wait 180s >/dev/null 2>&1 || die "kind create cluster"
kubectl version -o json | jq -r '"apiserver \(.serverVersion.gitVersion)"'
kubectl create namespace krateo-system >/dev/null || die "create krateo-system"
kubectl apply --server-side -f "$ROOT/helm/authn-crds/templates/person.authn.krateo.io_people.yaml" >/dev/null || die "the CRD"
kubectl wait --for=condition=Established crd/people.person.authn.krateo.io --timeout=60s >/dev/null || die "the CRD is not Established"
cp -R "$ROOT/helm/authn" "$T/chart" && sed -i 's/CHART_VERSION/0.0.0/; s/APP_VERSION/0.0.0/' "$T/chart/Chart.yaml"
helm template authn "$T/chart" --namespace krateo-system --kube-version 1.34.0 --set people.namespace=$NS \
  --show-only templates/people.yaml >"$T/people.yaml" || die "helm template"
kubectl apply -f "$T/people.yaml" || die "the apiserver refuses what the chart renders"

# person <name> <state>
person() {
  jq -nc --arg n "$1" --arg s "$2" --arg ns "$NS" '{apiVersion:"person.authn.krateo.io/v1alpha1",kind:"Person",
    metadata:{name:("person-"+$n),namespace:$ns,labels:{"authn.krateo.io/state":$s}},spec:{username:$n},status:{state:$s}}'
}
# expect <allow|deny> <what> <the policy's words or ""> <command...>
expect() {
  local want=$1 what=$2 words=$3 out got; shift 3
  out=$("$@" 2>&1) && got=allow || got=deny
  if [[ $got != "$want" ]]; then echo "  FAILED: $what: $got, wanted $want: $(tr '\n' ' ' <<<"$out" | tail -c 300)"; FAILED=1; return; fi
  if [[ -n $words ]] && ! grep -qF "$words" <<<"$out"; then echo "  FAILED: $what: refused for another reason: $(tr '\n' ' ' <<<"$out" | tail -c 300)"; FAILED=1; return; fi
  echo "  ok: $what: $got"
}
there() { if kubectl -n $NS get people "person-$1" >/dev/null 2>&1; then echo yes; else echo no; fi; }
is() { if [[ $(there "$1") == "$2" ]]; then echo "  ok: $1 exists: $2"; else echo "  FAILED: $1 exists: $(there "$1"), wanted $2"; FAILED=1; fi; }
create() { person "$1" "$2" | kubectl "${@:3}" create -f -; }
# As authn writes: read, changed, sent back whole (update; its Role has no patch).
unblock() { kubectl -n $NS get people "person-$1" -o json | jq '.status.state="Active" | .metadata.labels["authn.krateo.io/state"]="Active"' | kubectl replace -f - "${@:2}"; }
ONLY="written by authn only"
BLOCKED="unblock the person first"

# The policy takes effect a moment after its binding: wait until it refuses.
for _ in $(seq 1 60); do
  # Not a pipe into grep: with pipefail, the refusal waited for would be the pipe's own failure.
  OUT=$(person probe Active | kubectl create --dry-run=server -f - 2>&1)
  if grep -qF "$ONLY" <<<"$OUT"; then READY=1; break; fi; sleep 1
done
[[ ${READY:-} == 1 ]] || die "the policy never refused anything within a minute; the last answer: $OUT"

echo "== who writes"
expect deny "an administrator creates one" "$ONLY" create mallory Active
for p in "blocked1 Blocked" "blocked2 Blocked" "active1 Active" "active2 Active" "active3 Active" "reserved1 Reserved" "reserved2 Reserved"; do
  # shellcheck disable=SC2086 # two words on purpose
  expect allow "authn creates ${p% *}" "" create $p --as=$AUTHN
done
expect deny "an administrator changes a Blocked one to Active" "$ONLY" kubectl -n $NS patch people person-blocked1 --type=merge -p '{"status":{"state":"Active"}}'

echo "== who deletes one"
expect deny "an administrator deletes a Blocked one" "$BLOCKED" kubectl -n $NS delete people person-blocked1
expect deny "authn deletes a Blocked one" "" kubectl -n $NS delete people person-blocked1 --as=$AUTHN
expect deny "an administrator deletes a Blocked one by force" "$BLOCKED" kubectl -n $NS delete people person-blocked1 --force --grace-period=0
expect allow "an administrator deletes an Active one" "" kubectl -n $NS delete people person-active1
expect allow "an administrator deletes a Reserved one" "" kubectl -n $NS delete people person-reserved1
is blocked1 yes; is active1 no; is reserved1 no

echo "== many at once (deletecollection)"
path=/apis/person.authn.krateo.io/v1alpha1/namespaces/$NS/people
expect allow "an administrator deletes the Active ones at once" "" kubectl delete --raw "$path?labelSelector=authn.krateo.io%2Fstate%3DActive"
is active2 no; is active3 no; is blocked1 yes
expect deny "an administrator deletes all at once" "$BLOCKED" kubectl delete --raw "$path"
is blocked1 yes; is blocked2 yes

echo "== the way out: unblock, then delete"
expect deny "an administrator lifts a block by hand" "$ONLY" unblock blocked2
expect allow "authn lifts a block" "" unblock blocked2 --as=$AUTHN
expect allow "an administrator deletes the one that was blocked" "" kubectl -n $NS delete people person-blocked2

echo "== the namespace can still go, with a Blocked one in it"
is blocked1 yes
kubectl delete namespace $NS --wait=false >/dev/null || die "deleting the namespace"
if kubectl wait --for=delete "namespace/$NS" --timeout=120s >/dev/null 2>&1; then echo "  ok: the namespace is gone"
else echo "  FAILED: the namespace hangs: $(kubectl get namespace $NS -o json | jq -c '[.status.conditions[]?|{type,message}]')"; FAILED=1; fi

if [[ $FAILED -ne 0 ]]; then echo "PEOPLE POLICY: FAIL"; exit 1; fi
echo "PEOPLE POLICY: PASS"
