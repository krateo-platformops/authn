#!/usr/bin/env bash
# The admission policy of the people namespace, on a real apiserver: who may write a Person object, who may delete one,
# and that nobody deletes a Blocked one, while the namespace itself can still be deleted (authn#260). A retired one is a
# Blocked one with retiredAt. The last part installs the release itself: what is left after its uninstall, how the
# namespace is restored from saved objects, and how an administrator takes a retired name back.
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
retired() { person "$1" Blocked | jq -c '.status.retiredAt="2027-01-01T10:00:00Z"'; }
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

# The policy takes effect a moment after its binding, and its absence a moment after that is gone: wait until an
# administrator's create is refused (yes) or not (no).
enforced() {
  local out now
  for _ in $(seq 1 60); do
    # Not a pipe into grep: with pipefail, the refusal waited for would be the pipe's own failure.
    out=$(person probe Active | kubectl create --dry-run=server -f - 2>&1) && now=no || now=other
    if grep -qF "$ONLY" <<<"$out"; then now=yes; fi
    if [[ $now == "$1" ]]; then return; fi; sleep 1
  done
  die "the policy is enforced: wanted $1 within a minute; the last answer: $out"
}
enforced yes

echo "== who writes"
expect deny "an administrator creates one" "$ONLY" create mallory Active
for p in "blocked1 Blocked" "blocked2 Blocked" "active1 Active" "active2 Active" "active3 Active" "reserved1 Reserved" "reserved2 Reserved"; do
  # shellcheck disable=SC2086 # two words on purpose
  expect allow "authn creates ${p% *}" "" create $p --as=$AUTHN
done
expect deny "an administrator changes a Blocked one to Active" "$ONLY" kubectl -n $NS patch people person-blocked1 --type=merge -p '{"status":{"state":"Active"}}'

retired retired1 | expect allow "authn creates retired1" "" kubectl create --as=$AUTHN -f -
if [[ $(kubectl -n $NS get people person-retired1 -o jsonpath='{.status.retiredAt}') == 2027-01-01T10:00:00Z ]]; then echo "  ok: retiredAt is stored"
else echo "  FAILED: retiredAt isn't stored"; FAILED=1; fi

echo "== who deletes one"
expect deny "an administrator deletes a Blocked one" "$BLOCKED" kubectl -n $NS delete people person-blocked1
expect deny "authn deletes a Blocked one" "" kubectl -n $NS delete people person-blocked1 --as=$AUTHN
expect deny "an administrator deletes a Blocked one by force" "$BLOCKED" kubectl -n $NS delete people person-blocked1 --force --grace-period=0
expect deny "an administrator deletes a retired one" "$BLOCKED" kubectl -n $NS delete people person-retired1
expect deny "authn deletes a retired one" "" kubectl -n $NS delete people person-retired1 --as=$AUTHN
expect deny "the garbage collector deletes a retired one" "$BLOCKED" kubectl -n $NS delete people person-retired1 \
  --as=system:serviceaccount:kube-system:generic-garbage-collector --as-group=system:masters
expect deny "an administrator takes retiredAt off" "$ONLY" kubectl -n $NS patch people person-retired1 --type=merge -p '{"status":{"retiredAt":null}}'
expect allow "an administrator deletes an Active one" "" kubectl -n $NS delete people person-active1
expect allow "an administrator deletes a Reserved one" "" kubectl -n $NS delete people person-reserved1
is blocked1 yes; is active1 no; is reserved1 no

echo "== many at once (deletecollection)"
path=/apis/person.authn.krateo.io/v1alpha1/namespaces/$NS/people
expect allow "an administrator deletes the Active ones at once" "" kubectl delete --raw "$path?labelSelector=authn.krateo.io%2Fstate%3DActive"
is active2 no; is active3 no; is blocked1 yes
expect deny "an administrator deletes all at once" "$BLOCKED" kubectl delete --raw "$path"
is blocked1 yes; is blocked2 yes; is retired1 yes

echo "== the way out: unblock, then delete"
expect deny "an administrator lifts a block by hand" "$ONLY" unblock blocked2
expect allow "authn lifts a block" "" unblock blocked2 --as=$AUTHN
expect allow "an administrator deletes the one that was blocked" "" kubectl -n $NS delete people person-blocked2

# gone <kind> <name>: it can be deleted, whatever is in it.
gone() {
  kubectl delete "$1" "$2" --wait=false >/dev/null || die "deleting the $1"
  if kubectl wait --for=delete "$1/$2" --timeout=120s >/dev/null 2>&1; then echo "  ok: the $1 is gone"
  else echo "  FAILED: the $1 hangs: $(kubectl get "$1" "$2" -o json | jq -c '[.status.conditions[]?|{type,message}]')"; FAILED=1; fi
}
echo "== the namespace can still go, with a Blocked and a retired one in it"
is blocked1 yes; is retired1 yes
gone namespace $NS
kubectl delete -f "$T/people.yaml" --ignore-not-found >/dev/null || die "deleting the policy"

# From here on with the release itself. Its pod doesn't have to run.
CRD=$ROOT/helm/authn-crds/templates/person.authn.krateo.io_people.yaml
release() { helm "$1" authn "$T/chart" --namespace krateo-system --set people.namespace=$NS >/dev/null || die "helm $1"; }
content() { kubectl -n $NS get people -o json | jq -cS '[.items[]|{name:.metadata.name,labels:.metadata.labels,spec,status}]|sort_by(.name)'; }
# same <what>: the objects are what they were when BEFORE was taken.
same() { if [[ $(content) == "$BEFORE" ]]; then echo "  ok: $1: the objects are as they were"; else echo "  FAILED: $1: the objects are now: $(content)"; FAILED=1; fi; }
echo "== the objects outlive the release"
release install; enforced yes
retired retired1 | expect allow "authn creates retired1" "" kubectl create --as=$AUTHN -f -
retired retired2 | expect allow "authn creates retired2" "" kubectl create --as=$AUTHN -f -
expect allow "authn creates blocked1" "" create blocked1 Blocked --as=$AUTHN
BEFORE=$(content)
helm uninstall authn --namespace krateo-system >/dev/null || die "helm uninstall"
enforced no
same "after the uninstall"

echo "== restored from saved objects: the CRD, the namespace and the objects, then the release"
bare='del(.metadata.uid,.metadata.resourceVersion,.metadata.creationTimestamp,.metadata.managedFields,.metadata.generation)'
kubectl get namespace $NS -o json | jq "$bare|del(.status,.spec)" >"$T/namespace.json"
kubectl -n $NS get people -o json | jq ".items[]|=($bare)" >"$T/objects.json"
gone namespace $NS
gone crd people.person.authn.krateo.io
kubectl apply --server-side -f "$CRD" >/dev/null || die "the CRD"
kubectl wait --for=condition=Established crd/people.person.authn.krateo.io --timeout=60s >/dev/null || die "the CRD is not Established"
kubectl create -f "$T/namespace.json" >/dev/null || die "the saved namespace"
kubectl create -f "$T/objects.json" >/dev/null || die "the saved objects"
release install; enforced yes
same "after the restore"
expect deny "an administrator deletes the restored retired one" "$BLOCKED" kubectl -n $NS delete people person-retired1
expect deny "an administrator deletes the restored Blocked one" "$BLOCKED" kubectl -n $NS delete people person-blocked1

echo "== a retired name is taken back by hand"
BINDING=$(kubectl get validatingadmissionpolicybindings -o name | grep people-writers) || die "no binding"
kubectl delete "$BINDING" >/dev/null || die "deleting the binding"
enforced no
expect allow "an administrator deletes one while the binding is gone" "" kubectl -n $NS delete people person-retired1
release upgrade; enforced yes
is retired1 no; is retired2 yes
expect deny "an administrator deletes another with the binding back" "$BLOCKED" kubectl -n $NS delete people person-retired2

echo "== the CRD can still go, with a Blocked and a retired one"
is blocked1 yes; is retired2 yes
gone crd people.person.authn.krateo.io

if [[ $FAILED -ne 0 ]]; then echo "PEOPLE POLICY: FAIL"; exit 1; fi
echo "PEOPLE POLICY: PASS"
