#!/usr/bin/env bash
# groups.writers on a real apiserver: who may write a User or a ServiceAccount mapping, and with which groups.
#
# It renders the policies from the chart and applies them with the two CRDs; authn itself isn't needed. The writers are
# impersonated; "admin" is kind's cluster-admin.
#
# It runs in CI (chart-tests.yaml) and refuses to run elsewhere: it creates and deletes the kind cluster group-writers.
# Needs helm, kind, kubectl, jq.
set -uo pipefail
shopt -s lastpipe # expect, at the end of a pipe, sets FAILED in this shell and not in a copy of it
[[ ${CI:-} == true ]] || { echo "group-writers.sh runs in CI only" >&2; exit 2; }
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../../../.." && pwd)
NS=krateo-system
CHART=system:serviceaccount:$NS:charts-v1-2-3   # may give one protected group
NOGROUP=system:serviceaccount:$NS:nogroups-v1   # may give none
OTHER=system:serviceaccount:$NS:other           # has the right in RBAC and isn't listed
QUOTED="it's \"a\" \\ <b>&"                     # characters an expression has to quote
USERS=users.basic.authn.krateo.io
MAPPINGS=serviceaccounts.serviceaccount.authn.krateo.io
T=$(mktemp -d); FAILED=0
trap 'kind delete cluster --name group-writers >/dev/null 2>&1; rm -rf "$T"' EXIT
export KUBECONFIG=$T/kubeconfig
die() { echo "group-writers: $*" >&2; exit 1; }

# KIND_NODE_IMAGE: another Kubernetes version than kind's own.
kind create cluster ${KIND_NODE_IMAGE:+--image "$KIND_NODE_IMAGE"} --name group-writers --kubeconfig "$KUBECONFIG" --wait 180s >/dev/null 2>&1 || die "kind create cluster"
kubectl version -o json | jq -r '"apiserver \(.serverVersion.gitVersion)"'
for n in $NS elsewhere; do kubectl create namespace "$n" >/dev/null || die "create $n"; done
for f in basic.authn.krateo.io_users serviceaccount.authn.krateo.io_serviceaccounts; do
  kubectl apply --server-side -f "$ROOT/helm/authn-crds/templates/$f.yaml" >/dev/null || die "the CRD $f"
done
# "kubectl wait" gives up at once on a CRD that has no conditions yet, so it is asked again.
for _ in {1..30}; do
  kubectl wait --for=condition=Established crd/$USERS crd/$MAPPINGS --timeout=60s >/dev/null 2>&1 && READY=1 && break
  sleep 1
done
[[ -n ${READY:-} ]] || die "the CRDs are not Established"
kubectl create clusterrole writer --verb=get,create,update,patch --resource=$USERS,$MAPPINGS >/dev/null || die "the ClusterRole"
kubectl create clusterrolebinding writer --clusterrole=writer --user=$CHART --user=$NOGROUP --user=$OTHER --user="$QUOTED" >/dev/null || die "the binding"

cat >"$T/values.yaml" <<Y
groups:
  writers:
    protected: [/admins, /org/leads, /É]
    allowed:
      - {name: administrators, userGroups: ["kubeadm:cluster-admins"], names: ["*"], groups: [admins], groupPrefixes: [a, d, l, o, /, É], mappingRights: [delegation, sessionEnd]}
      - {name: a-chart, userPrefixes: ["system:serviceaccount:$NS:charts-v"], names: [listed, "c-*", n1], groups: [admins]}
      - {name: an-owner, userPrefixes: ["system:serviceaccount:$NS:charts-v"], names: ["r-*"], groups: [admins], mayTakeAway: true}
      - {name: a-chart-without-groups, userPrefixes: ["system:serviceaccount:$NS:nogroups-v"], names: ["g-*", n1, boss, plain], mappingRights: [usernameCheck]}
      - {name: "quoting ' \\" <", users: ["it's \\"a\\" \\\\ <b>&"], names: [quoted], groups: ["it's \\"a\\" \\\\ <b>"]}
Y
cp -R "$ROOT/helm/authn" "$T/chart" && sed -i 's/CHART_VERSION/0.0.0/; s/APP_VERSION/0.0.0/' "$T/chart/Chart.yaml"
rules() { # <mode>
  helm template authn "$T/chart" --namespace $NS --kube-version 1.34.0 -f "$T/values.yaml" --set groups.writers.mode="$1" \
    --show-only templates/group-writers.yaml >"$T/rules.yaml" || die "helm template"
  kubectl apply -f "$T/rules.yaml" >/dev/null || die "the apiserver refuses what the chart renders"
}
# user <name> <groups> [namespace]; mapping <name> <groups>
user() {
  jq -nc --arg n "$1" --argjson g "$2" --arg ns "${3:-$NS}" '{apiVersion:"basic.authn.krateo.io/v1alpha1",kind:"User",metadata:{name:$n,namespace:$ns},
    spec:{displayName:$n,avatarURL:"",groups:$g,passwordRef:{namespace:$ns,name:"p",key:"password"}}}'
}
mapping() {
  jq -nc --arg n "$1" --argjson g "$2" --arg ns "$NS" '{apiVersion:"serviceaccount.authn.krateo.io/v1alpha1",kind:"ServiceAccount",metadata:{name:$n,namespace:$ns},
    spec:{groups:$g,serviceAccountRef:{namespace:$ns,name:"s"}}}'
}
# expect <allow|warn|deny> <what> <command...>
expect() {
  local want=$1 what=$2 out got; shift 2
  out=$("$@" 2>&1) && got=allow || got=deny
  if grep -qE 'GroupWriterNotAllowed|GroupNotPlain' <<<"$out"; then [[ $got == deny ]] || got=warn; elif [[ $got == deny ]]; then got="deny for another reason"; fi
  if [[ $got == "$want" ]]; then echo "  ok: $what: $got"; else echo "  FAILED: $what: $got, wanted $want: $(tr '\n' ' ' <<<"$out" | tail -c 300)"; FAILED=1; fi
}
patch() { kubectl -n $NS patch "$1" "$2" --type=merge -p "$3" "${@:4}"; }
# A policy takes effect a moment after its binding: wait until it says something.
ready() {
  for _ in $(seq 1 60); do
    OUT=$(user probe '["x"]' | kubectl create --dry-run=server --as=$OTHER -f - 2>&1); OUT2=$(mapping probe '["x"]' | kubectl create --dry-run=server --as=$OTHER -f - 2>&1)
    grep -q "$1" <<<"$OUT" && grep -q "$1" <<<"$OUT2" && return; sleep 1
  done
  die "the policies never took effect within a minute; the last answers: $OUT $OUT2"
}

echo "== report"
rules report; ready "Warning: .*GroupWriterNotAllowed"
user old '["admins"]' | expect warn "an unlisted writer creates a User" kubectl create --as=$OTHER -f -
mapping old '["admins"]' | expect warn "an unlisted writer creates a mapping" kubectl create --as=$OTHER -f -
user listed '["admins"]' | expect allow "a listed one" kubectl create --as=$CHART -f -

echo "== refuse: who may create one"
rules refuse; ready "denied request: GroupWriterNotAllowed"
for _ in $(seq 1 30); do [[ $(kubectl get validatingadmissionpolicies -o json | jq '[.items[]|select(.status.observedGeneration==.metadata.generation)]|length') == 2 ]] && break; sleep 1; done
CHECKED=$(kubectl get validatingadmissionpolicies -o json | jq '[.items[]|select(.status.typeChecking != null and .status.observedGeneration==.metadata.generation)]|length')
[[ $CHECKED == 2 ]] || { echo "  FAILED: the apiserver has type-checked $CHECKED of 2 policies"; FAILED=1; }
W=$(kubectl get validatingadmissionpolicies -o json | jq -c '[.items[].status.typeChecking.expressionWarnings[]?]'); [[ $W == "[]" ]] || { echo "  FAILED: the apiserver warns about the expressions: $W"; FAILED=1; }
for kind in user mapping; do
  $kind n1 '["admins"]' | expect deny "an unlisted writer, a $kind with a protected group" kubectl create --as=$OTHER -f -
  $kind n1 '["devs"]' | expect deny "an unlisted writer, a $kind with any group" kubectl create --as=$OTHER -f -
  $kind n1 '[]' | expect deny "an unlisted writer, a $kind without a group" kubectl create --as=$OTHER -f -
  $kind "c-$kind" '["admins"]' | expect allow "the chart, a $kind with its group" kubectl create --as=$CHART -f -
  $kind n1 '["admins","devs"]' | expect deny "the chart, a $kind with a group more" kubectl create --as=$CHART -f -
  $kind "g-$kind" '[]' | expect allow "a writer without groups, a $kind without one" kubectl create --as=$NOGROUP -f -
  $kind n1 '["devs"]' | expect deny "a writer without groups, a $kind with one" kubectl create --as=$NOGROUP -f -
done
for f in clientAssertion delegation sessionEnd usernameLookup usernameReserve usernameRetire usernameCheck; do
  V='{"allowed":true}'; [[ $f != clientAssertion ]] || V='{"certificateSecretName":"c"}'
  W=deny; [[ $f != usernameCheck ]] || W=allow
  mapping "g-right" '[]' | jq -c --arg f "$f" --argjson v "$V" '.spec[$f]=$v' | expect $W "a writer with the right usernameCheck, a mapping with $f" kubectl create --as=$NOGROUP -f -
done
user other-name '[]' | expect deny "a name that isn't the writer's" kubectl create --as=$NOGROUP -f -
user g '[]' | expect deny "a name that only looks like its beginning" kubectl create --as=$NOGROUP -f -
user x '[]' | jq -c 'del(.metadata.name)|.metadata.generateName="g-"' | expect allow "a generated name with the writer's beginning" kubectl create --dry-run=server --as=$NOGROUP -f -
user x '[]' | jq -c 'del(.metadata.name)|.metadata.generateName="h-"' | expect deny "a generated name with another" kubectl create --dry-run=server --as=$NOGROUP -f -
user quoted "$(jq -nc --arg g "it's \"a\" \\ <b>" '[$g]')" | expect allow "a writer and a group with quotes" kubectl create --as="$QUOTED" -f -
user o1 '["admins"]' elsewhere | expect allow "a namespace authn doesn't read" kubectl create --as=$OTHER -f -

echo "== refuse: a beginning never covers a protected group"
for g in /admins Admins admins/a /admins/a leads Leads org/leads /org/leads/a É /É d//a d/ d/../a d%2Fa zzz; do
  user n1 "[\"$g\"]" | expect deny "an administrator, $g" kubectl create -f -
done
user a1 '["admins","devs","org/leader","d..x"]' | expect allow "an administrator, its groups" kubectl create -f -

echo "== refuse: objects that exist"
user boss '["admins"]' | expect allow "an administrator's User" kubectl create -f -
mapping boss '["admins"]' | expect allow "an administrator's mapping" kubectl create -f -
mapping plain '[]' | jq -c '.spec.sessionEnd={allowed:true}' | expect allow "a mapping with sessionEnd" kubectl create -f -
# A writer without groups, whose names include these three.
expect deny "groups emptied and another password" patch $USERS boss '{"spec":{"groups":[],"passwordRef":{"name":"q"}}}' --as=$NOGROUP
expect deny "groups removed" patch $USERS boss '{"spec":{"groups":null}}' --as=$NOGROUP
expect deny "groups emptied and another ServiceAccount" patch $MAPPINGS boss '{"spec":{"groups":[],"serviceAccountRef":{"name":"t"}}}' --as=$NOGROUP
expect deny "a right removed and another ServiceAccount" patch $MAPPINGS plain '{"spec":{"sessionEnd":null,"serviceAccountRef":{"name":"t"}}}' --as=$NOGROUP
expect allow "an administrator does the same" patch $MAPPINGS plain '{"spec":{"sessionEnd":null,"serviceAccountRef":{"name":"t"}}}'
expect allow "authn's status" patch $USERS boss '{"status":{"conditions":[]}}' --subresource=status
expect allow "a finalizer" patch $USERS old '{"metadata":{"finalizers":["example.com/x"]}}' --as=$OTHER
expect allow "no finalizer" patch $USERS old '{"metadata":{"finalizers":null}}' --as=$OTHER
expect allow "a label" patch $USERS old '{"metadata":{"labels":{"a":"b"}}}' --as=$OTHER
expect allow "a display name" patch $USERS old '{"spec":{"displayName":"x"}}' --as=$OTHER
expect allow "disabling a User" patch $USERS old '{"spec":{"disabled":true}}' --as=$OTHER
expect deny "enabling it" patch $USERS old '{"spec":{"disabled":false}}' --as=$OTHER
expect allow "enabling it, an administrator" patch $USERS old '{"spec":{"disabled":false}}'
expect deny "a User's groups" patch $USERS old '{"spec":{"groups":["devs"]}}' --as=$OTHER
expect deny "a User's password reference" patch $USERS old '{"spec":{"passwordRef":{"name":"q"}}}' --as=$OTHER
expect allow "a mapping's display name" patch $MAPPINGS old '{"spec":{"displayName":"x"}}' --as=$OTHER
expect deny "a mapping's groups" patch $MAPPINGS old '{"spec":{"groups":["devs"]}}' --as=$OTHER
for f in '"serviceAccountRef":{"name":"t"}' '"principal":"agent"' '"delegation":{"allowed":true}' '"clientAssertion":{"certificateSecretName":"c"}' \
  '"usernameCheck":{"allowed":true}' '"usernameLookup":{"allowed":true}' '"usernameReserve":{"allowed":true}' '"usernameRetire":{"allowed":true}' '"sessionEnd":{"allowed":true}'; do
  expect deny "a mapping's $f" patch $MAPPINGS old "{\"spec\":{$f}}" --as=$OTHER
done
# The owner of an object (mayTakeAway) may take away a group or a right it may not give; another writer can't.
for k in user mapping; do
  R=$USERS; F='"passwordRef":{"name":"q"}'; [[ $k == user ]] || { R=$MAPPINGS; F='"serviceAccountRef":{"name":"t"}'; }
  for n in r c; do $k "$n-owned-$k" '["admins","devs"]' | expect allow "a $k with a other group, an administrator" kubectl create -f -; done
  expect deny "a other group taken away from a $k, not the owner" patch "$R" "c-owned-$k" '{"spec":{"groups":["admins"]}}' --as=$CHART
  expect deny "the owner of a $k gives a group that isn't its own" patch "$R" "r-owned-$k" '{"spec":{"groups":["admins","x"]}}' --as=$CHART
  expect deny "the owner of a $k keeps the other group and changes whom it is for" patch "$R" "r-owned-$k" "{\"spec\":{$F}}" --as=$CHART
  expect deny "somebody who isn't listed takes the group away from a $k" patch "$R" "r-owned-$k" '{"spec":{"groups":["admins"]}}' --as=$OTHER
  expect allow "the owner of a $k takes the other group away" patch "$R" "r-owned-$k" '{"spec":{"groups":["admins"]}}' --as=$CHART
done
expect allow "a other right on a mapping, an administrator" patch $MAPPINGS r-owned-mapping '{"spec":{"sessionEnd":{"allowed":true}}}'
expect deny "the owner gives another right" patch $MAPPINGS r-owned-mapping '{"spec":{"sessionEnd":null,"delegation":{"allowed":true}}}' --as=$CHART
expect allow "the owner takes the other right away" patch $MAPPINGS r-owned-mapping '{"spec":{"sessionEnd":null}}' --as=$CHART
expect allow "a delete" kubectl -n $NS delete $USERS old
# Every field of a mapping but its display name is compared: a field that a later release adds must be added to the policy.
KNOWN="clientAssertion delegation displayName groups principal serviceAccountRef sessionEnd usernameCheck usernameLookup usernameReserve usernameRetire"
NOW=$(kubectl get crd $MAPPINGS -o json | jq -r '[.spec.versions[].schema.openAPIV3Schema.properties.spec.properties|keys[]]|unique|join(" ")')
[[ $NOW == "$KNOWN" ]] || { echo "  FAILED: a mapping's fields are now: $NOW"; FAILED=1; }
KNOWN="avatarURL disabled displayName groups passwordRef"
NOW=$(kubectl get crd $USERS -o json | jq -r '[.spec.versions[].schema.openAPIV3Schema.properties.spec.properties|keys[]]|unique|join(" ")')
[[ $NOW == "$KNOWN" ]] || { echo "  FAILED: a User's fields are now: $NOW"; FAILED=1; }

echo "== refuse without protected groups, the default"
sed -i 's/^    protected: .*/    protected: []/' "$T/values.yaml"; rules refuse
for _ in $(seq 1 60); do user a2 '["/admins"]' | kubectl create --dry-run=server -f - >/dev/null 2>&1 && break; sleep 1; done
user a2 '["/admins","admins/a"]' | expect allow "a beginning covers them" kubectl create -f -
user n1 '["admins"]' | expect deny "an unlisted writer" kubectl create --as=$OTHER -f -

if [[ $FAILED -ne 0 ]]; then echo "GROUP WRITERS: FAIL"; exit 1; fi
echo "GROUP WRITERS: PASS"
