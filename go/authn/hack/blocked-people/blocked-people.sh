#!/usr/bin/env bash
# people.blockedPolicy on a real apiserver: what is refused to a name on the list, what isn't, and to whom.
#
#   CI=true ./blocked-people.sh               the chart as it is: must be green
#   CI=true PLANT=<name> ./blocked-people.sh  with one mistake planted into the rendered chart: must be red (plants.sh)
#   CI=true ./blocked-people.sh all-plants    each planted mistake on one cluster: "caught n of n"
#
# The people here have real certificates of the cluster's signer, with the groups authn gives; nobody is impersonated.
# authn itself isn't needed: the script writes the list with the token of authn's ServiceAccount.
# KIND_NODE_IMAGE: another Kubernetes version than kind's own.
#
# It runs in CI (chart-tests.yaml) and refuses to run elsewhere: it creates and deletes the kind cluster blocked-people.
# Needs docker, kind, kubectl, helm, jq, openssl.
# shellcheck disable=SC2317,SC2329 # most functions are run by check, as its arguments
set -uo pipefail
[[ ${CI:-} == true ]] || { echo "blocked-people.sh runs in CI only" >&2; exit 2; }
export LC_ALL=C
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../../../.." && pwd)
# shellcheck source=plants.sh
. "$HERE/plants.sh"
PLANT=${PLANT:-}; ALL=
[[ $# == 0 || $1 == all-plants ]] || { echo "usage: [PLANT=<name>] blocked-people.sh [all-plants]" >&2; exit 2; }
[[ ${1:-$PLANT} != all-plants ]] || { ALL=1; PLANT=; }
if [[ -n $PLANT ]] && ! plant "$PLANT" </dev/null; then echo "no such PLANT: $PLANT. There are: ${PLANTS[*]}" >&2; exit 2; fi

CLUSTER=blocked-people
NODE=$CLUSTER-control-plane
ADMIN=kind-$CLUSTER             # kind's own certificate
NS=authn-people
AUTHN=system:serviceaccount:krateo-system:authn
BUILDER=system:serviceaccount:work:builder
POLICY=authn-blocked-people
KIND_CRD=blockedpeople.person.authn.krateo.io
CRD_FILE=$ROOT/helm/authn-crds/templates/person.authn.krateo.io_blockedpeople.yaml
IMAGE=registry.k8s.io/e2e-test-images/agnhost:2.68.0
SAYS=AccountBlocked
GUARD="written by authn only"

T=$(mktemp -d); mkdir "$T/res"
trap 'kind delete cluster --name $CLUSTER >/dev/null 2>&1; rm -rf "$T"' EXIT
export KUBECONFIG=$T/kubeconfig KUBECACHEDIR=$T/cache
die() { echo "blocked-people: $*" >&2; exit 1; }
FAILED=0; FIRST=; SECTION=; CHECKS=0; SHOWN=0; M=m2; RUN=0; BASE=0; CURRENT=

# ---------------------------------------------------------------- checks

# as <user of the kubeconfig> <kubectl arguments...>
as() { kubectl --user="$1" "${@:2}"; }
oneline() { tr '\n' ' ' | tail -c 300; }
bad() { echo "  FAILED: $*"; FAILED=1; [[ -n $FIRST ]] || FIRST="$SECTION: $*"; }
# classify <exit code> <output>
classify() {
  if grep -qF "$SAYS" <<<"$2"; then if [[ $1 == 0 ]]; then echo warn; else echo blocked; fi
  elif [[ $1 == 0 ]]; then echo allow
  elif grep -qF "$GUARD" <<<"$2"; then echo guard
  else echo "refused for another reason"; fi
}
# check <allow|blocked|warn|through|guard|refused> <what> <command...>: in the background; gather prints the results in
# the order of the calls. through: allow or warn. refused: by whatever.
check() {
  local n=$((++CHECKS))
  while (($(jobs -rp | wc -l) >= 10)); do wait -n; done
  one "$n" "$@" &
}
one() {
  local n=$1 want=$2 what=$3 out rc got good=; shift 3
  out=$("$@" 2>&1); rc=$?
  got=$(classify "$rc" "$out")
  case $want in
    through) [[ $got == allow || $got == warn ]] && good=1 ;;
    refused) [[ $rc != 0 ]] && good=1 ;;
    *) [[ $got == "$want" ]] && good=1 ;;
  esac
  if [[ -n $good ]]; then echo "  ok: $what: $got"; else echo "$what: $got, wanted $want: $(oneline <<<"$out")" >"$T/res/$n.bad"; fi >"$T/res/$n"
}
gather() {
  wait
  while ((SHOWN < CHECKS)); do
    SHOWN=$((SHOWN + 1))
    if [[ -s $T/res/$SHOWN.bad ]]; then bad "$(<"$T/res/$SHOWN.bad")"
    elif [[ -s $T/res/$SHOWN ]]; then cat "$T/res/$SHOWN"
    else bad "check $SHOWN left no result"; fi
  done
}
# With a planted mistake nothing after the first failure is of interest.
planted_failed() { [[ -n $PLANT && $FAILED != 0 ]]; }
section() { SECTION=$1; printf '\n== %s: %s  [%ss]\n' "$1" "$2" "$SECONDS"; }

# ---------------------------------------------------------------- the metrics

# Errors in the expressions. With failurePolicy Ignore such an error lets the change through, so nothing else shows it.
# The API server counts an "allow" only for an error. error_type (from 1.31) is "invalid_error" for every refusal, so it
# says nothing; "compile_error" is one.
errors() {
  kubectl get --raw /metrics >"$T/metrics" 2>/dev/null; grep -q '^apiserver_request_total' "$T/metrics" || { echo unreadable; return; }
  awk '/^apiserver_validating_admission_policy_check_total\{/ && (/enforcement_action="allow"/ || /error_type="compile_error"/) {s += $NF}
    /^apiserver_admission_match_condition_evaluation_errors_total\{/ {s += $NF} END {printf "%d\n", s}' "$T/metrics"
}
denials() { awk -v p="policy=\"$POLICY\"" '/^apiserver_validating_admission_policy_check_total\{/ && /enforcement_action="deny"/ && index($0, p) {s += $NF} END {printf "%d\n", s}' "$T/metrics"; }
no_errors() {
  local now; now=$(errors)
  [[ $now == "$BASE" ]] || bad "evaluation errors: the API server counted $BASE before and $now now: $(grep -E '^apiserver_validating_admission_policy_check_total' "$T/metrics" | grep -E 'action="allow"|compile_error' | oneline)"
  [[ $now == unreadable ]] || BASE=$now
}

# ---------------------------------------------------------------- the list

object() { jq -nc --arg ns "$NS" --argjson s "$1" '{apiVersion:"person.authn.krateo.io/v1alpha1",kind:"BlockedPeople",metadata:{name:"blocked",namespace:$ns}} + (if $s == null then {} else {spec:$s} end)'; }
spec() { jq -nc '{usernames: ($ARGS.positional | map({key: ., value: "2026-01-01T00:00:00Z"}) | from_entries)}' --args "$@"; }
# write <spec or null>: as authn writes it (its Role has no patch), again until it is accepted.
write() {
  CURRENT=$(object "$1")
  local end=$((SECONDS + ${WAIT:-20}))
  while ((SECONDS < end)); do
    OUT=$(as authn replace -f - <<<"$CURRENT" 2>&1) && return
    if grep -q NotFound <<<"$OUT"; then OUT=$(as authn create -f - <<<"$CURRENT" 2>&1) && return; fi
    sleep 0.5
  done
  return 1
}
# state <user>: what a change by this user gets now. Nothing is stored.
state() { local out rc; out=$(as "$1" -n work create configmap probe --dry-run=server 2>&1); rc=$?; classify $rc "$out"; }
# wait_state <user> <pattern> <seconds>
wait_state() {
  local end=$((SECONDS + $3))
  while :; do
    STATE=$(state "$1"); [[ $STATE =~ ^($2)$ ]] && return
    ((SECONDS < end)) || return 1
    sleep 0.2
  done
}
# list <names...>: writes them and returns when the API server decides by them. Every list also has one of two markers,
# in turn: this one is refused and the other isn't any more, so this version is the one in use.
list() {
  local old=$M; if [[ $M == m1 ]]; then M=m2; else M=m1; fi
  write "$(spec "$@" "marker-$M")" || { bad "the list can't be written: $(oneline <<<"$OUT")"; return 1; }
  wait_state "$M" 'blocked|warn' "${WAIT:-20}" || { bad "a name on the list isn't refused after ${WAIT:-20}s: $STATE"; return 1; }
  wait_state "$old" allow 20 || { bad "a name that left the list is still refused after 20s: $STATE"; return 1; }
}

# ---------------------------------------------------------------- the chart

crd() {
  if [[ -f $CRD_FILE ]]; then cat "$CRD_FILE"; return; fi
  cat <<'Y'
apiVersion: apiextensions.k8s.io/v1
kind: CustomResourceDefinition
metadata: {name: blockedpeople.person.authn.krateo.io}
spec:
  group: person.authn.krateo.io
  names: {kind: BlockedPeople, listKind: BlockedPeopleList, plural: blockedpeople, singular: blockedpeople}
  scope: Namespaced
  versions:
  - name: v1alpha1
    served: true
    storage: true
    schema:
      openAPIV3Schema:
        type: object
        required: [spec]
        properties:
          spec:
            type: object
            required: [usernames]
            properties:
              usernames: {type: object, x-kubernetes-map-type: atomic, additionalProperties: {type: string}}
Y
}
# established <crd...>: wait until the API server serves them. "kubectl wait" gives up at once on a CRD that has no
# conditions yet, so it is asked again.
established() {
  local _
  for _ in {1..30}; do
    kubectl wait --for=condition=Established "$@" --timeout=60s >/dev/null 2>&1 && return
    sleep 1
  done
  return 1
}
apply_crd() {
  crd | kubectl apply --server-side --force-conflicts -f - >/dev/null || die "the CRD"
  established crd/$KIND_CRD || die "the CRD is not Established"
}
# render <mode>: people.yaml and blocked-people.yaml, the latter with the planted mistake, as policies.yaml (what
# decides) and rest.yaml.
render() {
  helm template authn "$T/chart" --namespace krateo-system --kube-version 1.34.0 --set people.namespace="$NS" --set people.blockedPolicy.mode="$1" \
    --show-only templates/people.yaml >"$T/people.yaml" || die "helm template"
  helm template authn "$T/chart" --namespace krateo-system --kube-version 1.34.0 --set people.namespace="$NS" --set people.blockedPolicy.mode="$1" \
    --show-only templates/blocked-people.yaml >"$T/blocked.yaml" || die "helm template"
  if [[ -n $PLANT ]]; then
    plant "$PLANT" <"$T/blocked.yaml" >"$T/planted.yaml"
    if [[ $1 == refuse ]] && cmp -s "$T/blocked.yaml" "$T/planted.yaml"; then die "PLANT=$PLANT changes nothing: the chart's text is another now"; fi
    mv "$T/planted.yaml" "$T/blocked.yaml"
  fi
  cat "$T/people.yaml" "$T/blocked.yaml" >"$T/all.yaml"
  awk -v RS='---\n' -v ORS='---\n' '/kind: ValidatingAdmission/' "$T/all.yaml" >"$T/policies.yaml"
  awk -v RS='---\n' -v ORS='---\n' '!/kind: ValidatingAdmission/' "$T/all.yaml" >"$T/rest.yaml"
  [[ $(grep -c '^kind: ' "$T/policies.yaml") == 6 ]] || die "expected three policies and three bindings in the rendered chart"
}
# apply <file>: again for a while, for a namespace that is still going.
apply() {
  for _ in $(seq 1 20); do OUT=$(kubectl apply -f "$1" 2>&1) && return; sleep 1; done
  die "the apiserver refuses what the chart renders: $(oneline <<<"$OUT")"
}
remove_policies() { kubectl delete validatingadmissionpolicybindings,validatingadmissionpolicies --all >/dev/null 2>&1; }

# ---------------------------------------------------------------- what a person does

# new <apiVersion> <kind> [the other fields]: an object the API server gives a name.
new() { jq -nc --arg v "$1" --arg k "$2" --argjson more "${3:-null}" '{apiVersion:$v,kind:$k,metadata:{generateName:"w-"}} + $more'; }
do_create() { new v1 ConfigMap | as "$1" -n work create -f -; }
do_update() { jq -nc --arg n "u-$2" '{apiVersion:"v1",kind:"ConfigMap",metadata:{name:$n,namespace:"work"},data:{a:"2"}}' | as "$1" replace -f -; }
do_patch() { as "$1" -n work patch configmap "p-$2" --type=merge -p '{"data":{"a":"2"}}'; }
do_apply() { jq -nc --arg n "$2" '{apiVersion:"v1",kind:"ConfigMap",metadata:{name:$n,namespace:"work"},data:{a:"2"}}' | as "$1" apply --server-side --force-conflicts -f -; }
do_delete() { as "$1" -n work delete configmap "d-$2"; }
do_deletecollection() { as "$1" delete --raw "/api/v1/namespaces/work/configmaps?labelSelector=many%3D$2"; }
do_token() { as "$1" -n work create token default >/dev/null; }
do_cluster() { new rbac.authorization.k8s.io/v1 ClusterRole '{"rules":[]}' | as "$1" create -f -; }
do_custom() { new example.test/v1 Thing | as "$1" -n work create -f -; }
do_lease() { new coordination.k8s.io/v1 Lease '{"spec":{"holderIdentity":"x"}}' | as "$1" -n work create -f -; }
do_lease_update() { as "$1" -n work patch lease "l-$2" --type=merge -p '{"spec":{"holderIdentity":"y"}}'; }
do_exec() { as "$1" -n work exec probe -- true; }
# says <word> <command...>: ends a command that would go on as soon as it has said the word.
says() {
  local word=$1 f p; shift; f=$(mktemp -p "$T"); "$@" >"$f" 2>&1 & p=$!
  for _ in $(seq 1 150); do grep -q "$word" "$f" && break; kill -0 "$p" 2>/dev/null || break; sleep 0.2; done
  kill "$p" 2>/dev/null; wait "$p" 2>/dev/null
  tail -c 600 "$f"; grep -q "$word" "$f"
}
do_attach() { says tick kubectl --user="$1" -n work attach probe; }
do_forward() { says "Forwarding from" kubectl --user="$1" -n work port-forward pod/probe :8080; }
do_node() { as node annotate node "$NODE" "example.test/at=$RANDOM$RANDOM" --overwrite; }
do_replace_list() { as "$1" replace "${@:2}" -f - <<<"$CURRENT"; }
do_other_list() { jq -c '.metadata.name="other"' <<<"$CURRENT" | as "$1" create --dry-run=server -f -; }
# The controller manager's lease is renewed twice within <seconds>.
do_renewals() {
  local a b n=0
  a=$(kubectl -n kube-system get lease kube-controller-manager -o jsonpath='{.spec.renewTime}')
  for _ in $(seq 1 "$1"); do
    sleep 1; b=$(kubectl -n kube-system get lease kube-controller-manager -o jsonpath='{.spec.renewTime}')
    if [[ -n $b && $b != "$a" ]]; then a=$b; n=$((n + 1)); fi
    ((n < 2)) || return 0
  done
  echo "renewed $n times in $1s, the last at $a"; return 1
}
# prepare <tag>: what the actions below change.
prepare() {
  jq -nc --arg t "$1" 'def cm(n; l): {apiVersion:"v1",kind:"ConfigMap",metadata:{name:n,namespace:"work",labels:l},data:{a:"1"}};
    {apiVersion:"v1",kind:"List",items:[cm("u-"+$t; {}), cm("p-"+$t; {}), cm("a-"+$t; {}), cm("d-"+$t; {}), cm("m1-"+$t; {many:$t}), cm("m2-"+$t; {many:$t}),
      {apiVersion:"coordination.k8s.io/v1",kind:"Lease",metadata:{name:("l-"+$t),namespace:"work"},spec:{holderIdentity:"x"}}]}' |
    kubectl create -f - >/dev/null || bad "the administrator can't prepare the objects"
}
# actions <user> <want> <tag> <words before each>
actions() {
  local u=$1 w=$2 t=$3 l=$4
  check "$w" "$l: create" do_create "$u"
  check "$w" "$l: update" do_update "$u" "$t"
  check "$w" "$l: patch" do_patch "$u" "$t"
  check "$w" "$l: apply, a new object" do_apply "$u" "n-$t"
  check "$w" "$l: apply, one that exists" do_apply "$u" "a-$t"
  check "$w" "$l: delete" do_delete "$u" "$t"
  check "$w" "$l: deletecollection" do_deletecollection "$u" "$t"
  check "$w" "$l: a cluster-wide object" do_cluster "$u"
  check "$w" "$l: a custom resource" do_custom "$u"
  check "$w" "$l: a Lease" do_lease "$u"
  check "$w" "$l: a Lease, changed" do_lease_update "$u" "$t"
  check "$w" "$l: a ServiceAccount token" do_token "$u"
  check "$w" "$l: exec" do_exec "$u"
  check "$w" "$l: attach" do_attach "$u"
  check "$w" "$l: port-forward" do_forward "$u"
}
# everybody <words> <seconds for the lease>: the cluster works.
everybody() {
  check allow "$1: the administrator writes" do_create "$ADMIN"
  check allow "$1: a person who isn't listed writes" do_create bob
  check allow "$1: a ServiceAccount writes" do_create builder
  check allow "$1: the node writes" do_node
  check allow "$1: the controller manager's lease goes on" do_renewals "$2"
}

# ---------------------------------------------------------------- the sections

s_accepted() {
  section accepted "what the chart renders is accepted, and the expressions fit the types"
  apply_crd; render refuse; apply "$T/rest.yaml"
  # The list first, so that a planted mistake that refuses everything while there is none doesn't stop the run here.
  M=m1; write "$(spec marker-m1)" || die "authn's ServiceAccount can't write the list: $OUT"
  apply "$T/policies.yaml"
  local got w
  for _ in $(seq 1 60); do
    got=$(kubectl get validatingadmissionpolicies "$POLICY" "$POLICY"-writers -o json | jq '[.items[]|select(.status.typeChecking != null and .status.observedGeneration == .metadata.generation)]|length')
    [[ $got != 2 ]] || break; sleep 1
  done
  [[ $got == 2 ]] || bad "the API server has looked at $got of 2 policies"
  w=$(kubectl get validatingadmissionpolicies "$POLICY" "$POLICY"-writers -o json | jq -c '[.items[].status.typeChecking.expressionWarnings[]?]')
  if [[ $w == "[]" ]]; then echo "  ok: both policies are looked at, no warnings"; else bad "no type warnings: $(oneline <<<"$w")"; fi

  # Kubernetes doesn't check the types of a policy that matches all resources, so the line above can't fail for this one.
  # The same expressions in a copy for ConfigMaps, bound to nothing, are checked; first a copy with a wrong field, until
  # the API server warns about it.
  # shellcheck disable=SC2016 # jq's own variables
  local copy='{apiVersion,kind,metadata:{name:$n},spec:(.spec|.matchConstraints={resourceRules:[{apiGroups:[""],apiVersions:["v1"],operations:["CREATE"],resources:["configmaps"]}]})}'
  local i sees=
  for i in $(seq 1 15); do
    kubectl get validatingadmissionpolicy "$POLICY" -o json | jq --arg n "copy-wrong-$i" "$copy"' | .spec.validations[].expression |= gsub("params[.]spec[.][a-z]+"; "params.spec.nosuchfield")' | kubectl create -f - >/dev/null || break
    for _ in 1 2 3 4; do
      sleep 1
      if kubectl get validatingadmissionpolicy "copy-wrong-$i" -o json | jq -r '.status.typeChecking.expressionWarnings[]?.warning' | grep -q 'undefined field'; then sees=1; break 2; fi
    done
  done
  if [[ -z $sees ]]; then bad "the type check doesn't see a wrong field"; return; fi
  kubectl get validatingadmissionpolicy "$POLICY" -o json | jq --arg n copy "$copy" | kubectl create -f - >/dev/null || bad "the copy of the policy"
  for _ in $(seq 1 30); do
    w=$(kubectl get validatingadmissionpolicy copy -o json | jq -c 'select(.status.typeChecking != null and .status.observedGeneration == .metadata.generation) | [.status.typeChecking.expressionWarnings[]?.warning]')
    [[ -z $w ]] || break; sleep 1
  done
  if [[ $w == "[]" ]]; then echo "  ok: the expressions fit the types, and a wrong field would be seen"; else bad "no type warnings: ${w:-the API server never looked}"; fi
  kubectl get validatingadmissionpolicies -o name | grep '/copy' | xargs kubectl delete >/dev/null
}

s_listed() {
  section listed "a person before and after their name is on the list"
  local a=${RUN}a b=${RUN}b out
  # The API server can need half a minute to find a kind that is new.
  WAIT=120 list || return
  prepare "$a"
  actions alice allow "$a" "not on the list"
  for u in d-alice alice2 alice-upper at dot n-alice; do check allow "not on the list: $u" do_create "$u"; done
  check allow "not on the list: d-alice, exec" do_exec d-alice
  gather
  list alice || return
  prepare "$b"
  actions alice blocked "$b" "on the list"
  check allow "on the list: get" as alice -n work get configmap "p-$b"
  check allow "on the list: list" as alice -n work get configmaps,leases
  check allow "on the list: logs" as alice -n work logs probe --tail=1
  check allow "somebody else creates" do_create bob
  gather
  out=$(do_create alice 2>&1)
  if grep -q '(Forbidden)' <<<"$out"; then echo "  ok: the reason is Forbidden"; else bad "the reason isn't Forbidden: $(oneline <<<"$out")"; fi
  errors >/dev/null
  if (($(denials) > 0)); then echo "  ok: the metrics count the refusals"; else bad "the metrics count no refusal, so they can't show an error either"; fi
}

s_delegated() {
  section delegated "the delegated certificate of a person on the list"
  local t=${RUN}c; prepare "$t"
  check blocked "delegated: create" do_create d-alice
  check blocked "delegated: patch" do_patch d-alice "$t"
  check blocked "delegated: delete" do_delete d-alice "$t"
  check blocked "delegated: a ServiceAccount token" do_token d-alice
  check blocked "delegated: exec" do_exec d-alice
  check allow "delegated: get" as d-alice -n work get configmaps
}

s_similar() {
  section similar "names that only look alike, and lists without names"
  check allow "alice2, with alice on the list" do_create alice2
  check allow "Alice, with alice on the list" do_create alice-upper
  gather
  list carol@example.com dave.smith || return
  check blocked "a listed name with @" do_create at
  check blocked "a listed name with a dot" do_create dot
  check allow "alice, who isn't on the list any more" do_create alice
  gather
  # The kind may ask for spec and usernames. The policy must not depend on it, so these two fields are optional for a while.
  kubectl get crd "$KIND_CRD" -o json | jq 'del(.spec.versions[].schema.openAPIV3Schema | .required, .properties.spec.required) | del(.status)' | kubectl replace -f - >/dev/null || bad "the CRD with optional fields"
  local s what
  for s in '{"usernames":{}}' '{}' null; do
    case $s in null) what="no spec" ;; '{}') what="no usernames" ;; *) what="an empty map" ;; esac
    list alice || return
    if ! write "$s"; then bad "$what: can't be written: $(oneline <<<"$OUT")"; continue; fi
    wait_state "$M" allow 20 # if it never comes, the checks say so
    for u in alice bob $ADMIN; do check allow "$what: $u writes" do_create "$u"; done
    gather
  done
  no_errors
  apply_crd
  # No object: nobody deletes it while the guard is there, so the guard's binding goes for a moment.
  list alice || return
  kubectl delete validatingadmissionpolicybinding "$POLICY"-writers >/dev/null || bad "deleting the guard's binding"
  for _ in $(seq 1 30); do OUT=$(kubectl -n "$NS" delete blockedpeople blocked 2>&1) && break; sleep 0.5; done
  if kubectl -n "$NS" get blockedpeople blocked >/dev/null 2>&1; then bad "the list can't be deleted without the guard: $OUT"; return; fi
  wait_state "$M" allow 20
  check allow "no object at all: alice writes" do_create alice
  everybody "no object at all" 15
  gather
  # With failurePolicy Ignore the other value would do nothing, so no change of anybody shows it. It must be right all the same.
  local nf; nf=$(kubectl get validatingadmissionpolicybinding "$POLICY" -o jsonpath='{.spec.paramRef.parameterNotFoundAction}')
  if [[ $nf == Allow ]]; then echo "  ok: the stored binding allows a missing list"; else bad "the stored binding has parameterNotFoundAction $nf"; fi
  ! planted_failed || return
  apply "$T/policies.yaml"
  list alice || return
  check blocked "the object is back: alice" do_create alice
}

s_by_hand() {
  section "by hand" "names on the list that are never refused"
  list alice "$AUTHN" "$BUILDER" "system:node:$NODE" "$ADMIN_NAME" || return
  check allow "authn's ServiceAccount writes the list" do_replace_list authn --dry-run=server
  check allow "another ServiceAccount" do_create builder
  check allow "the node's certificate" do_node
  check allow "the administrator's certificate" do_create "$ADMIN"
  check allow "the same name without the two groups" do_create n-alice
  check blocked "the person, by the same list" do_create alice
  gather
  planted_failed || list alice # authn's own name off again, by authn
}

s_guard() {
  section guard "who writes the list"
  check guard "the administrator creates one" do_other_list "$ADMIN"
  check guard "the administrator updates it" do_replace_list "$ADMIN"
  check guard "the administrator patches it" kubectl -n "$NS" patch blockedpeople blocked --type=merge -p '{"spec":{"usernames":{"x":"y"}}}'
  check guard "a person with every right creates one" do_other_list bob
  check guard "another ServiceAccount updates it" do_replace_list builder
  check allow "authn creates one" do_other_list authn
  check allow "authn updates it" do_replace_list authn --dry-run=server
  gather
  check guard "the administrator deletes it" kubectl -n "$NS" delete blockedpeople blocked
  check guard "the administrator deletes it by force" kubectl -n "$NS" delete blockedpeople blocked --force --grace-period=0
  check guard "the administrator deletes all" kubectl delete --raw "/apis/person.authn.krateo.io/v1alpha1/namespaces/$NS/blockedpeople"
  check refused "authn deletes it" as authn -n "$NS" delete blockedpeople blocked
  gather
  if kubectl -n "$NS" get blockedpeople blocked >/dev/null 2>&1; then echo "  ok: the list is still there"; else bad "the list is gone"; fi
}

s_namespace() {
  section namespace "the namespace can still be deleted, with the list in it"
  list alice || return
  kubectl delete namespace "$NS" --wait=false >/dev/null || bad "deleting the namespace"
  if kubectl wait --for=delete "namespace/$NS" --timeout=60s >/dev/null 2>&1; then echo "  ok: the namespace is gone"
  else bad "the namespace hangs: $(kubectl get namespace "$NS" -o json | jq -c '[.status.conditions[]?|select(.status=="True")|.message]' | oneline)"; return; fi
  wait_state "$M" allow 20
  check allow "without the namespace: alice writes" do_create alice
  everybody "without the namespace" 15
  gather
  apply "$T/rest.yaml"
  list alice || return
  check blocked "the namespace and the list are back: alice" do_create alice
}

s_report() {
  section report "mode report: the change goes through with a warning"
  local t=${RUN}r; prepare "$t"
  render report; apply "$T/policies.yaml"
  wait_state alice warn 30 || { bad "no warning within 30s: $STATE"; return; }
  check warn "report: create" do_create alice
  check warn "report: patch" do_patch alice "$t"
  check warn "report: delete" do_delete alice "$t"
  check warn "report: the delegated certificate" do_create d-alice
  check through "report: a ServiceAccount token" do_token alice
  check through "report: exec" do_exec alice
  check allow "report: somebody who isn't listed gets no warning" do_create bob
  gather
  render refuse; apply "$T/policies.yaml"
  wait_state alice blocked 30 || bad "back to refuse, and not refused within 30s: $STATE"
}

s_time() {
  section time "from the written list to the first refusal (information only)"
  local t0 t1 ms=() ask old
  for _ in $(seq 1 20); do
    old=$M; if [[ $M == m1 ]]; then M=m2; else M=m1; fi
    write "$(spec alice "marker-$M")" || { bad "the list can't be written: $OUT"; return; }
    t0=${EPOCHREALTIME/./}
    until [[ $(state "$M") == blocked ]]; do t1=${EPOCHREALTIME/./}; ((t1 - t0 < 20000000)) || { bad "not refused within 20s"; return; }; done
    t1=${EPOCHREALTIME/./}; ms+=($(((t1 - t0) / 1000)))
    wait_state "$old" allow 20 || { bad "a name that left the list is still refused after 20s"; return; }
  done
  t0=${EPOCHREALTIME/./}; state "$M" >/dev/null; ask=$(((${EPOCHREALTIME/./} - t0) / 1000))
  printf '%s\n' "${ms[@]}" | sort -n | awk -v ask="$ask" '{v[NR]=$1} END {printf "  info: %d times, median %d ms, maximum %d ms, one API server; the question itself takes about %d of them\n", NR, (v[int((NR+1)/2)]+v[int(NR/2)+1])/2, v[NR], ask}'
}

s_kind() {
  section "kind missing" "the kind is deleted, and comes back"
  list alice || return
  kubectl delete crd "$KIND_CRD" --timeout=60s >/dev/null || { bad "deleting the kind"; return; }
  wait_state "$M" allow 20
  check allow "just deleted: alice writes" do_create alice
  everybody "just deleted" 15
  gather
  # The API server goes on with what it knew of the kind until the policies are new to it: as after an installation in
  # the wrong order.
  remove_policies; sleep 3
  apply "$T/policies.yaml"; sleep 4
  check allow "the policies without the kind: alice writes" do_create alice
  everybody "the policies without the kind" 25
  gather
  ! planted_failed || return
  apply_crd
  local t0=$SECONDS
  WAIT=120 list alice || return
  echo "  info: refused again $((SECONDS - t0))s after the kind was back"
  check blocked "the kind and the list are back: alice" do_create alice
  check allow "the kind and the list are back: somebody else" do_create bob
}

s_restart() {
  section restart "the API server restarts"
  list alice || return
  no_errors # before the counters start again
  local old new t0
  old=$(docker exec "$NODE" crictl ps -q --name kube-apiserver)
  [[ -n $old ]] || { bad "no kube-apiserver container found"; return; }
  # shellcheck disable=SC2086 # one id
  docker exec $NODE crictl stop $old >/dev/null || { bad "stopping the API server"; return; }
  for _ in $(seq 1 240); do
    new=$(docker exec "$NODE" crictl ps -q --name kube-apiserver)
    [[ -n $new && $new != "$old" ]] && kubectl get --raw /readyz >/dev/null 2>&1 && break
    new=; sleep 0.5
  done
  [[ -n $new ]] || { bad "the API server isn't ready after two minutes"; return; }
  t0=$SECONDS; BASE=0
  everybody "restarted" 90
  gather
  wait_state "$M" blocked 120 || { bad "restarted: a name on the list isn't refused after 120s: $STATE"; return; }
  echo "  info: a name on the list was seen refused $((SECONDS - t0))s after the API server was ready (the checks above included)"
  check blocked "restarted: alice" do_create alice
  check blocked "restarted: the delegated certificate" do_create d-alice
  gather
  list bob || return
  check blocked "restarted: a name put on the list now" do_create bob
  check allow "restarted: a name taken off it now" do_create alice
}

# run: all sections. With a planted mistake it ends after the first section with a failure.
run() {
  local s sections=(s_accepted s_listed s_delegated s_similar s_by_hand s_guard s_namespace s_report s_time s_kind s_restart)
  # A planted mistake doesn't need these two, and a second restart of the same API server is held back by the kubelet.
  [[ -z $ALL ]] || sections=(s_accepted s_listed s_delegated s_similar s_by_hand s_guard s_namespace s_report s_kind)
  FAILED=0; FIRST=; RUN=$((RUN + 1)); BASE=$(errors)
  for s in "${sections[@]}"; do
    $s; gather; no_errors
    ! planted_failed || return 1
  done
  return $FAILED
}
# reset: the cluster as before a run.
reset() {
  remove_policies
  wait_state $ADMIN allow 60 || die "the run before still refuses the administrator: $STATE"
  apply_crd
  for _ in $(seq 1 60); do OUT=$(kubectl -n $NS delete blockedpeople --all 2>&1) && break; sleep 1; done
  if [[ $(kubectl get namespace $NS -o jsonpath='{.status.phase}' 2>/dev/null) == Terminating ]]; then
    kubectl wait --for=delete "namespace/$NS" --timeout=180s >/dev/null || die "the namespace of the run before doesn't go"
  fi
  do_renewals 120 || die "the controller manager doesn't recover from the run before"
  wait_state alice allow 60 || die "the run before still refuses: $STATE"
}

# ---------------------------------------------------------------- the cluster

kind create cluster ${KIND_NODE_IMAGE:+--image "$KIND_NODE_IMAGE"} --name $CLUSTER --kubeconfig "$KUBECONFIG" --wait 180s >"$T/kind.log" 2>&1 || { tail -5 "$T/kind.log" >&2; die "kind create cluster"; }
kubectl version -o json | jq -r '"apiserver \(.serverVersion.gitVersion), kubectl \(.clientVersion.gitVersion)"'
if [[ -f $CRD_FILE ]]; then echo "CRD: the authn-crds chart's ($(basename "$CRD_FILE"))"; else echo "CRD: the one EMBEDDED in this script; the authn-crds chart has none yet"; fi
cp -R "$ROOT/helm/authn" "$T/chart" && sed -i 's/CHART_VERSION/0.0.0/; s/APP_VERSION/0.0.0/' "$T/chart/Chart.yaml"
for n in krateo-system work; do kubectl create namespace $n >/dev/null || die "create $n"; done
kubectl -n krateo-system create serviceaccount authn >/dev/null || die "authn's ServiceAccount"
kubectl -n work create serviceaccount builder >/dev/null || die "the other ServiceAccount"
for _ in $(seq 1 60); do kubectl -n work get serviceaccount default >/dev/null 2>&1 && break; sleep 0.5; done
kubectl create -f - >/dev/null <<Y || die "the pod and the custom kind"
apiVersion: v1
kind: Pod
metadata: {name: probe, namespace: work}
spec:
  terminationGracePeriodSeconds: 0
  containers:
  - {name: probe, image: "$IMAGE", command: [sh, -c, "while :; do echo tick; sleep 0.5; done"]}
---
apiVersion: apiextensions.k8s.io/v1
kind: CustomResourceDefinition
metadata: {name: things.example.test}
spec:
  group: example.test
  names: {kind: Thing, listKind: ThingList, plural: things, singular: thing}
  scope: Namespaced
  versions:
  - {name: v1, served: true, storage: true, schema: {openAPIV3Schema: {type: object, x-kubernetes-preserve-unknown-fields: true}}}
Y

# The people: <user of the kubeconfig> <exact name> <groups>. Every name has every right, so only the policy refuses.
HUMAN="krateo:principal:human devs"; DELEGATED="krateo:principal:delegated devs"
PEOPLE=("alice|alice|$HUMAN" "d-alice|alice|$DELEGATED" "n-alice|alice|devs" "alice2|alice2|$HUMAN" "alice-upper|Alice|$HUMAN" "at|carol@example.com|$HUMAN"
  "dot|dave.smith|$HUMAN" "bob|bob|$HUMAN" "m1|marker-m1|$HUMAN" "m2|marker-m2|$HUMAN")
SUBJECTS=()
for p in "${PEOPLE[@]}"; do
  IFS='|' read -r id cn groups <<<"$p"
  subj=; for g in $groups; do subj+="/O=$g"; done
  openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout "$T/$id.key" -out "$T/$id.csr" -subj "$subj/CN=$cn" 2>/dev/null || die "openssl, $id"
  jq -nc --arg n "$id" --arg r "$(base64 -w0 "$T/$id.csr")" '{apiVersion:"certificates.k8s.io/v1",kind:"CertificateSigningRequest",metadata:{name:$n},
    spec:{request:$r,signerName:"kubernetes.io/kube-apiserver-client",expirationSeconds:43200,usages:["digital signature","client auth"]}}' | kubectl create -f - >/dev/null || die "the request, $id"
  kubectl certificate approve "$id" >/dev/null || die "the approval, $id"
  SUBJECTS+=("--user=$cn")
done
kubectl create clusterrolebinding everything --clusterrole=cluster-admin --serviceaccount=work:builder "${SUBJECTS[@]}" >/dev/null || die "the binding"
# identity <user> <name> <group>: the API server knows the certificate by this name and with this group.
identity() {
  as "$1" auth whoami -o json | jq -e --arg n "$2" --arg g "$3" '.status.userInfo | .username == $n and (.groups | index($g) != null)' >/dev/null || die "the API server doesn't know $1 as $2 with $3"
}
for p in "${PEOPLE[@]}"; do
  IFS='|' read -r id cn groups <<<"$p"
  for _ in $(seq 1 60); do c=$(kubectl get csr "$id" -o jsonpath='{.status.certificate}'); [[ -z $c ]] || break; sleep 0.5; done
  base64 -d <<<"$c" >"$T/$id.crt"; [[ -s $T/$id.crt ]] || die "no certificate for $id"
  kubectl config set-credentials "$id" --client-certificate="$T/$id.crt" --client-key="$T/$id.key" --embed-certs=true >/dev/null || die "the kubeconfig, $id"
  identity "$id" "$cn" "${groups%% *}"
done
docker exec $NODE cat /var/lib/kubelet/pki/kubelet-client-current.pem >"$T/node.pem" || die "the node's certificate"
kubectl config set-credentials node --client-certificate="$T/node.pem" --client-key="$T/node.pem" --embed-certs=true >/dev/null || die "the kubeconfig, node"
identity node "system:node:$NODE" system:nodes
kubectl config set-credentials authn --token="$(kubectl -n krateo-system create token authn --duration=12h)" >/dev/null || die "authn's token"
identity authn $AUTHN system:serviceaccounts
kubectl config set-credentials builder --token="$(kubectl -n work create token builder --duration=12h)" >/dev/null || die "builder's token"
identity builder $BUILDER system:serviceaccounts
ADMIN_NAME=$(kubectl auth whoami -o jsonpath='{.status.userInfo.username}'); [[ -n $ADMIN_NAME ]] || die "the administrator's name"
kubectl apply --server-side -f "$ROOT/helm/authn-crds/templates/person.authn.krateo.io_people.yaml" >/dev/null || die "the CRD of the people"
established crd/things.example.test || die "the custom kind is not Established"
kubectl -n work wait --for=condition=Ready pod/probe --timeout=180s >/dev/null || die "the pod is not Ready"
echo "the cluster is ready after ${SECONDS}s; the administrator is $ADMIN_NAME"

if [[ -n $ALL ]]; then
  CAUGHT=0; RIGHT=0; REPORT=
  for PLANT in "${PLANTS[@]}"; do
    printf '\n######## planted: %s\n' "$PLANT"
    if run; then REPORT+="  NOT CAUGHT  $PLANT"$'\n'
    else
      CAUGHT=$((CAUGHT + 1)); WANT=$(expected "$PLANT")
      if [[ $FIRST == "$WANT"* ]]; then RIGHT=$((RIGHT + 1)); REPORT+="  caught      $PLANT, by: ${FIRST:0:160}"$'\n'
      else REPORT+="  caught for ANOTHER REASON  $PLANT, by: ${FIRST:0:160} (expected: $WANT)"$'\n'; fi
    fi
    [[ $PLANT == "${PLANTS[-1]}" ]] || reset
  done
  printf '\n%sBLOCKED PEOPLE: caught %d of %d, %d by the expected check, in %ds\n' "$REPORT" $CAUGHT ${#PLANTS[@]} $RIGHT $SECONDS
  [[ $CAUGHT == "${#PLANTS[@]}" && $RIGHT == "${#PLANTS[@]}" ]]; exit
fi

run; RC=$?
echo
[[ $RC == 0 ]] || echo "the first check that failed: $FIRST"
if [[ -n $PLANT ]]; then
  if [[ $RC == 0 ]]; then echo "BLOCKED PEOPLE: PASS, so the planted mistake $PLANT was NOT caught"; else echo "BLOCKED PEOPLE: FAIL, as it must with $PLANT planted (expected: $(expected "$PLANT"))"; fi
elif [[ $RC == 0 ]]; then echo "BLOCKED PEOPLE: PASS in ${SECONDS}s"
else echo "BLOCKED PEOPLE: FAIL"; fi
exit $RC
