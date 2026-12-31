#!/usr/bin/env bash
# groups.writers.recordLastRefused on a real apiserver: which writes leave the account's name on a User or a mapping, that
# it stays, that no writer sets it, and that an object nobody changes isn't written.
#
#   CI=true ./last-refused.sh               the chart as it is: must be green
#   CI=true PLANT=<name> ./last-refused.sh  with one mistake planted into the rendered chart: must be red (last-refused-plants.sh)
#   CI=true ./last-refused.sh all-plants    each planted mistake on one cluster: "caught n of n"
#
# The writers are ServiceAccounts with their tokens and kind's administrator with its certificate; only a username that is
# too long for a ServiceAccount is impersonated. authn itself isn't needed.
# KIND_NODE_IMAGE: another Kubernetes version than the one below. It has to serve MutatingAdmissionPolicy as v1.
#
# It runs in CI (chart-tests.yaml) and refuses to run elsewhere: it creates and deletes the kind cluster last-refused.
# Needs docker, kind, kubectl, helm, jq.
# shellcheck disable=SC2317,SC2329 # some functions are run by others, as their arguments
set -uo pipefail
[[ ${CI:-} == true ]] || { echo "last-refused.sh runs in CI only" >&2; exit 2; }
export LC_ALL=C
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../../../.." && pwd)
# shellcheck source=last-refused-plants.sh
. "$HERE/last-refused-plants.sh"
PLANT=${PLANT:-}; ALL=
[[ $# == 0 || $1 == all-plants ]] || { echo "usage: [PLANT=<name>] last-refused.sh [all-plants]" >&2; exit 2; }
[[ ${1:-$PLANT} != all-plants ]] || { ALL=1; PLANT=; }
if [[ -n $PLANT ]] && ! plant "$PLANT" </dev/null; then echo "no such PLANT: $PLANT. There are: ${PLANTS[*]}" >&2; exit 2; fi

# kind v0.33.0's image for Kubernetes 1.36.
IMAGE=${KIND_NODE_IMAGE:-kindest/node:v1.36.4@sha256:099e049362a1526b2db71494e1947aae99bd16290d7c895f2b7ea312e3cbfaed}
CLUSTER=last-refused
ADMIN=kind-$CLUSTER
NS=krateo-system
API=admissionregistration.k8s.io/v1/MutatingAdmissionPolicy
WRITER=authn.krateo.io/last-refused-writer
GENERATION=authn.krateo.io/last-refused-generation
USERS=users.basic.authn.krateo.io
MAPPINGS=serviceaccounts.serviceaccount.authn.krateo.io
SAYS='GroupWriterNotAllowed|GroupNotPlain'
NONE="no record"
# <user of the kubeconfig>: the username the API server knows it by.
declare -A NAME=([chart]=system:serviceaccount:$NS:charts-v1-2-3 [nogroups]=system:serviceaccount:$NS:nogroups-v1 [other]=system:serviceaccount:$NS:other)

T=$(mktemp -d)
trap 'kind delete cluster --name $CLUSTER >/dev/null 2>&1; rm -rf "$T"' EXIT
export KUBECONFIG=$T/kubeconfig KUBECACHEDIR=$T/cache HELM_CACHE_HOME=$T/helm HELM_CONFIG_HOME=$T/helm HELM_DATA_HOME=$T/helm
die() { echo "last-refused: $*" >&2; exit 1; }
FAILED=0; FIRST=; SECTION=; BASE=0

# ---------------------------------------------------------------- checks

as() { kubectl --context="$1" -n "$NS" "${@:2}"; }
oneline() { tr '\n' ' ' | tail -c 300; }
bad() { echo "  FAILED: $*"; FAILED=1; [[ -n $FIRST ]] || FIRST="$SECTION: $*"; }
ok() { echo "  ok: $*"; }
planted_failed() { [[ -n $PLANT && $FAILED != 0 ]]; }
section() { SECTION=$1; printf '\n== %s: %s  [%ss]\n' "$1" "$2" "$SECONDS"; }
resource() { if [[ $1 == user ]]; then echo "$USERS"; else echo "$MAPPINGS"; fi; }

# object <user|mapping> <name> <groups> [annotations]
object() {
  jq -nc --arg k "$1" --arg n "$2" --argjson g "$3" --argjson a "${4:-null}" --arg ns "$NS" '
    (if $k == "user" then {apiVersion:"basic.authn.krateo.io/v1alpha1",kind:"User",spec:{displayName:$n,avatarURL:"",groups:$g,passwordRef:{namespace:$ns,name:"p",key:"password"}}}
     else {apiVersion:"serviceaccount.authn.krateo.io/v1alpha1",kind:"ServiceAccount",spec:{groups:$g,serviceAccountRef:{namespace:$ns,name:"s"}}} end)
    + {metadata:({name:$n,namespace:$ns} + (if $a == null then {} else {annotations:$a} end))}'
}
forged() { jq -nc --arg w "$WRITER" --arg g "$GENERATION" '{($w):"somebody",($g):"99"}'; }
get() { as "$ADMIN" get "$(resource "$1")" "$2" -o json; }
# record: of the object on stdin, "<username> <generation>".
record() { jq -r --arg w "$WRITER" --arg g "$GENERATION" --arg none "$NONE" '(.metadata.annotations // {}) | if has($w) or has($g) then "\(.[$w]) \(.[$g])" else $none end'; }
recorded() { get "$1" "$2" | record; }
version() { get "$1" "$2" | jq -r '.metadata.resourceVersion'; }

# do_create <as> <object>, do_apply, do_replace: the object as an argument, so that they can be run by the checks.
do_create() { as "$1" create -f - <<<"$2"; }
do_apply() { as "$1" apply --server-side --force-conflicts --field-manager=controller -f - <<<"$2"; }
do_replace() { as "$1" replace -f - <<<"$2"; }
do_patch() { as "$1" patch "$(resource "$2")" "$3" --type=merge -p "$4" "${@:5}"; }

# writes <record|keep> <what> <as> <kind> <name> <command...>: the write goes through; the validating policy warns if, and only
# if, the write is recorded: with this account and the generation the write made. keep: the record is the one before.
writes() {
  local want=$1 what="$4: $2" who=$3 kind=$4 name=$5 before after now out said=keep; shift 5
  before=$(get "$kind" "$name" 2>/dev/null | record); before=${before:-$NONE}
  out=$("$@" 2>&1) || { bad "$what: didn't go through: $(oneline <<<"$out")"; return; }
  if grep -qE "$SAYS" <<<"$out"; then said=record; fi
  [[ $said == "$want" ]] || { bad "$what: the validating policy says $said, wanted $want: $(oneline <<<"$out")"; return; }
  after=$(get "$kind" "$name"); now=$(record <<<"$after")
  [[ $want == keep ]] || before="${NAME[$who]} $(jq -r '.metadata.generation' <<<"$after")"
  if [[ $now == "$before" ]]; then ok "$what: $now"; else bad "$what: the object has '$now', wanted '$before'"; fi
}
# still <what> <kind> <name> <times> <command...>: nothing is written, however often.
still() {
  local what="$2: $1" kind=$2 name=$3 n=$4 before after out; shift 4
  before=$(version "$kind" "$name")
  for _ in $(seq 1 "$n"); do out=$("$@" 2>&1) || { bad "$what: didn't go through: $(oneline <<<"$out")"; return; }; done
  after=$(version "$kind" "$name")
  if [[ -n $before && $before == "$after" ]]; then ok "$what: $n times, no write"; else bad "$what: $n times, resourceVersion $before became $after"; fi
}
# dry <as> <kind> <name> <groups>: what the API server would store, or its answer.
dry() { object "$2" "$3" "$4" | as "$1" create --dry-run=server -o json -f - 2>&1; }

# The API server hides an error in the expressions (failurePolicy Ignore); its metrics count them.
errors() {
  kubectl --context="$ADMIN" get --raw /metrics >"$T/metrics" 2>/dev/null; grep -q '^apiserver_request_total' "$T/metrics" || { echo -1; return; }
  awk '/^apiserver_mutating_admission_policy_check_total\{/ && !/error_type="no_error"/ {s += $NF} END {printf "%d\n", s}' "$T/metrics"
}
no_errors() {
  local now; now=$(errors)
  [[ $now == "$BASE" && $now != -1 ]] || bad "evaluation errors: the API server counted $BASE before and $now now: $(grep '^apiserver_mutating_admission_policy_check_total' "$T/metrics" | grep -v no_error | oneline)"
  [[ $now == -1 ]] || BASE=$now
}

# ---------------------------------------------------------------- the chart

# render <mode> <record> [broken]: validating.yaml and mutating.yaml, the latter with the planted mistake.
render() {
  helm template authn "$T/chart" --namespace $NS --kube-version 1.36.0 --api-versions $API -f "$T/values.yaml" --set groups.writers.mode="$1" \
    --set groups.writers.recordLastRefused="$2" --show-only templates/group-writers.yaml >"$T/all.yaml" || die "helm template"
  awk -v RS='---\n' -v ORS='---\n' '/kind: ValidatingAdmission/' "$T/all.yaml" >"$T/validating.yaml"
  awk -v RS='---\n' -v ORS='---\n' '/kind: MutatingAdmission/' "$T/all.yaml" >"$T/mutating.yaml"
  [[ $2 == true ]] || return 0
  [[ $(grep -c '^kind: Mutating' "$T/mutating.yaml") == 4 ]] || die "expected two policies that record and two bindings in the rendered chart"
  if [[ -n $PLANT ]]; then
    plant "$PLANT" <"$T/mutating.yaml" >"$T/planted.yaml"
    ! cmp -s "$T/mutating.yaml" "$T/planted.yaml" || die "PLANT=$PLANT changes nothing: the chart's text is another now"
    mv "$T/planted.yaml" "$T/mutating.yaml"
  fi
  [[ ${3:-} == broken ]] || return 0
  # An expression that fits the types and fails when it runs: the API server refuses one that doesn't compile.
  sed 's/^      variables\.allowed ? variables\.stored :$/      object.spec.nosuchfield == 1 ? variables.stored :/' "$T/mutating.yaml" >"$T/broken.yaml"
  ! cmp -s "$T/mutating.yaml" "$T/broken.yaml" || die "no expression to break: the chart's text is another now"
  mv "$T/broken.yaml" "$T/mutating.yaml"
}
# By a ServiceAccount that has the rights of docs/rbac.md and no other.
apply() { OUT=$(as installer apply -f "$1" 2>&1) || die "the apiserver refuses what the chart renders: $(oneline <<<"$OUT")"; }
# until_dry <what> <pattern>: a new object of an account that isn't listed is answered like this, for both kinds.
until_dry() {
  local end=$((SECONDS + 90)) a b
  while ((SECONDS < end)); do
    a=$(dry other user probe '["x"]'); b=$(dry other mapping probe '["x"]')
    if grep -qE "$2" <<<"$a" && grep -qE "$2" <<<"$b"; then sleep 1; return 0; fi
    sleep 0.5
  done
  die "$1: not within 90s; the last answers: $(oneline <<<"$a") $(oneline <<<"$b")"
}
no_record() {
  kubectl --context="$ADMIN" delete mutatingadmissionpolicybindings,mutatingadmissionpolicies --all >/dev/null || die "deleting the policies that record"
  local end=$((SECONDS + 90)) a b
  while ((SECONDS < end)); do
    a=$(dry other user probe '["x"]'); b=$(dry other mapping probe '["x"]')
    if grep -q '"kind"' <<<"$a" && grep -q '"kind"' <<<"$b" && ! grep -q "$WRITER" <<<"$a$b"; then return; fi
    sleep 0.5
  done
  die "the policies still record 90s after they were deleted"
}

# ---------------------------------------------------------------- the sections

s_accepted() {
  section accepted "the API server takes what the chart renders, from an account with the documented rights"
  render report true; apply "$T/validating.yaml"; until_dry "the validating policies" "$SAYS"
  apply "$T/mutating.yaml"; until_dry "the policies that record" "\"$WRITER\": \"${NAME[other]}\""
  # Until the API server has read the schema of a new kind, a policy that changes objects is answered with an error.
  ok "both kinds are recorded, after $(($(errors) - BASE)) errors"; BASE=$(errors)
}

s_allowed() {
  section allowed "a write the list allows leaves no record"
  local k n
  for k in user mapping; do
    n=c-$k
    writes keep "a listed writer creates" chart "$k" "$n" do_create chart "$(object "$k" "$n" '["admins"]')"
    writes keep "a listed writer changes the groups" chart "$k" "$n" do_patch chart "$k" "$n" '{"spec":{"groups":["devs"]}}'
    writes keep "a label by an account that isn't listed" other "$k" "$n" do_patch other "$k" "$n" '{"metadata":{"labels":{"a":"b"}}}'
    writes keep "a display name by an account that isn't listed" other "$k" "$n" do_patch other "$k" "$n" '{"spec":{"displayName":"x"}}'
    generated "a generated name" "$k" c- none
    generated "a generated name with another beginning" "$k" d- "${NAME[chart]} 1"
  done
  writes keep "the status" other user c-user do_patch other user c-user '{"status":{"conditions":[]}}' --subresource=status
  writes keep "disabling" other user c-user do_patch other user c-user '{"spec":{"disabled":true}}'
}
# generated <what> <kind> <beginning> <record or none>: both policies agree about a name the API server makes up.
generated() {
  local what="$2: $1" out rec want=$4 said=none
  out=$(object "$2" x '["devs"]' | jq -c --arg b "$3" 'del(.metadata.name) | .metadata.generateName = $b' | as chart create -o json -f - 2>"$T/err") || { bad "$what: didn't go through: $(oneline <"$T/err")"; return; }
  rec=$(record <<<"$out"); [[ $rec != "$NONE" ]] || rec=none
  if grep -qE "$SAYS" "$T/err"; then said=$want; fi
  if [[ $rec == "$want" && $said == "$want" ]]; then ok "$what: $rec"; else bad "$what: '$rec', wanted '$want'; the validating policy: $(oneline <"$T/err")"; fi
}

s_refused() {
  section refused "a write the list doesn't allow is recorded, exactly when the validating policy says so"
  local k n
  NAME[$ADMIN]=$ADMIN_NAME
  for k in user mapping; do
    n=f-$k
    writes record "an account that isn't listed creates" other "$k" "$n" do_create other "$(object "$k" "$n" '["devs"]')"
    writes record "it changes the groups" other "$k" "$n" do_patch other "$k" "$n" '{"spec":{"groups":["devs","x"]}}'
    writes record "a listed writer, a name that isn't its own" chart "$k" "$n" do_patch chart "$k" "$n" '{"spec":{"groups":["admins"]}}'
    writes record "a group that isn't its own" chart "$k" "c-group-$k" do_create chart "$(object "$k" "c-group-$k" '["admins","x"]')"
    writes record "a group that isn't plain, the administrator" "$ADMIN" "$k" "p-$k" do_create "$ADMIN" "$(object "$k" "p-$k" '["d//a"]')"
    writes record "a protected group by a beginning only, the administrator" "$ADMIN" "$k" "q-$k" do_create "$ADMIN" "$(object "$k" "q-$k" '["admins/a"]')"
    writes keep "the administrator creates" "$ADMIN" "$k" "g-$k" do_create "$ADMIN" "$(object "$k" "g-$k" '["admins"]')"
    writes record "a group taken away" nogroups "$k" "g-$k" do_patch nogroups "$k" "g-$k" '{"spec":{"groups":[]}}'
  done
  writes record "enabling" other user c-user do_patch other user c-user '{"spec":{"disabled":false}}'
  writes record "another password" other user c-user do_patch other user c-user '{"spec":{"passwordRef":{"name":"q"}}}'
  writes record "another ServiceAccount" other mapping c-mapping do_patch other mapping c-mapping '{"spec":{"serviceAccountRef":{"name":"t"}}}'
  writes record "a right that isn't its own" nogroups mapping g-mapping do_patch nogroups mapping g-mapping '{"spec":{"sessionEnd":{"allowed":true}}}'
}

# without <kind> <name> [jq]: the stored object without the two annotations.
without() { get "$1" "$2" | jq -c --arg w "$WRITER" --arg g "$GENERATION" 'del(.metadata.annotations[$w], .metadata.annotations[$g], .metadata.managedFields, .metadata.resourceVersion) | '"${3:-.}"; }

s_kept() {
  section kept "later allowed writes leave the record"
  local k n
  for k in user mapping; do
    n=c-kept-$k
    writes keep "a listed writer applies" chart "$k" "$n" do_apply chart "$(object "$k" "$n" '["admins"]')"
    writes record "an account that isn't listed" other "$k" "$n" do_patch other "$k" "$n" '{"spec":{"groups":["devs"]}}'
    writes keep "a replace without the annotations" chart "$k" "$n" do_replace chart "$(without "$k" "$n" '.spec.groups=["admins"]')"
    writes keep "a replace without any annotation" chart "$k" "$n" do_replace chart "$(without "$k" "$n" 'del(.metadata.annotations) | .spec.groups=["devs"]')"
    writes keep "a server-side apply" chart "$k" "$n" do_apply chart "$(object "$k" "$n" '["admins"]')"
    writes keep "a merge patch" chart "$k" "$n" do_patch chart "$k" "$n" '{"spec":{"groups":["devs"]}}'
    writes keep "a merge patch that empties the annotations" chart "$k" "$n" do_patch chart "$k" "$n" '{"metadata":{"annotations":null}}'
    writes keep "the administrator" "$ADMIN" "$k" "$n" do_patch "$ADMIN" "$k" "$n" '{"spec":{"groups":["admins"]}}'
  done
}

# mayTakeAway: the owner of an object writes it after an account that is not listed.
s_repair() {
  section repair "the owner of an object may take away what it may not give, and leaves no record"
  local k n
  for k in user mapping; do
    n=r-repair-$k
    writes keep "the owner applies" chart "$k" "$n" do_apply chart "$(object "$k" "$n" '["admins"]')"
    writes record "an account that isn't listed adds a group" other "$k" "$n" do_patch other "$k" "$n" '{"spec":{"groups":["admins","x"]}}'
    writes keep "the owner takes it away" chart "$k" "$n" do_apply chart "$(object "$k" "$n" '["admins"]')"
    writes record "an account that isn't listed takes the owner's group away" other "$k" "$n" do_patch other "$k" "$n" '{"spec":{"groups":[]}}'
    writes keep "the owner puts it back" chart "$k" "$n" do_apply chart "$(object "$k" "$n" '["admins"]')"
    writes record "the owner gives a group that isn't its own" chart "$k" "$n" do_patch chart "$k" "$n" '{"spec":{"groups":["admins","x"]}}'
    n=c-repair-$k
    writes keep "a writer without mayTakeAway applies" chart "$k" "$n" do_apply chart "$(object "$k" "$n" '["admins"]')"
    writes record "an account that isn't listed adds a group to that one" other "$k" "$n" do_patch other "$k" "$n" '{"spec":{"groups":["admins","x"]}}'
    writes record "the writer without mayTakeAway takes it away" chart "$k" "$n" do_apply chart "$(object "$k" "$n" '["admins"]')"
  done
  n="r-repair-mapping"
  writes keep "the owner, its groups again" chart mapping "$n" do_apply chart "$(object mapping "$n" '["admins"]')"
  writes record "an account that isn't listed adds a right" other mapping "$n" do_patch other mapping "$n" '{"spec":{"sessionEnd":{"allowed":true}}}'
  writes keep "the owner takes the right away" chart mapping "$n" do_patch chart mapping "$n" '{"spec":{"sessionEnd":null}}'
}

s_own() {
  section own "no writer sets, changes or removes the record"
  local k n f; f=$(forged)
  for k in user mapping; do
    n=c-own-$k
    writes keep "a listed writer creates one with both annotations" chart "$k" "$n" do_create chart "$(object "$k" "$n" '["admins"]' "$f")"
    if [[ $(get "$k" "$n" | jq '.metadata | has("annotations")') == false ]]; then ok "$k: no empty annotations are left"; else bad "$k: empty annotations are left"; fi
    writes keep "both annotations and one of its own" chart "$k" "$n" do_patch chart "$k" "$n" "$(jq -nc --argjson a "$f" '{metadata:{annotations:($a + {own:"1"})}}')"
    if [[ $(get "$k" "$n" | jq -c '.metadata.annotations') == '{"own":"1"}' ]]; then ok "$k: its own annotation stays"; else bad "$k: its own annotation is gone"; fi
    writes keep "an empty value" chart "$k" "$n" do_patch chart "$k" "$n" "{\"metadata\":{\"annotations\":{\"$WRITER\":\"\"}}}"
    writes record "an account that isn't listed, with another name" other "$k" "$n" do_patch other "$k" "$n" "$(jq -nc --argjson a "$f" '{metadata:{annotations:$a},spec:{groups:["devs"]}}')"
    for u in chart other "$ADMIN"; do
      writes keep "another value, $u" "$u" "$k" "$n" do_patch "$u" "$k" "$n" "$(jq -nc --argjson a "$f" '{metadata:{annotations:$a}}')"
      writes keep "one of the two removed, $u" "$u" "$k" "$n" do_patch "$u" "$k" "$n" "{\"metadata\":{\"annotations\":{\"$WRITER\":null}}}"
    done
    # The applier now owns the two fields; the next apply without them would remove them.
    writes keep "a server-side apply with both" chart "$k" "$n" do_apply chart "$(object "$k" "$n" '["admins"]' "$f")"
    writes keep "a server-side apply without them again" chart "$k" "$n" do_apply chart "$(object "$k" "$n" '["admins"]')"
  done
}

s_idle() {
  section idle "an object nobody changes isn't written"
  local k n o r f; f=$(forged)
  for k in user mapping; do
    n=c-idle-$k; o=$(object "$k" "$n" '["admins"]')
    writes keep "a listed writer applies" chart "$k" "$n" do_apply chart "$o"
    still "the same apply, no record" "$k" "$n" 5 do_apply chart "$o"
    writes record "an account that isn't listed" other "$k" "$n" do_patch other "$k" "$n" '{"spec":{"groups":["devs"]}}'
    r=$(recorded "$k" "$n")
    writes keep "a listed writer applies again" chart "$k" "$n" do_apply chart "$o"
    still "the same apply" "$k" "$n" 10 do_apply chart "$o"
    still "a controller sees no difference" "$k" "$n" 1 no_difference chart "$o"
    # The first of each kind changes who owns which field, the next ones nothing.
    do_apply chart "$(object "$k" "$n" '["admins"]' "$f")" >/dev/null 2>&1
    still "the same apply with both annotations" "$k" "$n" 5 do_apply chart "$(object "$k" "$n" '["admins"]' "$f")"
    do_apply other "$o" >/dev/null 2>&1
    still "the same apply by an account that isn't listed" "$k" "$n" 5 do_apply other "$o"
    do_replace chart "$(without "$k" "$n")" >/dev/null 2>&1
    still "a replace without the annotations" "$k" "$n" 5 do_replace chart "$(without "$k" "$n")"
    if [[ $(recorded "$k" "$n") == "$r" ]]; then ok "$k: the record after all that: $r"; else bad "$k: the record after all that: '$(recorded "$k" "$n")', wanted '$r'"; fi
  done
}
no_difference() { KUBECTL_EXTERNAL_DIFF="diff -u" as "$1" diff --server-side --force-conflicts --field-manager=controller -f - <<<"$2"; }

s_helm() {
  section helm "a chart with a User and a mapping, installed by a listed writer"
  local k r rev=0
  upgrade() { helm --kube-context chart -n "$NS" upgrade --install objects "$T/objects" --set "groups={$1}"; }
  writes keep "helm install" chart user c-helm-user upgrade admins
  writes keep "helm install" chart mapping c-helm-mapping true
  for k in user mapping; do
    writes record "an account that isn't listed" other "$k" c-helm-"$k" do_patch other "$k" c-helm-"$k" '{"spec":{"displayName":"y","groups":["x"]}}'
  done
  # The administrator puts the group back: the writer of the chart may give admins and devs only, and take no other away.
  for k in user mapping; do do_patch "$ADMIN" "$k" c-helm-"$k" '{"spec":{"groups":["admins"]}}' >/dev/null 2>&1; done
  r=$(recorded mapping c-helm-mapping)
  writes keep "helm upgrade with another group" chart user c-helm-user upgrade devs
  if [[ $(recorded mapping c-helm-mapping) == "$r" && $r != "$NONE" ]]; then ok "mapping: helm upgrade with another group: $r"; else bad "mapping: helm upgrade with another group: '$(recorded mapping c-helm-mapping)', wanted '$r'"; fi
  for k in user mapping; do
    [[ $(get "$k" c-helm-"$k" | jq -c .spec.groups) == '["devs"]' ]] || bad "$k: helm upgrade didn't change the group"
    still "the same helm upgrade" "$k" c-helm-"$k" 3 upgrade devs
  done
  rev=$(helm --kube-context chart -n "$NS" list -o json | jq -r '.[] | select(.name == "objects") | .revision')
  if [[ $rev == 8 ]]; then ok "helm ran 8 times"; else bad "helm is at revision '$rev', wanted 8"; fi
}

s_again() {
  section again "another policy that changes the record after this one, or before it"
  local i r now
  writes keep "a listed writer creates" chart user c-again do_create chart "$(object user c-again '["admins"]')"
  writes record "an account that isn't listed" other user c-again do_patch other user c-again '{"spec":{"groups":["devs"]}}'
  r=$(recorded user c-again)
  jq -nc --arg w '/metadata/annotations/authn.krateo.io~1last-refused-writer' '{apiVersion:"admissionregistration.k8s.io/v1",kind:"MutatingAdmissionPolicy",metadata:{name:"again"},spec:{
      failurePolicy:"Fail",reinvocationPolicy:"Never",matchConstraints:{resourceRules:[{apiGroups:["basic.authn.krateo.io"],apiVersions:["v1alpha1"],operations:["UPDATE"],resources:["users"]}]},
      matchConditions:[{name:"this",expression:"object.metadata.name == \"c-again\""}],
      mutations:[{patchType:"JSONPatch",jsonPatch:{expression:"[JSONPatch{op: \"add\", path: \"\($w)\", value: \"again\"}, JSONPatch{op: \"add\", path: \"/spec/displayName\", value: \"again\"}]"}}]}},
    {apiVersion:"admissionregistration.k8s.io/v1",kind:"MutatingAdmissionPolicyBinding",metadata:{name:"again"},spec:{policyName:"again"}}' |
    kubectl --context="$ADMIN" create -f - >/dev/null || { bad "the other policy"; return; }
  for i in $(seq 1 60); do
    do_patch chart user c-again "{\"metadata\":{\"labels\":{\"n\":\"w$i\"}}}" >/dev/null 2>&1
    [[ $(get user c-again | jq -r .spec.displayName) != again ]] || break; sleep 0.5
  done
  [[ $(get user c-again | jq -r .spec.displayName) == again ]] || bad "the other policy never took effect"
  # The order of two policies isn't defined and changes when the API server reads them again: ten times is enough for both.
  for i in $(seq 1 10); do
    kubectl --context="$ADMIN" annotate --overwrite mutatingadmissionpolicy again "round=$i" >/dev/null; sleep 1.5
    do_patch chart user c-again "{\"metadata\":{\"labels\":{\"n\":\"$i\"}}}" >/dev/null 2>&1 || bad "round $i: didn't go through"
    now=$(recorded user c-again)
    if [[ $now == "$r" ]]; then ok "round $i: $now"; else bad "round $i: '$now', wanted '$r'"; fi
    ! planted_failed || break
  done
  kubectl --context="$ADMIN" delete mutatingadmissionpolicybinding/again mutatingadmissionpolicy/again >/dev/null || bad "deleting the other policy"
}

s_long() {
  section long "a username of 600 characters"
  local out
  out=$(object user c-long '[]' | as "$ADMIN" create --as="$LONG" -f - 2>&1) || bad "the write didn't go through: $(oneline <<<"$out")"
  out=$(recorded user c-long)
  if [[ $out == "${LONG:0:509}... 1" ]]; then ok "512 characters are recorded"; else bad "${#out} characters are recorded: $(oneline <<<"$out")"; fi
}

s_elsewhere() {
  section elsewhere "a namespace authn doesn't read"
  local o; o=$(object user c-else '["x"]' "$(forged)" | jq -c '.metadata.namespace="elsewhere"' | kubectl --context=other -n elsewhere create -o json -f - 2>&1)
  if [[ $(record <<<"$o" 2>/dev/null) == "somebody 99" ]]; then ok "nothing is changed there"; else bad "$(oneline <<<"$o")"; fi
}

s_refuse() {
  section refuse "with mode refuse nothing new is recorded, and what is recorded stays"
  local k n before out
  render refuse true; apply "$T/validating.yaml"; apply "$T/mutating.yaml"; until_dry "the validating policies refuse" "denied request: ($SAYS)"
  for k in user mapping; do
    n=c-kept-$k; before=$(get "$k" "$n")
    if out=$(do_patch other "$k" "$n" '{"spec":{"groups":["x"]}}' 2>&1); then bad "$k: an account that isn't listed isn't refused"
    elif ! grep -qE "$SAYS" <<<"$out"; then bad "$k: refused for another reason: $(oneline <<<"$out")"
    elif [[ $(get "$k" "$n") == "$before" ]]; then ok "$k: refused, and the object is as it was"; else bad "$k: refused, and the object is another"; fi
    writes keep "a listed writer" chart "$k" "$n" do_replace chart "$(without "$k" "$n" '.spec.groups=["devs"]')"
    writes keep "another value" chart "$k" "$n" do_patch chart "$k" "$n" "$(jq -nc --argjson a "$(forged)" '{metadata:{annotations:$a}}')"
  done
}

s_off() {
  section off "the setting off again: the record stays until somebody removes it"
  local k n
  render report false; [[ ! -s $T/mutating.yaml || $(grep -c Mutating "$T/mutating.yaml") == 0 ]] || bad "the chart still renders a policy that records"
  apply "$T/validating.yaml"; until_dry "the validating policies only warn" "Warning: .*($SAYS)"; no_record
  for k in user mapping; do
    n=c-kept-$k
    writes keep "a write" chart "$k" "$n" do_patch chart "$k" "$n" '{"spec":{"groups":["admins"]}}'
    as "$ADMIN" annotate "$(resource "$k")" "$n" "$WRITER-" "$GENERATION-" >/dev/null || bad "$k: the administrator can't remove it"
    if [[ $(recorded "$k" "$n") == "$NONE" ]]; then ok "$k: the administrator removes it"; else bad "$k: the record can't be removed"; fi
  done
}

s_broken() {
  section broken "an expression that fails: writes go on, and the validating policy decides as before"
  local k n out before end=$((SECONDS + 90))
  before=$(errors)
  render report true broken; apply "$T/mutating.yaml"
  while ((SECONDS < end)); do
    out=$(dry other user probe '["x"]'; dry other mapping probe '["x"]')
    [[ $(grep '^apiserver_mutating_admission_policy_check_total' "$T/metrics" | grep -v no_error | grep -c -e users-writers-record -e mappings-writers-record) != 2 || $(errors) == "$before" ]] || break
    errors >/dev/null; sleep 0.5
  done
  if (($(errors) > before)); then ok "the API server counts the errors"; else bad "the expression doesn't fail, so this section shows nothing"; fi
  for k in user mapping; do
    n=c-broken-$k
    writes keep "a listed writer creates" chart "$k" "$n" do_create chart "$(object "$k" "$n" '["admins"]')"
    if out=$(do_patch other "$k" "$n" '{"spec":{"groups":["x"]}}' 2>&1) && grep -qE "$SAYS" <<<"$out"; then ok "$k: an account that isn't listed: a warning, and it goes through"; else bad "$k: an account that isn't listed: $(oneline <<<"$out")"; fi
    [[ $(recorded "$k" "$n") == "$NONE" ]] || bad "$k: recorded all the same"
  done
  # A planted mistake that refuses these writes would never let the wait below end.
  ! planted_failed || return 0
  render refuse true broken; apply "$T/validating.yaml"; until_dry "the validating policies refuse" "denied request: ($SAYS)"
  for k in user mapping; do writes keep "mode refuse: a listed writer" chart "$k" "c-broken2-$k" do_create chart "$(object "$k" "c-broken2-$k" '["admins"]')"; done
  ok "mode refuse: an account that isn't listed is refused by the validating policy"
  BASE=$(errors)
}

# run: all sections. With a planted mistake it ends after the first section with a failure.
run() {
  local s
  FAILED=0; FIRST=; BASE=$(errors)
  for s in s_accepted s_allowed s_refused s_kept s_repair s_own s_idle s_helm s_again s_long s_elsewhere s_refuse s_off s_broken; do
    $s; no_errors
    ! planted_failed || return 1
  done
  return $FAILED
}
# reset: the cluster as before a run.
reset() {
  render report false; apply "$T/validating.yaml"; until_dry "the validating policies only warn" "Warning: .*($SAYS)"
  no_record
  kubectl --context="$ADMIN" delete validatingadmissionpolicybindings,validatingadmissionpolicies --all >/dev/null || die "deleting the validating policies"
  helm --kube-context "$ADMIN" -n $NS uninstall objects >/dev/null 2>&1
  kubectl --context="$ADMIN" delete $USERS,$MAPPINGS --all -A >/dev/null || die "deleting the objects of the run before"
}

# ---------------------------------------------------------------- the cluster

kind create cluster --image "$IMAGE" --name $CLUSTER --kubeconfig "$KUBECONFIG" --wait 180s >"$T/kind.log" 2>&1 || { tail -5 "$T/kind.log" >&2; die "kind create cluster"; }
kubectl version -o json | jq -r '"apiserver \(.serverVersion.gitVersion), kubectl \(.clientVersion.gitVersion)"'
kubectl get --raw /apis/admissionregistration.k8s.io/v1 | jq -e '[.resources[].name] | index("mutatingadmissionpolicies") and index("mutatingadmissionpolicybindings")' >/dev/null ||
  die "this API server doesn't serve MutatingAdmissionPolicy as admissionregistration.k8s.io/v1"
cp -R "$ROOT/helm/authn" "$T/chart" && sed -i 's/CHART_VERSION/0.0.0/; s/APP_VERSION/0.0.0/' "$T/chart/Chart.yaml"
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

LONG=$(printf 'long%.0s' $(seq 1 150))
kubectl create -f - >/dev/null <<Y || die "the rights"
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: writer}
rules:
- {apiGroups: [basic.authn.krateo.io], resources: [users, users/status], verbs: [get, create, update, patch]}
- {apiGroups: [serviceaccount.authn.krateo.io], resources: [serviceaccounts, serviceaccounts/status], verbs: [get, create, update, patch]}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: installer}
rules:
- apiGroups: [admissionregistration.k8s.io]
  resources: [validatingadmissionpolicies, validatingadmissionpolicybindings, mutatingadmissionpolicies, mutatingadmissionpolicybindings]
  verbs: [get, create, update, patch, delete]
Y
for a in "charts-v1-2-3 chart writer" "nogroups-v1 nogroups writer" "other other writer" "installer installer installer"; do
  read -r sa ctx role <<<"$a"
  kubectl -n $NS create serviceaccount "$sa" >/dev/null || die "the ServiceAccount $sa"
  kubectl create clusterrolebinding "$ctx" --clusterrole="$role" --serviceaccount="$NS:$sa" >/dev/null || die "the binding of $sa"
  kubectl config set-credentials "$ctx" --token="$(kubectl -n $NS create token "$sa" --duration=12h)" >/dev/null || die "the token of $sa"
  kubectl config set-context "$ctx" --cluster=$ADMIN --user="$ctx" --namespace=$NS >/dev/null || die "the kubeconfig, $sa"
  [[ $(kubectl --context="$ctx" auth whoami -o jsonpath='{.status.userInfo.username}') == "system:serviceaccount:$NS:$sa" ]] || die "the API server doesn't know $sa by its token"
done
kubectl create clusterrolebinding long --clusterrole=writer --user="$LONG" >/dev/null || die "the binding of the long name"
# Helm keeps its releases in Secrets.
kubectl -n $NS create role helm --verb=get,list,create,update,delete --resource=secrets >/dev/null || die "helm's rights"
kubectl -n $NS create rolebinding helm --role=helm --serviceaccount=$NS:charts-v1-2-3 >/dev/null || die "helm's rights"
ADMIN_NAME=$(kubectl --context=$ADMIN auth whoami -o jsonpath='{.status.userInfo.username}'); [[ -n $ADMIN_NAME ]] || die "the administrator's name"

cat >"$T/values.yaml" <<Y
groups:
  writers:
    protected: [/admins]
    allowed:
      - {name: administrators, userGroups: ["kubeadm:cluster-admins"], names: ["*"], groups: [admins, x], groupPrefixes: [a, d], mappingRights: [delegation, sessionEnd]}
      - {name: a-chart, userPrefixes: ["system:serviceaccount:$NS:charts-v"], names: ["c-*"], groups: [admins, devs]}
      - {name: an-owner, userPrefixes: ["system:serviceaccount:$NS:charts-v"], names: ["r-*"], groups: [admins, devs], mayTakeAway: true}
      - {name: a-chart-without-groups, userPrefixes: ["system:serviceaccount:$NS:nogroups-v"], names: ["g-*"], mappingRights: [usernameCheck]}
Y
mkdir -p "$T/objects/templates"
printf 'apiVersion: v2\nname: objects\nversion: 0.0.1\n' >"$T/objects/Chart.yaml"
printf 'groups: []\n' >"$T/objects/values.yaml"
cat >"$T/objects/templates/objects.yaml" <<'Y'
apiVersion: basic.authn.krateo.io/v1alpha1
kind: User
metadata: {name: c-helm-user}
spec:
  displayName: x
  avatarURL: ""
  groups: {{ toJson .Values.groups }}
  passwordRef: {namespace: {{ .Release.Namespace }}, name: p, key: password}
---
apiVersion: serviceaccount.authn.krateo.io/v1alpha1
kind: ServiceAccount
metadata: {name: c-helm-mapping}
spec:
  displayName: x
  groups: {{ toJson .Values.groups }}
  serviceAccountRef: {namespace: {{ .Release.Namespace }}, name: s}
Y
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
  printf '\n%sLAST REFUSED: caught %d of %d, %d by the expected check, in %ds\n' "$REPORT" $CAUGHT ${#PLANTS[@]} $RIGHT $SECONDS
  [[ $CAUGHT == "${#PLANTS[@]}" && $RIGHT == "${#PLANTS[@]}" ]]; exit
fi

run; RC=$?
echo
[[ $RC == 0 ]] || echo "the first check that failed: $FIRST"
if [[ -n $PLANT ]]; then
  if [[ $RC == 0 ]]; then echo "LAST REFUSED: PASS, so the planted mistake $PLANT was NOT caught"; else echo "LAST REFUSED: FAIL, as it must with $PLANT planted (expected: $(expected "$PLANT"))"; fi
elif [[ $RC == 0 ]]; then echo "LAST REFUSED: PASS in ${SECONDS}s"
else echo "LAST REFUSED: FAIL"; fi
exit $RC
