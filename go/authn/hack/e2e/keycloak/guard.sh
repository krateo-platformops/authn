#!/usr/bin/env bash
# "cond && pass || fail" is used on purpose: pass always returns 0.
# shellcheck disable=SC2015
# The name guard e2e against a real Keycloak and a real apiserver: authn
# issues a username only to the identity it was issued to, and an identity
# source can't take a name the cluster already grants rights to.
#
# Scenarios (each with its own Keycloak user, created by realm.sh):
#   g0  the user stepup.sh signed in has a claim ["oidc", <iss>, <sub>]
#   g1  a name a ClusterRoleBinding names as a User -> 403 UsernameUnavailable, no Secret
#   g2  the binding removed -> 200, and the claim names that Keycloak user
#   g3  the Keycloak user deleted and re-created (new sub, same name) -> 403, claim unchanged
#   g4  a user in Keycloak group system:nodes -> 403 SystemGroupNotAllowed, no Secret
#   g5  a reserved name (kube-guard-e2e) -> 403 UsernameUnavailable, no Secret
#   r0-r9 a name reserved for one identity before its first sign-in (authn#261), through the real
#       POST /usernames/reserve of a mapped ServiceAccount: the account, the reservation, the
#       rights (a RoleBinding), the first sign-in admitted; another identity refused; a bound name
#       can't be reserved, and an administrator's hand-made Secret with a spaced claim admits the
#       right person; a reservation is released before its use and never after. With exact
#       naming on (it is turned on for these scenarios, see EXACT_TOGGLE)
#   log each of g1, g3 and g5 adds a "username refused" log line with its reason (bound,
#       claimed, reserved), and no such line contains a test username (authn#139: no
#       log line carries an identity)
#
# Env: as stepup.sh (AUTHN_URL, TEST_PASSWORD, TOTP_SEED, KC_CURL_ARGS, OIDC_NAME),
# plus realm.sh's admin env (KC_URL, KC_ADMIN_USER, KC_ADMIN_PASSWORD, REALM), and
# kubectl access to AUTHN_NAMESPACE (Secrets, pod logs) and to create and delete
# one ClusterRoleBinding (guard-e2e-bound), plus the namespace guard-reserve-e2e, its Role,
# RoleBindings and ServiceAccount, a ServiceAccount mapping (guard-reserver) for it and a port-forward
# to authn's internal listener (the Service authn-internal). The r scenarios need exactUsernames.enabled=true: unless authn already runs with it,
# EXACT_TOGGLE (a command taking "true" or "false", cluster.sh writes it) turns it on for them and
# back off after; without either, they fail.
set -uo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
: "${AUTHN_URL:?}" "${TEST_PASSWORD:?}" "${TOTP_SEED:?}" "${KC_URL:?}" "${REALM:?}"
OIDC_NAME=${OIDC_NAME:-keycloak}
TEST_USER=${TEST_USER:-alice}
AUTHN_NAMESPACE=${AUTHN_NAMESPACE:-krateo-system}
W=${WORKDIR:-$(mktemp -d)}
mkdir -p "$W"
# shellcheck disable=SC2034 # read by lib.sh (kc)
read -ra CURL_X <<<"${KC_CURL_ARGS:-}"
FAILS=()
# shellcheck source-path=SCRIPTDIR source=lib.sh
source "$HERE/lib.sh"

claim() { kubectl -n "$AUTHN_NAMESPACE" get secret "$1-clientconfig" --ignore-not-found -o jsonpath='{.metadata.annotations.authn\.krateo\.io/claim}'; }
# No authn log line carries an identity (authn#139), so the refusals are told
# apart by their reason, as authn's source words it (the guard's "refuse" calls).
R_BOUND="the username is already granted rights by a RoleBinding or ClusterRoleBinding"
R_CLAIMED="the username is claimed by another identity"
R_RESERVED="the username is reserved"
refused_lines() { kubectl -n "$AUTHN_NAMESPACE" logs deploy/authn --tail=-1 | jq -Rc 'fromjson? | select(.message=="username refused")'; }
# refused_n <reason>: how many "username refused" lines carry exactly that reason so far.
refused_n() { refused_lines | jq -r --arg r "$1" 'select(.reason==$r) | .reason' | wc -l | tr -d ' '; }
# refused_since <reason> <count before>: a line with that reason appeared since the count.
refused_since() { local n; n=$(refused_n "$1"); (( n > $2 )); }
has_secret() { [[ -n "$(kubectl -n "$AUTHN_NAMESPACE" get secret "$1-clientconfig" --ignore-not-found -o name)" ]]; }
kc_user_id() { # the Keycloak id of user $1, which Keycloak issues as sub
  local tok
  tok=$(kc -s -X POST "$KC_URL/realms/${KC_ADMIN_REALM:-master}/protocol/openid-connect/token" \
    -d grant_type=password -d client_id=admin-cli -d "username=${KC_ADMIN_USER:-admin}" --data-urlencode "password=$KC_ADMIN_PASSWORD" | jq -r .access_token)
  kc -s -H "Authorization: Bearer $tok" "$KC_URL/admin/realms/$REALM/users?username=$1&exact=true" | jq -r '.[0].id // empty'
}
# signin <user> <response file>: a fresh browser session for user, through
# authCodeURL, then /oidc/login. Sets C to the HTTP code. It runs in this shell,
# not a subshell, so next_otp never reuses a TOTP window (Keycloak refuses that).
signin() {
  rm -f "$W/j-$1"
  local saved=$TEST_USER; TEST_USER=$1
  if authorize "$W/j-$1" "$(login_url "$OIDC_NAME")" >"$W/authorize-$1.log"; then
    C=$(login "$OIDC_NAME" "$CODE" "$2")
  else
    C=authorize-failed; cat "$W/authorize-$1.log"
  fi
  TEST_USER=$saved
}
new_user() { TEST_USER=$1 TEST_GROUP=${2:-devs} "$HERE/realm.sh" >/dev/null || fail "realm.sh $1"; }

EXT=$(strategy "$OIDC_NAME")
# shellcheck disable=SC2034 # read by lib.sh (authorize)
REDIRECT_URI=$(jq -r '.redirectURL' <<<"$EXT")
ISS=$(kc -s "$KC_URL/realms/$REALM/.well-known/openid-configuration" | jq -r .issuer)

step "g0. $TEST_USER's claim"
want=$(jq -nc --arg i "$ISS" --arg s "$(kc_user_id "$TEST_USER")" '["oidc",$i,$s]')
[[ "$(claim "$TEST_USER")" == "$want" ]] && pass "g0: claim $want" || fail "g0: claim '$(claim "$TEST_USER")', want $want"

U=guard-bound
step "g1. $U is a User subject of a ClusterRoleBinding"
kubectl delete clusterrolebinding guard-e2e-bound --ignore-not-found >/dev/null
kubectl create clusterrolebinding guard-e2e-bound --clusterrole=view --user="$U" >/dev/null || fail "g1: create the binding"
new_user "$U"
N_BOUND=$(refused_n "$R_BOUND")
signin "$U" "$W/r-g1.json"
[[ "$C" == 403 && "$(reason "$W/r-g1.json")" == UsernameUnavailable ]] && pass "g1: 403 UsernameUnavailable" || fail "g1: $C $(cat "$W/r-g1.json")"
refused_since "$R_BOUND" "$N_BOUND" && pass "g1: authn logged 'username refused': $R_BOUND" || fail "g1: no new 'username refused' line with reason '$R_BOUND'"
has_secret "$U" && fail "g1: a Secret was written" || pass "g1: no Secret"

step "g2. the binding removed"
kubectl delete clusterrolebinding guard-e2e-bound >/dev/null
signin "$U" "$W/r-g2.json"
[[ "$C" == 200 ]] && pass "g2: 200" || fail "g2: $C $(cat "$W/r-g2.json")"
CLAIM_G2=$(jq -nc --arg i "$ISS" --arg s "$(kc_user_id "$U")" '["oidc",$i,$s]')
[[ "$(claim "$U")" == "$CLAIM_G2" ]] && pass "g2: claim $CLAIM_G2" || fail "g2: claim '$(claim "$U")', want $CLAIM_G2"

step "g3. $U deleted and re-created in Keycloak: same name, new sub"
new_user "$U"
[[ "$(kc_user_id "$U")" != "$(jq -r '.[2]' <<<"$CLAIM_G2")" ]] && pass "g3: Keycloak gave $U a new id" || fail "g3: same Keycloak id"
N_CLAIMED=$(refused_n "$R_CLAIMED")
signin "$U" "$W/r-g3.json"
[[ "$C" == 403 && "$(reason "$W/r-g3.json")" == UsernameUnavailable ]] && pass "g3: 403 UsernameUnavailable" || fail "g3: $C $(cat "$W/r-g3.json")"
refused_since "$R_CLAIMED" "$N_CLAIMED" && pass "g3: authn logged 'username refused': $R_CLAIMED" || fail "g3: no new 'username refused' line with reason '$R_CLAIMED'"
[[ "$(claim "$U")" == "$CLAIM_G2" ]] && pass "g3: claim unchanged" || fail "g3: claim now '$(claim "$U")'"

U4=guard-sys
step "g4. $U4 is in the Keycloak group system:nodes"
new_user "$U4" "system:nodes"
signin "$U4" "$W/r-g4.json"
[[ "$C" == 403 && "$(reason "$W/r-g4.json")" == SystemGroupNotAllowed ]] && pass "g4: 403 SystemGroupNotAllowed" || fail "g4: $C $(cat "$W/r-g4.json")"
has_secret "$U4" && fail "g4: a Secret was written" || pass "g4: no Secret"

U5=kube-guard-e2e
step "g5. $U5 is reserved"
new_user "$U5"
N_RESERVED=$(refused_n "$R_RESERVED")
signin "$U5" "$W/r-g5.json"
[[ "$C" == 403 && "$(reason "$W/r-g5.json")" == UsernameUnavailable ]] && pass "g5: 403 UsernameUnavailable" || fail "g5: $C $(cat "$W/r-g5.json")"
refused_since "$R_RESERVED" "$N_RESERVED" && pass "g5: authn logged 'username refused': $R_RESERVED" || fail "g5: no new 'username refused' line with reason '$R_RESERVED'"
has_secret "$U5" && fail "g5: a Secret was written" || pass "g5: no Secret"

step "log: authn says why"
REFUSED=$(refused_lines)
echo "$REFUSED" | jq -c '{refusal, reason}' | sort | uniq -c
[[ -n "$REFUSED" ]] || fail "log: no 'username refused' line at all"
# authn#139: no log line carries an identity, so no refusal line names a test user.
for u in "$U" "$U5"; do
  grep -qF "$u" <<<"$REFUSED" && fail "log: a 'username refused' line contains $u" || pass "log: no 'username refused' line contains $u"
done

# ---------------------------------------------------------------------------
# r. A name reserved for one identity before its first sign-in (authn#261).
exact_state() { kubectl -n "$AUTHN_NAMESPACE" get configmap authn -o jsonpath='{.data.AUTHN_EXACT_USERNAMES}'; }
wait_authn() { for _ in $(seq 1 90); do curl -sf -o /dev/null "$AUTHN_URL/strategies" && return 0; sleep 2; done; return 1; }
EXACT_WAS=$(exact_state)
if [[ "$EXACT_WAS" != true ]]; then
  step "r0. exact naming on for the reservation scenarios (was: ${EXACT_WAS:-unset})"
  if [[ -n "${EXACT_TOGGLE:-}" ]] && "$EXACT_TOGGLE" true >"$W/exact-on.log" 2>&1 && wait_authn && [[ "$(exact_state)" == true ]]; then
    pass "r0: exactUsernames.enabled=true, authn is back"
  else
    tail -5 "$W/exact-on.log" 2>/dev/null; fail "r0: exact naming can't be turned on (EXACT_TOGGLE='${EXACT_TOGGLE:-}')"
  fi
fi
if [[ "$(exact_state)" == true ]]; then
  R=reserve-me
  R2=reserve-spaced
  R3=reserve-release
  RNS=guard-reserve-e2e
  as_secret() { # as_secret <user> <kubectl args>: kubectl as that person, with the certificate authn issued
    local d=$W/as-$1; mkdir -p "$d"; local u=$1; shift
    kubectl -n "$AUTHN_NAMESPACE" get secret "$u-clientconfig" -o jsonpath='{.data.client-certificate-data}' | base64 -d | base64 -d > "$d/crt"
    kubectl -n "$AUTHN_NAMESPACE" get secret "$u-clientconfig" -o jsonpath='{.data.client-key-data}' | base64 -d | base64 -d > "$d/key"
    kubectl config view --raw --minify -o jsonpath='{.clusters[0].cluster.certificate-authority-data}' | base64 -d > "$d/ca"
    kubectl --server "$(kubectl config view --minify -o jsonpath='{.clusters[0].cluster.server}')" --certificate-authority "$d/ca" \
      --client-certificate "$d/crt" --client-key "$d/key" "$@"
  }
  can_read() { as_secret "$1" auth can-i get configmaps -n "$2" 2>/dev/null; }
  eventually_can() { local got=""; for _ in $(seq 1 30); do got=$(can_read "$1" "$2"); [[ "$got" == "$3" ]] && return 0; sleep 1; done; echo "  $1 in $2: $got, want $3"; return 1; }
  rv() { kubectl -n "$AUTHN_NAMESPACE" get secret "$1-clientconfig" -o jsonpath='{.metadata.resourceVersion}'; }
  # by_hand <user> <claim>: the Secret an administrator creates before the first sign-in, by hand.
  by_hand() {
    jq -nc --arg n "$1-clientconfig" --arg u "$1" --arg c "$2" \
      '{apiVersion:"v1",kind:"Secret",type:"Opaque",metadata:{name:$n,annotations:{"authn.krateo.io/username":$u,"authn.krateo.io/claim":$c}}}' \
      | kubectl -n "$AUTHN_NAMESPACE" create -f - >/dev/null
  }
  # The caller: a ServiceAccount that opted in (spec.usernameReserve), reaching authn's internal
  # listener through a port-forward, with a token for audience authn.
  IPID=""
  trap '[[ -n "$IPID" ]] && kill "$IPID" 2>/dev/null' EXIT
  ipf() {
    local log=$W/pf-internal.log; : > "$log"
    kubectl -n "$AUTHN_NAMESPACE" port-forward --address 127.0.0.1 svc/authn-internal :8090 >"$log" 2>&1 &
    IPID=$!
    for _ in $(seq 1 40); do IPORT=$(sed -nE 's/.*127\.0\.0\.1:([0-9]+).*/\1/p' "$log" | head -1); [[ -n "$IPORT" ]] && return 0; sleep 0.5; done
    cat "$log"; return 1
  }
  # internal <reserve|release|check> <user> <sub> [<response file>] [<strategy>]: POST as the mapped
  # ServiceAccount; sets C to the HTTP code and leaves the answer in the file.
  internal() {
    local out=${4:-$W/internal.json} tok
    tok=$(kubectl -n "$RNS" create token reserver --audience authn --duration 10m) || { C=no-token; return; }
    C=$(curl -s -o "$out" -w '%{http_code}' -X POST -H "Authorization: Bearer $tok" -H 'Content-Type: application/json' \
      "http://127.0.0.1:$IPORT/usernames/$1" \
      -d "$(jq -nc --arg u "$2" --arg i "$ISS" --arg s "$3" --arg st "${5:-oidc}" '{username:$u,claimant:{strategy:$st,issuer:$i,subject:$s}}')")
  }
  changed() { jq -r 'if has("changed") then .changed else .released end' "$1"; }
  kubectl delete ns "$RNS" --ignore-not-found --wait=true >/dev/null
  kubectl -n "$AUTHN_NAMESPACE" delete serviceaccounts.serviceaccount.authn.krateo.io guard-reserver --ignore-not-found >/dev/null 2>&1
  kubectl delete secret "$R-clientconfig" "$R2-clientconfig" "$R3-clientconfig" -n "$AUTHN_NAMESPACE" --ignore-not-found >/dev/null 2>&1

  step "r1. the account, and the caller: $R and $R3 exist at the provider, nothing else; $R2 is already bound"
  kubectl create ns "$RNS" >/dev/null && kubectl -n "$RNS" create role cm-reader --verb=get --resource=configmaps >/dev/null \
    && kubectl -n "$RNS" create serviceaccount reserver >/dev/null \
    && kubectl -n "$RNS" create rolebinding reserve2 --role=cm-reader --user="$R2" >/dev/null && pass "r1: namespace $RNS, a ServiceAccount, a RoleBinding for User $R2" || fail "r1: setup"
  kubectl apply -f - >/dev/null <<EOF && pass "r1: the ServiceAccount's mapping opts in to usernameReserve" || fail "r1: the mapping"
apiVersion: serviceaccount.authn.krateo.io/v1alpha1
kind: ServiceAccount
metadata: {name: guard-reserver, namespace: $AUTHN_NAMESPACE}
spec:
  serviceAccountRef: {namespace: $RNS, name: reserver}
  usernameReserve: {allowed: true}
  usernameCheck: {allowed: true}
EOF
  ipf && pass "r1: port-forward to authn's internal listener on $IPORT" || fail "r1: no port-forward to authn-internal"
  new_user "$R"; new_user "$R2"; new_user "$R3"
  has_secret "$R" && fail "r1: $R already has a Secret" || pass "r1: no $R-clientconfig yet"

  step "r2. controls: $R2 is bound and unreserved: its first sign-in is refused, and it can't be reserved"
  SUB2=$(kc_user_id "$R2")
  N_BOUND=$(refused_n "$R_BOUND")
  signin "$R2" "$W/r-r2.json"
  [[ "$C" == 403 && "$(reason "$W/r-r2.json")" == UsernameUnavailable ]] && pass "r2: 403 UsernameUnavailable" || fail "r2: $C $(cat "$W/r-r2.json")"
  refused_since "$R_BOUND" "$N_BOUND" && pass "r2: authn logged 'username refused': $R_BOUND" || fail "r2: no new 'username refused' line with reason '$R_BOUND'"
  has_secret "$R2" && fail "r2: a Secret was written" || pass "r2: no $R2-clientconfig afterwards"
  internal reserve "$R2" "$SUB2" "$W/r-r2b.json"
  [[ "$C" == 409 && "$(reason "$W/r-r2b.json")" == NameBound ]] && pass "r2: reserving the bound name: 409 NameBound" || fail "r2: reserve $C $(cat "$W/r-r2b.json")"
  has_secret "$R2" && fail "r2: the refused reservation wrote a Secret" || pass "r2: and wrote nothing"

  step "r3. the reservation, through POST /usernames/reserve: the shell, once"
  SUB=$(kc_user_id "$R")
  CLAIM=$(jq -nc --arg i "$ISS" --arg s "$SUB" '["oidc",$i,$s]')
  echo "claim: $CLAIM"
  internal reserve "$R" "$SUB" "$W/r-r3.json"
  [[ "$C" == 200 && "$(changed "$W/r-r3.json")" == true ]] && pass "r3: 200 changed true" || fail "r3: $C $(cat "$W/r-r3.json")"
  S=$(kubectl -n "$AUTHN_NAMESPACE" get secret "$R-clientconfig" -o json)
  [[ "$(jq -c '[.type, (.data // {} | length), (.metadata.labels // {} | length)]' <<<"$S")" == '["Opaque",0,0]' ]] \
    && pass "r3: type Opaque, no data, no labels" || fail "r3: the Secret is not empty"
  [[ "$(jq -c '.metadata.annotations | keys' <<<"$S")" == '["authn.krateo.io/claim","authn.krateo.io/reserved-at","authn.krateo.io/username"]' ]] \
    && pass "r3: annotations username, claim, reserved-at" || fail "r3: annotations $(jq -c .metadata.annotations <<<"$S")"
  [[ "$(jq -r '.metadata.annotations["authn.krateo.io/claim"]' <<<"$S")" == "$CLAIM" ]] && pass "r3: the claim is authn's own form" || fail "r3: claim '$(claim "$R")'"
  jq -r '.metadata.annotations["authn.krateo.io/reserved-at"]' <<<"$S" | grep -Eq '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:]{8}Z$' && pass "r3: reserved-at is RFC 3339 UTC" || fail "r3: reserved-at"
  RV=$(rv "$R")
  internal reserve "$R" "$SUB" "$W/r-r3b.json"
  [[ "$C" == 200 && "$(changed "$W/r-r3b.json")" == false && "$(rv "$R")" == "$RV" ]] && pass "r3: the same identity again: 200 changed false, nothing written" || fail "r3: again $C $(cat "$W/r-r3b.json")"
  internal reserve "$R" "$SUB-other" "$W/r-r3c.json"
  [[ "$C" == 409 && "$(reason "$W/r-r3c.json")" == NameClaimed && "$(rv "$R")" == "$RV" ]] && pass "r3: another identity: 409 NameClaimed" || fail "r3: another $C $(cat "$W/r-r3c.json")"

  internal check "$R" "$SUB" "$W/r-r3e.json"
  [[ "$C" == 200 && "$(jq -r '.claimedBy' "$W/r-r3e.json")" == you && "$(jq -c '.signedIn' "$W/r-r3e.json")" == false ]] \
    && pass "r3: /usernames/check says claimedBy you, signedIn false: a reservation nobody has used" || fail "r3: check $C $(cat "$W/r-r3e.json")"
  internal check "$R" "$SUB-other" "$W/r-r3f.json"
  [[ "$C" == 200 && "$(jq -r '.claimedBy' "$W/r-r3f.json")" == another && "$(jq -c 'has("signedIn")' "$W/r-r3f.json")" == false ]] \
    && pass "r3: another's claim: claimedBy another, no signedIn" || fail "r3: check another $C $(cat "$W/r-r3f.json")"

  step "r3b. the rights, after the reservation: a RoleBinding names $R"
  kubectl -n "$RNS" create rolebinding reserve --role=cm-reader --user="$R" >/dev/null && pass "r3b: RoleBinding for User $R in $RNS" || fail "r3b: RoleBinding"
  internal reserve "$R" "$SUB" "$W/r-r3d.json"
  [[ "$C" == 200 && "$(changed "$W/r-r3d.json")" == false ]] && pass "r3b: reserving again, now bound: still 200 changed false (the name is theirs)" || fail "r3b: $C $(cat "$W/r-r3d.json")"

  step "r4. the same person signs in: admitted, and the Secret now holds the credential"
  signin "$R" "$W/r-r4.json"
  [[ "$C" == 200 ]] && pass "r4: 200" || fail "r4: $C $(cat "$W/r-r4.json")"
  S=$(kubectl -n "$AUTHN_NAMESPACE" get secret "$R-clientconfig" -o json)
  crt=$(jq -r '.data["client-certificate-data"] // empty' <<<"$S" | base64 -d | base64 -d 2>/dev/null)
  openssl x509 -noout -subject -nameopt RFC2253 <<<"$crt" 2>/dev/null | grep -q "CN=$R\b" && pass "r4: the certificate's CN is $R" || fail "r4: no certificate with CN=$R"
  [[ "$(jq -r '.metadata.labels["authn.krateo.io/principal"]' <<<"$S")" == human ]] && pass "r4: label principal=human" || fail "r4: principal label '$(jq -c .metadata.labels <<<"$S")'"
  [[ -n "$(jq -r '.metadata.labels["authn.krateo.io/username-label"] // empty' <<<"$S")" ]] && pass "r4: username label present" || fail "r4: no username label"
  [[ "$(jq -r '.metadata.annotations["authn.krateo.io/username"]' <<<"$S")" == "$R" ]] && pass "r4: username annotation $R" || fail "r4: username annotation"
  [[ "$(jq -r '.metadata.annotations["authn.krateo.io/strategy"]' <<<"$S")" == oidc ]] && pass "r4: strategy annotation oidc" || fail "r4: strategy annotation"
  [[ -n "$(jq -r '.metadata.annotations["authn.krateo.io/groups"] // empty' <<<"$S")" ]] && pass "r4: groups annotation present" || fail "r4: no groups annotation"
  [[ "$(jq -r '.metadata.annotations["authn.krateo.io/claim"]' <<<"$S")" == "$CLAIM" ]] && pass "r4: the claim is kept" || fail "r4: claim now '$(claim "$R")'"
  [[ "$(jq -r '.metadata.annotations["authn.krateo.io/reserved-at"] // "gone"' <<<"$S")" == gone ]] && pass "r4: the reserved-at marker is gone" || fail "r4: reserved-at still there"
  eventually_can "$R" "$RNS" yes && pass "r4: the kubeconfig reads configmaps in $RNS, as the RoleBinding allows" || fail "r4: $R can't read configmaps in $RNS"
  [[ "$(can_read "$R" default)" == no ]] && pass "r4: and not in default" || fail "r4: $R can read configmaps in default"

  internal check "$R" "$SUB" "$W/r-r4b.json"
  [[ "$C" == 200 && "$(jq -r '.claimedBy' "$W/r-r4b.json")" == you && "$(jq -c '.signedIn' "$W/r-r4b.json")" == true ]] \
    && pass "r4: /usernames/check now says signedIn true" || fail "r4: check $C $(cat "$W/r-r4b.json")"

  step "r5. a second sign-in; and the reservation of a name in use is a no-op"
  signin "$R" "$W/r-r5.json"
  [[ "$C" == 200 ]] && pass "r5: 200" || fail "r5: $C $(cat "$W/r-r5.json")"
  internal reserve "$R" "$SUB" "$W/r-r5b.json"
  [[ "$C" == 200 && "$(changed "$W/r-r5b.json")" == false ]] && pass "r5: reserve for its own identity: 200 changed false" || fail "r5: $C $(cat "$W/r-r5b.json")"

  step "r6. another identity with the same username: the Keycloak user deleted and re-created (new sub)"
  RV=$(rv "$R")
  new_user "$R"
  [[ "$(kc_user_id "$R")" != "$SUB" ]] && pass "r6: Keycloak gave $R a new id" || fail "r6: same Keycloak id"
  N_CLAIMED=$(refused_n "$R_CLAIMED")
  signin "$R" "$W/r-r6.json"
  [[ "$C" == 403 && "$(reason "$W/r-r6.json")" == UsernameUnavailable ]] && pass "r6: 403 UsernameUnavailable" || fail "r6: $C $(cat "$W/r-r6.json")"
  refused_since "$R_CLAIMED" "$N_CLAIMED" && pass "r6: authn logged 'username refused': $R_CLAIMED" || fail "r6: no new 'username refused' line with reason '$R_CLAIMED'"
  [[ "$(rv "$R")" == "$RV" ]] && pass "r6: the Secret's resourceVersion is unchanged ($RV)" || fail "r6: resourceVersion $RV -> $(rv "$R")"
  [[ "$(claim "$R")" == "$CLAIM" ]] && pass "r6: claim unchanged" || fail "r6: claim now '$(claim "$R")'"

  step "r7. a hand-made Secret whose claim has spaces after the commas admits the right person"
  SPACED=$(jq -nc --arg i "$ISS" --arg s "$SUB2" '["oidc",$i,$s]' | sed 's/,/, /g')
  echo "claim: $SPACED"
  by_hand "$R2" "$SPACED" && pass "r7: created $R2-clientconfig with a spaced claim, for the bound name" || fail "r7: create the Secret"
  signin "$R2" "$W/r-r7.json"
  [[ "$C" == 200 ]] && pass "r7: the right person is admitted: 200" || fail "r7: $C $(cat "$W/r-r7.json")"
  [[ "$(claim "$R2")" == "$(jq -nc --arg i "$ISS" --arg s "$SUB2" '["oidc",$i,$s]')" ]] && pass "r7: the claim is now in authn's own form" || fail "r7: claim '$(claim "$R2")'"
  eventually_can "$R2" "$RNS" yes && pass "r7: and $R2 reads configmaps in $RNS" || fail "r7: $R2 can't read configmaps in $RNS"

  step "r8. release: before the first sign-in the shell goes, after it the session stays"
  SUB3=$(kc_user_id "$R3")
  internal reserve "$R3" "$SUB3" "$W/r-r8a.json"
  [[ "$C" == 200 && "$(changed "$W/r-r8a.json")" == true ]] && pass "r8: $R3 reserved" || fail "r8: reserve $C $(cat "$W/r-r8a.json")"
  internal release "$R3" "$SUB3-other" "$W/r-r8b.json"
  [[ "$C" == 200 && "$(changed "$W/r-r8b.json")" == false ]] && has_secret "$R3" && pass "r8: another claimant releases nothing: 200 released false, the shell stays" || fail "r8: other $C $(cat "$W/r-r8b.json")"
  internal release "$R3" "$SUB3" "$W/r-r8c.json"
  [[ "$C" == 200 && "$(changed "$W/r-r8c.json")" == true ]] && ! has_secret "$R3" && pass "r8: released before use: 200 changed true, the Secret is gone" || fail "r8: release $C $(cat "$W/r-r8c.json")"
  internal release "$R3" "$SUB3" "$W/r-r8d.json"
  [[ "$C" == 200 && "$(changed "$W/r-r8d.json")" == false ]] && pass "r8: nothing there: 200 changed false" || fail "r8: again $C $(cat "$W/r-r8d.json")"
  internal release "$R2" "$SUB2" "$W/r-r8e.json"
  [[ "$C" == 409 && "$(reason "$W/r-r8e.json")" == NameInUse ]] && has_secret "$R2" && pass "r8: after use: 409 NameInUse, the session stays" || fail "r8: used $C $(cat "$W/r-r8e.json")"
  eventually_can "$R2" "$RNS" yes && pass "r8: and the person's credential still works" || fail "r8: $R2 lost access"

  step "r8b. a caller without the opt-in can't reserve"
  kubectl -n "$AUTHN_NAMESPACE" patch serviceaccounts.serviceaccount.authn.krateo.io guard-reserver --type=merge -p '{"spec":{"usernameReserve":{"allowed":false}}}' >/dev/null
  internal reserve "$R3" "$SUB3" "$W/r-r8f.json"
  [[ "$C" == 403 && "$(reason "$W/r-r8f.json")" == UsernameReserveNotAllowed ]] && ! has_secret "$R3" && pass "r8b: 403 UsernameReserveNotAllowed, nothing written" || fail "r8b: $C $(cat "$W/r-r8f.json")"

  [[ -n "$IPID" ]] && kill "$IPID" 2>/dev/null; IPID=""
  kubectl delete ns "$RNS" --wait=false >/dev/null 2>&1
  kubectl -n "$AUTHN_NAMESPACE" delete serviceaccounts.serviceaccount.authn.krateo.io guard-reserver --ignore-not-found >/dev/null 2>&1
  kubectl -n "$AUTHN_NAMESPACE" delete secret "$R-clientconfig" "$R2-clientconfig" "$R3-clientconfig" --ignore-not-found >/dev/null 2>&1
  if [[ "$EXACT_WAS" != true && -n "${EXACT_TOGGLE:-}" ]]; then
    "$EXACT_TOGGLE" "${EXACT_WAS:-false}" >"$W/exact-off.log" 2>&1 && wait_authn && pass "r9: exact naming back to ${EXACT_WAS:-false}" || { tail -5 "$W/exact-off.log"; fail "r9: exact naming not restored"; }
  fi
fi

echo
if (( ${#FAILS[@]} )); then printf 'FAILED (%d):\n' "${#FAILS[@]}"; printf '  %s\n' "${FAILS[@]}"; exit 1; fi
echo "ALL PASSED"
