#!/usr/bin/env bash
# "cond && pass || fail" is used on purpose: pass always returns 0.
# shellcheck disable=SC2015
# Signing out ends the provider's session too (authn#284), against a real Keycloak: a browser signs out as the portal does,
# POST /logout, then the provider's code with prompt=none, then POST /oidc/logout.
#
#   o0    /strategies offers signOutAuthCodeURL (prompt=none, no acr_values, no max_age) and signOutPath where
#         spec.providerSignOut is set, and nowhere else
#   o1    a public client: two browsers signed in, one signs out -> {"provider":"ended","scope":"session"}; Keycloak then
#         knows that browser no more (login_required), still knows the other one, and the next sign-in asks for the password
#   o2    the same code again -> "unconfirmed", never "ended"
#   o3    somebody else signed in at Keycloak in the same browser -> "none", and their session is still there
#   o4    a confidential client -> "ended"
#   o5    an agent connected at Keycloak in another browser, with a long-lived (offline) connection, exchanges its tokens at
#         /delegate; after the person's POST /logout a renewed token is refused (its iat is new, its auth_time isn't), so is
#         one from the older Keycloak session, and one after the password was given again counts
#   o6    an agent connected at Keycloak for the other person, who is then blocked (POST /sessions/end with block, on authn's
#         internal listener, by a ServiceAccount with spec.sessionEnd.allowed): the token it had and a renewed one are refused
#         403 AccountBlocked; after POST /sessions/unblock a renewed one is still refused 401 SessionEnded, and one after the
#         password was given again counts
#
# Env: AUTHN_URL, TEST_PASSWORD, TOTP_SEED, CLIENT_SECRET, KC_URL, KC_CURL_ARGS, REDIRECT_URI, what realm.sh needs, AUTHN_NAMESPACE, and
# kubectl on the cluster (o6 port-forwards to the Service authn-internal, plain HTTP); SO_USER=nora SO_OTHER=omar SO_CLIENT=portal-signout (public, created here) SO_CONFIDENTIAL=portal
set -uo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
: "${AUTHN_URL:?}" "${TEST_PASSWORD:?}" "${TOTP_SEED:?}" "${KC_URL:?}" "${CLIENT_SECRET:?}" "${REDIRECT_URI:?}"
SO_USER=${SO_USER:-nora}
SO_OTHER=${SO_OTHER:-omar}
SO_CLIENT=${SO_CLIENT:-portal-signout}
SO_CONFIDENTIAL=${SO_CONFIDENTIAL:-portal}
AUTHN_NAMESPACE=${AUTHN_NAMESPACE:-krateo-system}
REALM=${REALM:-krateo}
W=${WORKDIR:-$(mktemp -d)}
mkdir -p "$W"
# shellcheck disable=SC2034 # read by lib.sh (kc)
read -ra CURL_X <<<"${KC_CURL_ARGS:-}"
FAILS=()
# shellcheck source-path=SCRIPTDIR source=lib.sh
source "$HERE/lib.sh"

# shellcheck disable=SC2329 # run by the EXIT trap
cleanup() {
  # o6: lift the block while its caller and the port-forward are still there, then drop the person's Secrets.
  [[ -n "${BLOCKED:-}" ]] && admin unblock "$(jq -nc --arg u "$SO_OTHER" '{username:$u}')"
  [[ -n "${IPID:-}" ]] && kill "$IPID" 2>/dev/null
  if [[ -n "${O6:-}" ]]; then
    kubectl -n "$AUTHN_NAMESPACE" get secrets -o json | jq -r --arg u "$SO_OTHER" '.items[] | select(.metadata.annotations["authn.krateo.io/username"] == $u) | .metadata.name' \
      | while read -r n; do kubectl -n "$AUTHN_NAMESPACE" delete secret "$n" --ignore-not-found >/dev/null 2>&1; done
    kubectl -n "$AUTHN_NAMESPACE" delete serviceaccounts.serviceaccount.authn.krateo.io signout-ender --ignore-not-found >/dev/null 2>&1
    kubectl -n "$AUTHN_NAMESPACE" delete sa signout-ender --ignore-not-found >/dev/null 2>&1
  fi
  kubectl -n "$AUTHN_NAMESPACE" delete oidcconfig signout-public signout-confidential signout-off --ignore-not-found >/dev/null 2>&1
  kubectl -n "$AUTHN_NAMESPACE" delete serviceaccounts.serviceaccount.authn.krateo.io signout-agent --ignore-not-found >/dev/null 2>&1
  kubectl -n "$AUTHN_NAMESPACE" delete sa signout-agent --ignore-not-found >/dev/null 2>&1; }
trap cleanup EXIT

step "setup: the public client $SO_CLIENT, the users $SO_USER and $SO_OTHER, three OIDCConfigs"
for u in "$SO_USER" "$SO_OTHER"; do
  CLIENT_ID=$SO_CLIENT PUBLIC_CLIENT=true TEST_USER=$u TEST_GROUP=devs "$HERE/realm.sh" >"$W/realm-$u.log" 2>&1 || { cat "$W/realm-$u.log"; exit 1; }
done
config() { # <name> <clientID> <extra spec lines>
  cat <<YAML | kubectl apply -f - >/dev/null || { echo "OIDCConfig $1"; exit 1; }
apiVersion: oidc.authn.krateo.io/v1alpha1
kind: OIDCConfig
metadata: { name: $1, namespace: $AUTHN_NAMESPACE }
spec:
  discoveryURL: $KC_URL/realms/$REALM/.well-known/openid-configuration
  redirectURI: "$REDIRECT_URI"
  clientID: $2
  stepUp: { acrValues: ["gold"], maxAge: 5m }
$3
YAML
}
SECRET="  clientSecret: { name: keycloak-portal, namespace: $AUTHN_NAMESPACE, key: clientSecret }"
config signout-public "$SO_CLIENT" "  providerSignOut: {}"
config signout-confidential "$SO_CONFIDENTIAL" "$SECRET
  providerSignOut: { sessions: Current }"
config signout-off "$SO_CONFIDENTIAL" "$SECRET"
for _ in $(seq 1 60); do [[ -n "$(strategy signout-off 2>/dev/null)" ]] && break; sleep 2; done

signout_url() { strategy "$1" | jq -r '.signOutAuthCodeURL // empty'; }
# signin <user> <oidc name> <jar>: a browser signs in; sets TOKEN and PAGES.
signin() {
  TOKEN=""
  TEST_USER=$1 authorize "$3" "$(login_url "$2")" >"$W/authorize.log" || { cat "$W/authorize.log"; fail "sign-in of $1: authorize"; return 1; }
  local c; c=$(login "$2" "$CODE" "$W/login.json")
  [[ "$c" == 200 ]] || { fail "sign-in of $1: /oidc/login -> $c $(reason "$W/login.json")"; return 1; }
  TOKEN=$(jq -r '.accessToken' "$W/login.json")
}
# krateo_logout <token>: POST /logout, as the portal does first.
krateo_logout() { curl -sS -o "$W/logout.json" -w '%{http_code}' -X POST -H "Authorization: Bearer $1" "$AUTHN_URL/logout"; }
# provider_logout <oidc name> <token>: POST /oidc/logout with the last CODE and VERIFIER; sets C and BODY.
provider_logout() {
  C=$(curl -sS -o "$W/provider.json" -w '%{http_code}' -X POST -H "Authorization: Bearer $2" -H "X-Auth-Code: $CODE" -H "X-Code-Verifier: $VERIFIER" "$AUTHN_URL/oidc/logout?name=$1")
  BODY=$(jq -Sc . "$W/provider.json" 2>/dev/null)
}
# silent <oidc name> <jar>: asks Keycloak for a code without a question. KNOWN=yes with a CODE, no when Keycloak says login_required.
silent() {
  if TEST_USER=nobody authorize "$2" "$(signout_url "$1")" >"$W/silent.log"; then KNOWN=yes
  elif grep -q 'error=login_required' "$W/silent.log"; then KNOWN=no
  else KNOWN="unclear: $(cat "$W/silent.log")"; fi
}

step "o0: /strategies"
URL=$(signout_url signout-public)
[[ "$(qparam "$URL" prompt)" == none && "$URL" != *acr_values* && "$URL" != *max_age* ]] && pass "signOutAuthCodeURL asks nothing" || fail "signOutAuthCodeURL: $URL"
[[ "$(strategy signout-public | jq -r .signOutPath)" == /oidc/logout ]] && pass "signOutPath" || fail "signOutPath: $(strategy signout-public)"
[[ -z "$(signout_url signout-off)" ]] && pass "not offered without spec.providerSignOut" || fail "offered without spec.providerSignOut"

step "o1: a public client; the browser that signs out, and no other"
A=$W/a.jar B=$W/b.jar
if signin "$SO_USER" signout-public "$B" && signin "$SO_USER" signout-public "$A"; then
  T=$TOKEN
  C=$(krateo_logout "$T"); [[ "$C" == 200 ]] && pass "POST /logout -> 200 $(jq -c . "$W/logout.json")" || fail "POST /logout -> $C"
  silent signout-public "$A"; [[ "$KNOWN" == yes ]] && pass "Keycloak still knew the browser after POST /logout" || fail "before the sign-out: $KNOWN"
  provider_logout signout-public "$T"
  [[ "$C" == 200 && "$BODY" == '{"provider":"ended","scope":"session"}' ]] && pass "POST /oidc/logout -> $BODY" || fail "POST /oidc/logout -> $C $(cat "$W/provider.json")"

  step "o2: the same code again"
  provider_logout signout-public "$T"
  [[ "$C" == 200 && "$BODY" == '{"provider":"unconfirmed"}' ]] && pass "$BODY" || fail "a used code -> $C $(cat "$W/provider.json")"

  silent signout-public "$A"; [[ "$KNOWN" == no ]] && pass "o1: Keycloak doesn't know the browser any more" || fail "o1: after the sign-out: $KNOWN"
  silent signout-public "$B"; [[ "$KNOWN" == yes ]] && pass "o1: the other browser is still signed in at Keycloak" || fail "o1: the other browser: $KNOWN"
  signin "$SO_USER" signout-public "$A" && { [[ "$PAGES" == password* ]] && pass "o1: the next sign-in asks for the password ($PAGES)" || fail "o1: the next sign-in asked: $PAGES"; }
fi

step "o3: somebody else at Keycloak in the same browser"
D=$W/d.jar
if signin "$SO_USER" signout-public "$W/c.jar"; then
  T=$TOKEN
  if signin "$SO_OTHER" signout-public "$D"; then
    silent signout-public "$D"; [[ "$KNOWN" == yes ]] || fail "$SO_OTHER's session: $KNOWN"
    provider_logout signout-public "$T"
    [[ "$C" == 200 && "$BODY" == '{"provider":"none"}' ]] && pass "$BODY" || fail "somebody else's session -> $C $(cat "$W/provider.json")"
    silent signout-public "$D"; [[ "$KNOWN" == yes ]] && pass "their session is still there" || fail "their session: $KNOWN"
  fi
fi

step "o4: a confidential client"
E=$W/e.jar
if signin "$SO_USER" signout-confidential "$E"; then
  T=$TOKEN
  silent signout-confidential "$E"; [[ "$KNOWN" == yes ]] || fail "before the sign-out: $KNOWN"
  provider_logout signout-confidential "$T"
  [[ "$C" == 200 && "$BODY" == '{"provider":"ended","scope":"session"}' ]] && pass "$BODY" || fail "confidential -> $C $(cat "$W/provider.json")"
  silent signout-confidential "$E"; [[ "$KNOWN" == no ]] && pass "Keycloak doesn't know the browser any more" || fail "after the sign-out: $KNOWN"
fi

step "o5: an agent's connection at Keycloak, after the person signed out"
kubectl -n "$AUTHN_NAMESPACE" create sa signout-agent --dry-run=client -o yaml | kubectl apply -f - >/dev/null || fail "o5: ServiceAccount"
cat <<YAML | kubectl apply -f - >/dev/null || fail "o5: mapping"
apiVersion: serviceaccount.authn.krateo.io/v1alpha1
kind: ServiceAccount
metadata: { name: signout-agent, namespace: $AUTHN_NAMESPACE }
spec:
  serviceAccountRef: { namespace: $AUTHN_NAMESPACE, name: signout-agent }
  delegation:
    allowed: true
    subjectTokens: [{ oidcConfig: signout-public, audiences: ["account"] }]
YAML
KCT=$KC_URL/realms/$REALM/protocol/openid-connect
# connect <user> <jar> [prompt]: the agent gets a code in that browser and an offline connection for it; writes agent.json.
# CASE names the scenario in the failures of connect and renew.
connect() {
  local url
  url="$KCT/auth?client_id=$SO_CLIENT&response_type=code&scope=openid%20offline_access&state=s&redirect_uri=$(jq -rn --arg u "$REDIRECT_URI" '$u|@uri')${3:+&prompt=$3}"
  TEST_USER=$1 authorize "$2" "$url" >"$W/agent-authorize.log" || { fail "$CASE: the agent's sign-in at Keycloak: $(cat "$W/agent-authorize.log")"; return 1; }
  kc -o "$W/agent.json" -d grant_type=authorization_code -d "client_id=$SO_CLIENT" --data-urlencode "code=$CODE" --data-urlencode "code_verifier=$VERIFIER" \
    --data-urlencode "redirect_uri=$REDIRECT_URI" "$KCT/token"
  jq -e .refresh_token "$W/agent.json" >/dev/null || { fail "$CASE: no token: $(jq -c '{error,error_description}' "$W/agent.json")"; return 1; }
}
renew() { # a new access token from the connection in agent.json
  local rt; rt=$(jq -r .refresh_token "$W/agent.json")
  kc -o "$W/agent.json" -d grant_type=refresh_token -d "client_id=$SO_CLIENT" --data-urlencode "refresh_token=$rt" "$KCT/token"
  jq -e .access_token "$W/agent.json" >/dev/null || { fail "$CASE: Keycloak renewed nothing: $(jq -c '{error,error_description}' "$W/agent.json")"; return 1; }
}
times() { jwt "$(jq -r .access_token "$W/agent.json")" | jq -c '{auth_time, iat}'; }
# exchange: the agent's token at /delegate; sets C, the answer is in delegate.json.
exchange() {
  C=$(curl -sS -o "$W/delegate.json" -w '%{http_code}' -H "Authorization: Bearer $(kubectl -n "$AUTHN_NAMESPACE" create token signout-agent --audience authn)" \
    --data-urlencode grant_type=urn:ietf:params:oauth:grant-type:token-exchange --data-urlencode subject_token_type=urn:ietf:params:oauth:token-type:access_token \
    --data-urlencode "subject_token=$(jq -r .access_token "$W/agent.json")" "$AUTHN_URL/delegate")
}
ended() { [[ "$C" == 401 && "$(reason "$W/delegate.json")" == SessionEnded ]] && pass "$1 -> 401 SessionEnded $(times)" || fail "$1 -> $C $(reason "$W/delegate.json") $(message "$W/delegate.json") $(times)"; }
served() { [[ "$C" == 200 ]] && pass "$1 -> 200 $(times)" || fail "$1 -> $C $(reason "$W/delegate.json") $(message "$W/delegate.json") $(times)"; }
G=$W/g.jar
CASE=o5
# The person is signed in at Keycloak in the agent's browser through another client first: Keycloak drops a browser's
# session when an offline connection was all it had.
if signin "$SO_USER" signout-confidential "$G" && signin "$SO_USER" signout-public "$W/f.jar" && T=$TOKEN && connect "$SO_USER" "$G"; then
  exchange; served "o5: connected"
  sleep 2; renew && { exchange; served "o5: renewed, nobody signed out"; }
  C=$(krateo_logout "$T"); [[ "$C" == 200 ]] && pass "o5: POST /logout in the other browser -> 200" || fail "o5: POST /logout -> $C"
  exchange; ended "o5: the token it had"
  renew && { exchange; ended "o5: a renewed one"; }
  connect "$SO_USER" "$G" && { [[ "$PAGES" == sso ]] || fail "o5: Keycloak asked for $PAGES, so this isn't the older session"
    exchange; ended "o5: connected again, Keycloak asked for nothing"; }
  connect "$SO_USER" "$G" login && { exchange; served "o5: connected again with the password ($PAGES)"; }
  renew && { exchange; served "o5: and renewed"; }
fi

step "o6: an agent's connection at Keycloak, after the person was blocked"
CASE=o6 O6=1 IPID="" IPORT="" BLOCKED=""
kubectl -n "$AUTHN_NAMESPACE" create sa signout-ender --dry-run=client -o yaml | kubectl apply -f - >/dev/null || fail "o6: ServiceAccount"
cat <<YAML | kubectl apply -f - >/dev/null || fail "o6: mapping"
apiVersion: serviceaccount.authn.krateo.io/v1alpha1
kind: ServiceAccount
metadata: { name: signout-ender, namespace: $AUTHN_NAMESPACE }
spec:
  serviceAccountRef: { namespace: $AUTHN_NAMESPACE, name: signout-ender }
  sessionEnd: { allowed: true }
YAML
# ipf: a port-forward to authn's internal listener, its local port in IPORT.
ipf() {
  local log=$W/pf-internal.log; : >"$log"
  kubectl -n "$AUTHN_NAMESPACE" port-forward --address 127.0.0.1 svc/authn-internal :8090 >"$log" 2>&1 &
  IPID=$!
  for _ in $(seq 1 40); do IPORT=$(sed -nE 's/.*127\.0\.0\.1:([0-9]+).*/\1/p' "$log" | head -1); [[ -n "$IPORT" ]] && return 0; sleep 0.5; done
  cat "$log"; return 1
}
# admin <end|unblock> <body>: POST /sessions/<it> as signout-ender; sets C, the answer is in sessions.json.
admin() {
  C=$(curl -sS -o "$W/sessions.json" -w '%{http_code}' -X POST -H "Authorization: Bearer $(kubectl -n "$AUTHN_NAMESPACE" create token signout-ender --audience authn)" \
    -H 'Content-Type: application/json' -d "$2" "http://127.0.0.1:$IPORT/sessions/$1")
}
blocked() { [[ "$C" == 403 && "$(reason "$W/delegate.json")" == AccountBlocked ]] && pass "$1 -> 403 AccountBlocked $(times)" || fail "$1 -> $C $(reason "$W/delegate.json") $(message "$W/delegate.json") $(times)"; }
H=$W/i.jar
WHO=$(jq -nc --arg u "$SO_OTHER" '{username:$u}')
if ! ipf; then fail "o6: no port-forward to authn-internal"
elif signin "$SO_OTHER" signout-confidential "$H" && connect "$SO_OTHER" "$H"; then
  exchange; served "o6: connected"
  BLOCKED=1 # from before the call: a failed one may have recorded the block in part
  admin end "$(jq -c '. + {block:true}' <<<"$WHO")"
  [[ "$C" == 200 && "$(jq -c '[.ended, .blocked]' "$W/sessions.json")" == '[true,true]' ]] \
    && pass "o6: POST /sessions/end with block -> $(jq -c . "$W/sessions.json")" || fail "o6: POST /sessions/end -> $C $(cat "$W/sessions.json")"
  exchange; blocked "o6: the token it had"
  renew && { exchange; blocked "o6: a renewed one"; }
  admin unblock "$WHO"
  if [[ "$C" == 200 && "$(jq -c .changed "$W/sessions.json")" == true ]]; then
    BLOCKED=""
    pass "o6: POST /sessions/unblock -> $(jq -c . "$W/sessions.json")"
  else fail "o6: POST /sessions/unblock -> $C $(cat "$W/sessions.json")"; fi
  renew && { exchange; ended "o6: unblocked, a renewed one of the old connection"; }
  # /sessions/end doesn't wait for its moment to pass, as /logout does: the new sign-in must not fall before it.
  sleep 3
  connect "$SO_OTHER" "$H" login && { exchange; served "o6: connected again with the password ($PAGES)"; }
fi

step "authn's own words"
kubectl -n "$AUTHN_NAMESPACE" logs deploy/authn --tail=-1 | jq -Rrc 'fromjson? | select((.message // "") | test("sign-out at the provider")) | {level, message, provider, error}' | sort | uniq -c

if (( ${#FAILS[@]} )); then printf '\nsignout.sh: %d FAILED\n' "${#FAILS[@]}"; printf '  - %s\n' "${FAILS[@]}"; exit 1; fi
printf '\nsignout.sh: all passed\n'
