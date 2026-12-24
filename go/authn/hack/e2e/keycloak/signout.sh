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
#
# Env: AUTHN_URL, TEST_PASSWORD, TOTP_SEED, CLIENT_SECRET, KC_URL, KC_CURL_ARGS, REDIRECT_URI, what realm.sh needs, AUTHN_NAMESPACE, and
# kubectl on the cluster; SO_USER=nora SO_OTHER=omar SO_CLIENT=portal-signout (public, created here) SO_CONFIDENTIAL=portal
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
cleanup() { kubectl -n "$AUTHN_NAMESPACE" delete oidcconfig signout-public signout-confidential signout-off --ignore-not-found >/dev/null 2>&1; }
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

step "authn's own words"
kubectl -n "$AUTHN_NAMESPACE" logs deploy/authn --tail=-1 | jq -Rrc 'fromjson? | select((.message // "") | test("sign-out at the provider")) | {level, message, provider, error}' | sort | uniq -c

if (( ${#FAILS[@]} )); then printf '\nsignout.sh: %d FAILED\n' "${#FAILS[@]}"; printf '  - %s\n' "${FAILS[@]}"; exit 1; fi
printf '\nsignout.sh: all passed\n'
