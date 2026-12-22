#!/usr/bin/env bash
# "cond && pass || fail" is used on purpose: pass always returns 0.
# shellcheck disable=SC2015
# The second factor (authn#255) against a real Keycloak and a real apiserver. authn runs with
# secondFactor.requiredGroups ["/admins"] (cluster.sh sets it before this script runs) and the client
# $SF_CLIENT, whose groups mapper sends full paths, so the listed group is "/admins". realm.sh gives the
# client's tokens an amr claim: pwd from the password form, otp from the OTP form.
#
#   amr   before authn is looked at: the ID token's and the access token's amr (a code exchanged here, not by
#         authn) are [pwd] after a password, and hold otp after the code, so that a failure says which side it is on
#   s1    a listed person signs in with the password only: /oidc/login -> 403 SecondFactorRequired, and no
#         credential is written or changed
#   s2    the same person, in the same browser session, through extensions.secondFactorAuthCodeURL of /strategies:
#         Keycloak asks only for the code, /oidc/login -> 200, the JWT and the certificate carry /admins. A session
#         without a second factor is refused (s1); a later sign-in with the code is admitted
#   s3    a re-used session: an ordinary sign-in in the browser session that gave the code (no form at all) -> 200
#   s4    a built-in user in the listed group, with the right password -> 403 SignInMethodNotAllowed, no credential;
#         and a listed person through an OIDCConfig without spec.secondFactor -> 403 SignInMethodNotAllowed
#   s5    step-up through the OIDCConfig with the block, for an unlisted person: stepUpAuthCodeURL asks the code and
#         /oidc/stepup -> 200 (level without method and method without level are in the route tests: Keycloak's flow
#         can't reach the level without the code)
#   s6    an unlisted person signs in with the password only -> 200
#   s7    $SF_NEWUSER (listed, a password and no authenticator): a session without a second factor, the
#         set-up page is filled from what the page itself carries -> 403 SecondFactorRequired; a later sign-in
#         with the code -> 200
#
# cluster.sh creates $SF_USER (password, a TOTP credential, group admins) and $SF_PLAIN (password and TOTP, group devs)
# with realm.sh, in the client $SF_CLIENT. Every code works once: next_otp (lib.sh) waits for the next window between
# two codes, so the script takes a few minutes.
#
# Not asserted here: audit records (cluster.sh has no collector); the unit and route tests assert the record's methods
# and reasons, and pam-plugin.sh shows how a collector is wired when a record has to be read from a real run.
#
# Env: AUTHN_URL, TEST_PASSWORD, TOTP_SEED, CLIENT_SECRET, KC_URL, KC_CURL_ARGS, AUTHN_NAMESPACE, and kubectl on the cluster;
# SF_CLIENT=portal-fullpath SF_USER=carol SF_PLAIN=dave SF_NEWUSER=grace SF_OIDC=keycloak-sf SF_OIDC_NOBLOCK=keycloak-fullpath-open
# SF_OIDC is applied here: an OIDCConfig of $SF_CLIENT with spec.secondFactor and spec.stepUp.
set -uo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
: "${AUTHN_URL:?}" "${TEST_PASSWORD:?}" "${TOTP_SEED:?}" "${KC_URL:?}" "${CLIENT_SECRET:?}"
SF_CLIENT=${SF_CLIENT:-portal-fullpath}
SF_USER=${SF_USER:-carol}
SF_PLAIN=${SF_PLAIN:-dave}
SF_NEWUSER=${SF_NEWUSER:-grace}
SF_OIDC=${SF_OIDC:-keycloak-sf}
SF_OIDC_NOBLOCK=${SF_OIDC_NOBLOCK:-keycloak-fullpath-open}
SF_BASIC=${SF_BASIC:-sf-basic-admin}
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
  kubectl -n "$AUTHN_NAMESPACE" delete oidcconfig "$SF_OIDC" --ignore-not-found >/dev/null 2>&1
  kubectl -n "$AUTHN_NAMESPACE" delete users.basic.authn.krateo.io "$SF_BASIC" --ignore-not-found >/dev/null 2>&1
  kubectl -n "$AUTHN_NAMESPACE" delete secret "$SF_BASIC-password" --ignore-not-found >/dev/null 2>&1
}
trap cleanup EXIT

step "setup: $SF_OIDC (secondFactor + stepUp), the built-in user $SF_BASIC"
cat <<YAML | kubectl apply -f - >/dev/null || { echo "OIDCConfig $SF_OIDC"; exit 1; }
apiVersion: oidc.authn.krateo.io/v1alpha1
kind: OIDCConfig
metadata: { name: $SF_OIDC, namespace: $AUTHN_NAMESPACE }
spec:
  discoveryURL: $KC_URL/realms/$REALM/.well-known/openid-configuration
  redirectURI: "${REDIRECT_URI:-http://localhost/auth?kind=oidc}"
  clientID: $SF_CLIENT
  clientSecret: { name: keycloak-portal, namespace: $AUTHN_NAMESPACE, key: clientSecret }
  allowedGroups: ["/admins", "/devs"]
  stepUp: { acrValues: ["gold"], maxAge: 5m }
  secondFactor:
    methods:
    - { value: pwd, method: password }
    - { value: otp, method: otp }
    - { value: pop, method: security_key }
YAML
kubectl -n "$AUTHN_NAMESPACE" create secret generic "$SF_BASIC-password" --from-literal=password="$TEST_PASSWORD" --dry-run=client -o yaml | kubectl apply -f - >/dev/null
cat <<YAML | kubectl apply -f - >/dev/null || { echo "User $SF_BASIC"; exit 1; }
apiVersion: basic.authn.krateo.io/v1alpha1
kind: User
metadata: { name: $SF_BASIC, namespace: $AUTHN_NAMESPACE }
spec:
  displayName: SF basic
  avatarURL: https://example.com/avatar.png
  groups: ["/admins"]
  passwordRef: { name: $SF_BASIC-password, namespace: $AUTHN_NAMESPACE, key: password }
YAML
# authn was just rolled (cluster.sh), so the port-forward may still be reconnecting: wait until authn answers and lists the OIDCConfig.
for _ in $(seq 1 60); do [[ -n "$(strategy "$SF_OIDC" 2>/dev/null)" ]] && break; sleep 2; done

REDIRECT_URI=$(strategy "$SF_OIDC" | jq -r '.redirectURL')
[[ -n "$REDIRECT_URI" && "$REDIRECT_URI" != null ]] || { echo "no oidc strategy $SF_OIDC at $AUTHN_URL/strategies"; exit 1; }

secret_name() { echo "$1-clientconfig"; }
secret_rv() { kubectl -n "$AUTHN_NAMESPACE" get secret "$(secret_name "$1")" --ignore-not-found -o jsonpath='{.metadata.resourceVersion}'; }
cert_orgs() {
  kubectl -n "$AUTHN_NAMESPACE" get secret "$(secret_name "$1")" -o jsonpath='{.data.client-certificate-data}' | base64 -d | base64 -d \
    | openssl x509 -noout -subject -nameopt multiline | sed -nE 's/^ *organizationName *= *(.*)$/\1/p' \
    | sed -E 's/ \+ organizationName *= */\n/g' | jq -Rsc 'split("\n")[:-1]'
}
jwt_groups() { jwt "$(jq -r '.accessToken // empty' "$1")" | jq -c '.groups // []'; }
# as_user <user> <oidc name> <url> <jar> <response file>: authorize as that user at url, then /oidc/login. Sets C and PAGES.
signin() {
  local saved=$TEST_USER; TEST_USER=$1
  if authorize "$4" "$3" >"$W/authorize-$1.log"; then C=$(login "$2" "$CODE" "$5"); else C=authorize-failed; cat "$W/authorize-$1.log"; fi
  TEST_USER=$saved
}
cause_is() { [[ "$C" == "$1" && "$(reason "$3")" == "$2" ]]; }

step "strategies: $SF_OIDC offers secondFactorAuthCodeURL; $SF_OIDC_NOBLOCK does not"
SF_URL=$(strategy "$SF_OIDC" | jq -r '.secondFactorAuthCodeURL // empty')
[[ -n "$SF_URL" ]] && pass "secondFactorAuthCodeURL is offered" || { fail "no secondFactorAuthCodeURL for $SF_OIDC"; exit 1; }
[[ "$SF_URL" != *max_age* ]] && pass "it has no max_age" || fail "it has max_age: $SF_URL"
[[ -n "$(qparam "$SF_URL" acr_values)" ]] && pass "it carries acr_values" || fail "it has no acr_values: $SF_URL"
[[ -z "$(strategy "$SF_OIDC_NOBLOCK" | jq -r '.secondFactorAuthCodeURL // empty')" ]] && pass "$SF_OIDC_NOBLOCK offers none" || fail "$SF_OIDC_NOBLOCK offers one"

# tokens <code> <file>: the code exchanged here for the tokens (not by authn), as the portal's client would. The verifier is the
# one of the authorize that produced the code.
tokens() {
  local url; url=$(login_url "$SF_OIDC"); url=${url%%\?*}; url=${url%/auth}/token
  kc -d grant_type=authorization_code --data-urlencode "client_id=$SF_CLIENT" --data-urlencode "client_secret=$CLIENT_SECRET" \
    --data-urlencode "redirect_uri=$REDIRECT_URI" --data-urlencode "code=$1" --data-urlencode "code_verifier=$VERIFIER" "$url" >"$2"
}
# amr_check <label> <jar> <url> <want: has-otp|only-pwd>: authorize, exchange the code here, and check the amr claim in the ID token AND in
# the access token (which /delegate reads) before authn is looked at.
amr_check() {
  TEST_USER=$SF_USER authorize "$2" "$3" >"$W/authorize-amr.log" || { cat "$W/authorize-amr.log"; fail "$1: authorize"; return; }
  tokens "$CODE" "$W/tok-$1.json"
  local side amr
  for side in id_token access_token; do
    amr=$(jwt "$(jq -r --arg s "$side" '.[$s] // empty' "$W/tok-$1.json")" | jq -c '.amr // null')
    echo "$1: $side amr=$amr (pages=$PAGES)"
    case $4 in
      only-pwd) [[ "$amr" == '["pwd"]' ]] && pass "$1: the $side's amr is [pwd]" || fail "$1: the $side's amr is $amr, want [pwd] (the realm's mapper or reference values)";;
      has-otp) jq -e 'index("otp")' <<<"$amr" >/dev/null && pass "$1: the $side's amr holds otp" || fail "$1: the $side's amr is $amr, want otp in it";;
    esac
  done
}

step "amr: what Keycloak puts in the tokens, before authn"
amr_check amr-pwd "$W/j-amr" "$(login_url "$SF_OIDC")" only-pwd
amr_check amr-otp "$W/j-amr" "$SF_URL" has-otp

step "s1. $SF_USER (listed) signs in with the password only"
RV0=$(secret_rv "$SF_USER")
signin "$SF_USER" "$SF_OIDC" "$(login_url "$SF_OIDC")" "$W/j-s1" "$W/r-s1.json"
echo "s1: pages=$PAGES"
[[ "$PAGES" == password ]] && pass "s1: Keycloak asked for the password only" || fail "s1: pages=$PAGES"
cause_is 403 SecondFactorRequired "$W/r-s1.json" && pass "s1: 403 SecondFactorRequired" || fail "s1: $C $(cat "$W/r-s1.json" 2>/dev/null)"
jq -e 'has("accessToken") | not' "$W/r-s1.json" >/dev/null && pass "s1: no token answered" || fail "s1: a token was answered"
[[ "$(secret_rv "$SF_USER")" == "$RV0" ]] && pass "s1: no credential was written" || fail "s1: $SF_USER's Secret changed"

step "s2. the same browser session through secondFactorAuthCodeURL: only the code is asked"
signin "$SF_USER" "$SF_OIDC" "$SF_URL" "$W/j-s1" "$W/r-s2.json"
echo "s2: pages=$PAGES"
[[ "$PAGES" == otp ]] && pass "s2: Keycloak asked only for the code" || fail "s2: pages=$PAGES"
[[ "$C" == 200 ]] && pass "s2: /oidc/login 200" || fail "s2: $C $(cat "$W/r-s2.json" 2>/dev/null)"
G=$(jwt_groups "$W/r-s2.json"); O=$(cert_orgs "$SF_USER")
jq -e 'index("/admins")' <<<"$G" >/dev/null && pass "s2: the JWT carries /admins" || fail "s2: JWT groups $G"
jq -e 'index("/admins")' <<<"$O" >/dev/null && pass "s2: the certificate's O= carries /admins" || fail "s2: O= $O"

step "s3. a re-used session: an ordinary sign-in in the browser session that gave the code"
rm -f "$W/r-s3.json"
signin "$SF_USER" "$SF_OIDC" "$(login_url "$SF_OIDC")" "$W/j-s1" "$W/r-s3.json"
echo "s3: pages=$PAGES"
[[ "$PAGES" == sso ]] && pass "s3: no form was shown" || fail "s3: pages=$PAGES"
[[ "$C" == 200 ]] && pass "s3: /oidc/login 200: the session's factor still counts" || fail "s3: $C $(cat "$W/r-s3.json" 2>/dev/null)"

step "s4. a method that can't prove one: the built-in user, and an OIDCConfig without spec.secondFactor"
RVB=$(secret_rv "$SF_BASIC")
C=$(curl -sS -o "$W/r-s4a.json" -w '%{http_code}' -u "$SF_BASIC:$TEST_PASSWORD" "$AUTHN_URL/basic/login")
cause_is 403 SignInMethodNotAllowed "$W/r-s4a.json" && pass "s4: basic with the right password -> 403 SignInMethodNotAllowed" || fail "s4a: $C $(cat "$W/r-s4a.json")"
[[ "$(secret_rv "$SF_BASIC")" == "$RVB" ]] && pass "s4: no credential written for $SF_BASIC" || fail "s4: a credential exists for $SF_BASIC"
signin "$SF_USER" "$SF_OIDC_NOBLOCK" "$(login_url "$SF_OIDC_NOBLOCK")" "$W/j-s4" "$W/r-s4b.json"
cause_is 403 SignInMethodNotAllowed "$W/r-s4b.json" && pass "s4: an OIDCConfig without the block -> 403 SignInMethodNotAllowed (a listed person, whatever was given at the provider)" || fail "s4b: $C $(cat "$W/r-s4b.json" 2>/dev/null)"

step "s5. step-up needs the code too: the level reached with a fresh session, for the unlisted $SF_PLAIN"
# A fresh session of $SF_PLAIN: the password only, then the step-up request asks the code (acr gold) -> 200.
signin "$SF_PLAIN" "$SF_OIDC" "$(login_url "$SF_OIDC")" "$W/j-s5" "$W/r-s5a.json"
[[ "$C" == 200 ]] && pass "s5: the unlisted person signs in with the password only" || fail "s5a: $C $(cat "$W/r-s5a.json" 2>/dev/null)"
UP=$(strategy "$SF_OIDC" | jq -r '.stepUpAuthCodeURL // empty')
TEST_USER=$SF_PLAIN authorize "$W/j-s5" "$UP" >"$W/authorize-s5.log" || { cat "$W/authorize-s5.log"; fail "s5: authorize"; }
C=$(stepup "$SF_OIDC" "$CODE" "$W/r-s5b.json")
[[ "$PAGES" == otp && "$C" == 200 ]] && pass "s5: stepUpAuthCodeURL asked the code and /oidc/stepup is 200" || fail "s5b: pages=$PAGES $C $(cat "$W/r-s5b.json")"

step "s6. an unlisted person with the password only"
signin "$SF_PLAIN" "$SF_OIDC" "$(login_url "$SF_OIDC")" "$W/j-s6" "$W/r-s6.json"
[[ "$C" == 200 ]] && pass "s6: 200 (devs is not listed)" || fail "s6: $C $(cat "$W/r-s6.json" 2>/dev/null)"

step "s7. $SF_NEWUSER: a session without a second factor, then a sign-in with the code"
RV7=$(secret_rv "$SF_NEWUSER")
NEW_TOTP_SEED=""
signin "$SF_NEWUSER" "$SF_OIDC" "$(login_url "$SF_OIDC")" "$W/j-s7a" "$W/r-s7a.json"
echo "s7a: pages=$PAGES seed=${NEW_TOTP_SEED:+registered}"
[[ -n "$NEW_TOTP_SEED" ]] && pass "s7a: the page's own seed was read" || fail "s7a: no seed was read (pages=$PAGES)"
cause_is 403 SecondFactorRequired "$W/r-s7a.json" && pass "s7a: 403 SecondFactorRequired" || fail "s7a: $C $(cat "$W/r-s7a.json" 2>/dev/null)"
[[ "$(secret_rv "$SF_NEWUSER")" == "$RV7" ]] && pass "s7a: no credential was written" || fail "s7a: $SF_NEWUSER's Secret changed"
if [[ -n "$NEW_TOTP_SEED" ]]; then
  SAVED_SEED=$TOTP_SEED; TOTP_SEED=$NEW_TOTP_SEED
  signin "$SF_NEWUSER" "$SF_OIDC" "$SF_URL" "$W/j-s7b" "$W/r-s7b.json"
  TOTP_SEED=$SAVED_SEED
  echo "s7b: pages=$PAGES"
  [[ "$PAGES" == *otp* ]] && pass "s7b: Keycloak asked for the code" || fail "s7b: pages=$PAGES"
  [[ "$C" == 200 ]] && pass "s7b: /oidc/login 200 with the code" || fail "s7b: $C $(cat "$W/r-s7b.json" 2>/dev/null)"
fi

echo
if (( ${#FAILS[@]} )); then printf 'FAILED (%d):\n' "${#FAILS[@]}"; printf '  %s\n' "${FAILS[@]}"; exit 1; fi
echo "SECOND FACTOR E2E: PASS"
