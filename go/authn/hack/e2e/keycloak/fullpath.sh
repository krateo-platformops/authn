#!/usr/bin/env bash
# "cond && pass || fail" is used on purpose: pass always returns 0.
# shellcheck disable=SC2015
# Full-path OIDC groups e2e against a real Keycloak and a real apiserver
# (authn#208). Keycloak's group mapper with "full.path" on puts "/admins" and
# "/team/dev" in the groups claim instead of "admins" and "dev". authn passes the
# claim through verbatim and allowedGroups is an exact match, so:
#
#   p1  a login through the full-path client (mapper full.path=true) -> 200; the
#       session JWT's groups are "/admins" and "/team/dev" verbatim
#   p2  the certificate's O= carries them verbatim
#   p3  RBAC bound to the group "/admins" grants the identity, "/team/dev" too,
#       and a binding to the bare "admins" does not
#   p4  allowedGroups ["admins"] refuses that login: 403 GroupNotAllowed (the
#       OIDCConfig whose allowedGroups is ["/admins"] admitted it in p1)
#   p5  the reverse: the same person through the client whose mapper has full.path
#       off holds the bare "admins" and "dev": a binding to "admins" grants, a
#       binding to "/admins" does not, and allowedGroups ["/admins"] refuses
#   p6  the reserved-prefix guard matches a group with one leading slash trimmed: a
#       person in the Keycloak group "krateo:pam:x" is refused 403
#       ReservedGroupNotAllowed with full.path off (the claim is krateo:pam:x) and
#       with it on (the claim is /krateo:pam:x), and no credential Secret is written
#   p7  onlyAllowedGroups: the same person through an OIDCConfig that issues only the admitted
#       groups holds /admins and not /team/dev, in the JWT and in the certificate's O=, and
#       RBAC follows: the binding to /admins grants, the binding to /team/dev does not
#
# It expects what cluster.sh sets up: realm.sh run for two clients (CLIENT_ID,
# full path off; FULL_PATH_CLIENT_ID, full path on), the users $FP_USER (groups
# admins and team/dev) and $FP_RESERVED_USER (group krateo:pam:x), and these
# OIDCConfigs (all in AUTHN_NAMESPACE):
#   keycloak                  the full-path-off client, no allowedGroups
#   keycloak-fullpath         the full-path-on client, allowedGroups ["/admins"]
#   keycloak-fullpath-bare    the full-path-on client, allowedGroups ["admins"]
#   keycloak-fullpath-open    the full-path-on client, no allowedGroups
#   keycloak-bare-fullpath    the full-path-off client, allowedGroups ["/admins"]
#   keycloak-fullpath-only    the full-path-on client, allowedGroups ["/admins"], onlyAllowedGroups true
#
# Env: AUTHN_URL, TEST_PASSWORD, TOTP_SEED, KC_CURL_ARGS, AUTHN_NAMESPACE, and
# kubectl on the cluster (Secrets in AUTHN_NAMESPACE; it creates and deletes the
# namespaces fp-*).
set -uo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
: "${AUTHN_URL:?}" "${TEST_PASSWORD:?}" "${TOTP_SEED:?}"
FP_USER=${FP_USER:-carol}
FP_RESERVED_USER=${FP_RESERVED_USER:-frank}
AUTHN_NAMESPACE=${AUTHN_NAMESPACE:-krateo-system}
W=${WORKDIR:-$(mktemp -d)}
mkdir -p "$W"
# shellcheck disable=SC2034 # read by lib.sh (kc)
read -ra CURL_X <<<"${KC_CURL_ARGS:-}"
FAILS=()
# shellcheck source-path=SCRIPTDIR source=lib.sh
source "$HERE/lib.sh"

REDIRECT_URI=$(strategy keycloak | jq -r '.redirectURL')
[[ -n "$REDIRECT_URI" && "$REDIRECT_URI" != null ]] || { echo "no oidc strategy keycloak at $AUTHN_URL/strategies"; exit 1; }

# shellcheck disable=SC2329 # run by the EXIT trap
cleanup() { for ns in fp-admins fp-teamdev fp-bare fp-reserved; do kubectl delete ns "$ns" --wait=false >/dev/null 2>&1; done; }
trap cleanup EXIT

# signin <oidc name> <user> <response file>: a fresh browser session, through
# authCodeURL, then /oidc/login. Sets C to the HTTP code.
signin() {
  rm -f "$W/j-$2"
  local saved=$TEST_USER; TEST_USER=$2
  local url; url=$(login_url "$1")
  if [[ -z "$url" ]]; then C=no-strategy
  elif authorize "$W/j-$2" "$url" >"$W/authorize-$2.log"; then C=$(login "$1" "$CODE" "$3")
  else C=authorize-failed; cat "$W/authorize-$2.log"; fi
  TEST_USER=$saved
}
jwt_groups() { jwt "$(jq -r '.accessToken // empty' "$1")" | jq -c '.groups // []'; }
secret_name() { echo "$1-clientconfig"; }
# cert_orgs <user>: the session certificate's O= values, one JSON array (openssl prints a multi-valued
# organizationName as one line joined by " + organizationName = ").
cert_orgs() {
  kubectl -n "$AUTHN_NAMESPACE" get secret "$(secret_name "$1")" -o jsonpath='{.data.client-certificate-data}' | base64 -d | base64 -d \
    | openssl x509 -noout -subject -nameopt multiline | sed -nE 's/^ *organizationName *= *(.*)$/\1/p' \
    | sed -E 's/ \+ organizationName *= */\n/g' | jq -Rsc 'split("\n")[:-1]'
}
# as <user>: kubectl as that person, with the certificate authn issued for the session.
as() {
  local u=$1; shift
  local d=$W/as-$u; mkdir -p "$d"
  kubectl -n "$AUTHN_NAMESPACE" get secret "$(secret_name "$u")" -o jsonpath='{.data.client-certificate-data}' | base64 -d | base64 -d > "$d/crt"
  kubectl -n "$AUTHN_NAMESPACE" get secret "$(secret_name "$u")" -o jsonpath='{.data.client-key-data}' | base64 -d | base64 -d > "$d/key"
  kubectl config view --raw --minify -o jsonpath='{.clusters[0].cluster.certificate-authority-data}' | base64 -d > "$d/ca"
  kubectl --server "$(kubectl config view --minify -o jsonpath='{.clusters[0].cluster.server}')" --certificate-authority "$d/ca" \
    --client-certificate "$d/crt" --client-key "$d/key" "$@"
}
# can <user> <namespace>: yes or no, whether the person may get configmaps there.
can() { as "$1" auth can-i get configmaps -n "$2" 2>/dev/null; }
# bind <namespace> <group>: a Role reading configmaps in a fresh namespace, bound to the group.
bind() {
  kubectl create ns "$1" >/dev/null && kubectl -n "$1" create role cm-reader --verb=get --resource=configmaps >/dev/null \
    && kubectl -n "$1" create rolebinding b --role=cm-reader --group="$2" >/dev/null || fail "setup: binding $2 in $1"
}
# eventually <user> <namespace> <want>: RBAC takes a moment to propagate; "no" is checked after the same wait.
eventually() {
  local got=""
  for _ in $(seq 1 30); do got=$(can "$1" "$2"); [[ "$got" == "$3" ]] && return 0; sleep 1; done
  echo "  $1 in $2: $got, want $3"; return 1
}

step "setup: RBAC for /admins, /team/dev, admins and krateo:pam:x"
for ns in fp-admins fp-teamdev fp-bare fp-reserved; do kubectl delete ns "$ns" --ignore-not-found --wait=true >/dev/null; done
bind fp-admins "/admins"
bind fp-teamdev "/team/dev"
bind fp-bare "admins"
bind fp-reserved "krateo:pam:x"

step "p1. $FP_USER through the full-path client: groups verbatim in the JWT"
signin keycloak-fullpath "$FP_USER" "$W/r-p1.json"
[[ "$C" == 200 ]] && pass "p1: /oidc/login 200 (allowedGroups [/admins])" || fail "p1: $C $(cat "$W/r-p1.json" 2>/dev/null)"
G=$(jwt_groups "$W/r-p1.json")
echo "p1: JWT groups $G"
jq -e 'index("/admins") and index("/team/dev")' <<<"$G" >/dev/null && pass "p1: JWT groups hold /admins and /team/dev verbatim" || fail "p1: JWT groups $G"
jq -e 'index("admins") or index("dev") or index("team/dev") | not' <<<"$G" >/dev/null && pass "p1: no bare name among them" || fail "p1: a bare name in $G"

step "p2. the certificate's O="
O=$(cert_orgs "$FP_USER")
echo "p2: O= $O"
jq -e 'index("/admins") and index("/team/dev")' <<<"$O" >/dev/null && pass "p2: O= carries /admins and /team/dev verbatim" || fail "p2: O= $O"

step "p3. RBAC: the binding to /admins grants, the binding to bare admins does not"
eventually "$FP_USER" fp-admins yes && pass "p3: a binding to /admins grants" || fail "p3: a binding to /admins does not grant $FP_USER"
eventually "$FP_USER" fp-teamdev yes && pass "p3: a binding to /team/dev grants" || fail "p3: a binding to /team/dev does not grant $FP_USER"
[[ "$(can "$FP_USER" fp-bare)" == no ]] && pass "p3: a binding to bare admins does not grant /admins" || fail "p3: a binding to bare admins grants $FP_USER"

step "p4. allowedGroups [admins] refuses the full-path login"
signin keycloak-fullpath-bare "$FP_USER" "$W/r-p4.json"
[[ "$C" == 403 && "$(reason "$W/r-p4.json")" == GroupNotAllowed ]] && pass "p4: 403 GroupNotAllowed" || fail "p4: $C $(cat "$W/r-p4.json" 2>/dev/null)"

step "p5. the reverse: the full-path-off client gives bare names"
signin keycloak-bare-fullpath "$FP_USER" "$W/r-p5a.json"
[[ "$C" == 403 && "$(reason "$W/r-p5a.json")" == GroupNotAllowed ]] && pass "p5: allowedGroups [/admins] refuses the bare login: 403 GroupNotAllowed" || fail "p5: $C $(cat "$W/r-p5a.json" 2>/dev/null)"
signin keycloak "$FP_USER" "$W/r-p5.json"
[[ "$C" == 200 ]] && pass "p5: /oidc/login 200 with full path off" || fail "p5: $C $(cat "$W/r-p5.json" 2>/dev/null)"
G=$(jwt_groups "$W/r-p5.json"); O=$(cert_orgs "$FP_USER")
echo "p5: JWT groups $G, O= $O"
jq -e 'index("admins") and index("dev") and (index("/admins") | not)' <<<"$G" >/dev/null && pass "p5: JWT groups are the bare names" || fail "p5: JWT groups $G"
jq -e 'index("admins") and index("dev") and (index("/admins") | not)' <<<"$O" >/dev/null && pass "p5: O= is the bare names" || fail "p5: O= $O"
eventually "$FP_USER" fp-bare yes && pass "p5: a binding to bare admins grants" || fail "p5: a binding to bare admins does not grant $FP_USER"
[[ "$(can "$FP_USER" fp-admins)" == no ]] && pass "p5: a binding to /admins does not grant bare admins" || fail "p5: a binding to /admins grants the bare name"
[[ "$(can "$FP_USER" fp-teamdev)" == no ]] && pass "p5: a binding to /team/dev does not grant dev" || fail "p5: a binding to /team/dev grants dev"

step "p6. the reserved prefix is refused with and without the leading slash: $FP_RESERVED_USER is in the group krateo:pam:x"
signin keycloak "$FP_RESERVED_USER" "$W/r-p6a.json"
[[ "$C" == 403 && "$(reason "$W/r-p6a.json")" == ReservedGroupNotAllowed ]] && pass "p6: full path off, claim krateo:pam:x: 403 ReservedGroupNotAllowed" || fail "p6: $C $(cat "$W/r-p6a.json" 2>/dev/null)"
signin keycloak-fullpath-open "$FP_RESERVED_USER" "$W/r-p6.json"
[[ "$C" == 403 && "$(reason "$W/r-p6.json")" == ReservedGroupNotAllowed ]] && pass "p6: full path on, claim /krateo:pam:x: 403 ReservedGroupNotAllowed" || fail "p6: $C $(cat "$W/r-p6.json" 2>/dev/null)"
[[ -z "$(kubectl -n "$AUTHN_NAMESPACE" get secret "$(secret_name "$FP_RESERVED_USER")" --ignore-not-found -o name)" ]] \
  && pass "p6: no credential Secret was written" || fail "p6: a credential Secret exists for $FP_RESERVED_USER"

step "p7. onlyAllowedGroups: $FP_USER holds /admins and /team/dev at the provider, the identity only /admins"
signin keycloak-fullpath-only "$FP_USER" "$W/r-p7.json"
[[ "$C" == 200 ]] && pass "p7: /oidc/login 200" || fail "p7: $C $(cat "$W/r-p7.json" 2>/dev/null)"
G=$(jwt_groups "$W/r-p7.json"); O=$(cert_orgs "$FP_USER")
echo "p7: JWT groups $G, O= $O"
jq -e 'index("/admins") and (index("/team/dev") | not)' <<<"$G" >/dev/null && pass "p7: the JWT holds /admins and not /team/dev" || fail "p7: JWT groups $G"
jq -e 'index("/admins") and (index("/team/dev") | not)' <<<"$O" >/dev/null && pass "p7: O= holds /admins and not /team/dev" || fail "p7: O= $O"
eventually "$FP_USER" fp-admins yes && pass "p7: a binding to /admins grants" || fail "p7: a binding to /admins does not grant $FP_USER"
eventually "$FP_USER" fp-teamdev no && pass "p7: a binding to /team/dev does not grant: it was not issued" || fail "p7: a binding to /team/dev grants $FP_USER"

echo
if (( ${#FAILS[@]} )); then printf 'FAILED (%d):\n' "${#FAILS[@]}"; printf '  %s\n' "${FAILS[@]}"; exit 1; fi
echo "FULL-PATH GROUPS E2E: PASS"
