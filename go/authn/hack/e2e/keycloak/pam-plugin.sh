#!/usr/bin/env bash
# "cond && pass || fail" is used on purpose: pass always returns 0. The single quotes in ch() are for the remote shell.
# shellcheck disable=SC2015,SC2016
# End-to-end test of kubectl-krateo-pam (go/kubectl-krateo-pam) on a kind cluster: a real Keycloak (browser step-up with
# a password and an OTP), authn's /oidc/stepup and /pam/exchange, and the PAM gateway hop, driven through the break-glass
# Grant (authn#231). It follows the terminal sequence of the demo, with two administrators, R (the requester, `pamr`) and
# A (a different admin, `pama`), both in group admins with an OTP enrolled:
#
#   T1  R: session --grant G before approval -> step-up ok, exchange refused grant_not_active, no shell
#   T2  A approves G (a status write, as the portal does); A: session --grant G -> requester_mismatch, no shell
#   T3  R: session --grant G -> step-up, exchange, the shell starts, KUBECONFIG/KRATEO_PAM_SOCKET/KUBECACHEDIR in the session directory
#   T4  inside: kubectl get pods -A through the hop succeeds
#   T6  inside: kubectl exec is refused by the hop: 403, Status details.causes[0].reason subresource_not_allowed
#   T7  after exit: the session directory is gone; nothing in $HOME/.kube mentions krateo-pam; `credential` outside a session fails
#   T8  G revoked; R: session --grant G -> grant_revoked, no shell
#   audit  rows in the hop kit's collector (ClickHouse): grant.exchange success with approver A (not R), denied rows for
#          grant_not_active, requester_mismatch and grant_revoked, pam.request success (T4) and denied subresource_not_allowed (T6)
#
# The hop side comes from the PAM hop kit (hack/pam-hop-kit in krateo-agentiko/agentgateway-policies, a private repo), pinned by
# commit SHA; the admin gh login that reads it, and your own `helm registry login ghcr.io` and `docker login ghcr.io`,
# are needed for its private chart and image (see README.md). Run it through the heavy-job gate:
#
#   HEAVY_PRIO=other ~/krateo/heavy.sh go/authn/hack/e2e/keycloak/pam-plugin.sh
#
# Env:
#   CLUSTER=pam-plugin-e2e    the kind cluster to create (must start with pam-plugin-e2e); deleted at the end unless KEEP=1
#   KEEP=0
#   REF=HEAD                  the authn ref to build (kind.sh)
#   HOP_KIT_SHA=...           the commit of agentgateway-policies that holds hack/pam-hop-kit. TODO: this is the head of the
#                             unmerged PR #292 (branch feat/pam-hop-kit); move it to that PR's merge commit once it is merged
#   HOP_KIT_DIR=              a local hack/pam-hop-kit directory to use instead of downloading the pinned commit
#   WORKDIR=${TMPDIR:-/tmp}/pam-e2e   (keep it short: the session's Unix socket path has a length limit)
#   SESSION_TIMEOUT=240       seconds one `session` may take (it waits for an OTP window, so a run needs minutes)
#
# Needs git, docker, kind, kubectl (>= 1.30), helm, go, gh, curl, jq, openssl, and the tools of kind.sh. Test users and the
# TOTP seed are the harness's own (cluster.sh); nothing here is a real credential.
set -uo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)

# ---- outer: preflight, then kind.sh builds the cluster and runs cluster.sh, which calls this script back as SCENARIO.
if [[ -z "${PAM_PLUGIN_INNER:-}" ]]; then
  CLUSTER=${CLUSTER:-pam-plugin-e2e}
  [[ "$CLUSTER" == pam-plugin-e2e* ]] || { echo "pam-plugin.sh: CLUSTER must start with pam-plugin-e2e (got $CLUSTER)" >&2; exit 2; }
  for t in git docker kind kubectl helm go gh curl jq openssl; do command -v "$t" >/dev/null || { echo "pam-plugin.sh: $t is required" >&2; exit 2; }; done
  if (exec 3<>/dev/tcp/127.0.0.1/8250) 2>/dev/null; then echo "pam-plugin.sh: 127.0.0.1:8250 is in use: the plugin's callback port (the Keycloak client's redirect URI)" >&2; exit 2; fi
  KC_FRONTEND_PORT=${KC_FRONTEND_PORT:-48086}
  if (exec 3<>/dev/tcp/127.0.0.1/"$KC_FRONTEND_PORT") 2>/dev/null; then echo "pam-plugin.sh: 127.0.0.1:$KC_FRONTEND_PORT is in use: Keycloak's frontend port (set KC_FRONTEND_PORT)" >&2; exit 2; fi
  export CLUSTER KEEP=${KEEP:-0} WORKDIR=${WORKDIR:-${TMPDIR:-/tmp}/pam-e2e} KC_FRONTEND_PORT
  mkdir -p "$WORKDIR"
  KC_FRONTEND_URL=http://localhost:$KC_FRONTEND_PORT SCENARIO=$HERE/pam-plugin.sh PAM_PLUGIN_INNER=1 exec "$HERE/kind.sh"
fi

# ---- inner: runs inside cluster.sh, with its exports (KUBECONFIG, NS, AUTHN_URL, KC_*, REALM, TEST_PASSWORD, TOTP_SEED, ...).
: "${KUBECONFIG:?}" "${NS:?}" "${AUTHN_URL:?}" "${KC_CURL_ARGS:?}" "${REALM:?}" "${CLUSTER:?}" "${KC_FRONTEND_URL:?}" "${AUTHN_CHART:?}" "${WORKDIR:?}"
export LC_ALL=C
HOP_KIT_SHA=${HOP_KIT_SHA:-7caadff04c1c674db87aacb8c0d2360c74821517} # TODO: the merge commit of krateo-agentiko/agentgateway-policies#292
SESSION_TIMEOUT=${SESSION_TIMEOUT:-240}
CTX=kind-$CLUSTER
K=(kubectl --kubeconfig "$KUBECONFIG" --context "$CTX")
KR=("${K[@]}" --as pamr --as-group admins)                                       # R, as the portal acts for them
KA=("${K[@]}" --as pama --as-group admins --as-group krateo:loa:2)               # A, after their own step-up
R=pamr A=pama G=pam-e2e-$(date +%s)
RUN=$WORKDIR/r; BIN=$RUN/kubectl-krateo-pam; CA=$RUN/listener-ca.crt
rm -rf "$RUN"; mkdir -p "$RUN/home" "$RUN/t" "$RUN/otp"
FAILS=()
# shellcheck source=lib.sh
. "$HERE/lib.sh"
die() { echo "pam-plugin.sh: $*" >&2; exit 1; }
PIDS=()
# shellcheck disable=SC2329 # run by the EXIT trap
cleanup() { for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null || true; done; }
trap cleanup EXIT

step "build the plugin"
(cd "$(git -C "$HERE" rev-parse --show-toplevel)/go/kubectl-krateo-pam" && go build -trimpath -o "$BIN" .) || die "go build"
"$BIN" version

ISSUER=$KC_FRONTEND_URL/realms/$REALM
# The plugin and the browser hook reach Keycloak at its frontend URL, so the host needs that port forwarded.
"${K[@]}" -n "$NS" port-forward svc/keycloak "${KC_FRONTEND_PORT:?}:8080" > "$RUN/kc-pf.log" 2>&1 &
PIDS+=($!)
for _ in $(seq 1 40); do curl -sf -o /dev/null "$ISSUER/.well-known/openid-configuration" && break; sleep 1; done
DOC_ISSUER=$(curl -sf "$ISSUER/.well-known/openid-configuration" | jq -r .issuer) || die "Keycloak not reachable at $ISSUER: $(cat "$RUN/kc-pf.log")"
[[ "$DOC_ISSUER" == "$ISSUER" ]] || die "Keycloak's issuer is $DOC_ISSUER, expected $ISSUER"

step "Keycloak: public client krateo-pam-cli, users $R and $A (group admins, password + OTP)"
for u in "$R" "$A"; do
  CLIENT_ID=krateo-pam-cli PUBLIC_CLIENT=true REDIRECT_URI=http://127.0.0.1:8250/callback TEST_USER=$u TEST_GROUP=admins \
    "$HERE/realm.sh" | tail -3 || die "realm.sh ($u)"
done
cat <<YAML | "${K[@]}" apply -f - >/dev/null || die "OIDCConfig"
apiVersion: oidc.authn.krateo.io/v1alpha1
kind: OIDCConfig
metadata: { name: keycloak-pam, namespace: $NS }
spec:
  # The issuer is Keycloak's fixed frontend URL; authn reads discovery at the in-cluster URL, whose document names the same issuer
  # (authn refuses a spec.issuer that differs from it, resolvers/oidcconfig.go ErrIssuerConflict) and in-cluster token and jwks endpoints.
  issuer: $ISSUER
  discoveryURL: $KC_URL/realms/$REALM/.well-known/openid-configuration
  redirectURI: "http://127.0.0.1:8250/callback"
  clientID: krateo-pam-cli
  listed: false
  stepUp: { acrValues: ["gold"], maxAge: 5m }
YAML

step "the PAM hop kit at $HOP_KIT_SHA"
if [[ -n "${HOP_KIT_DIR:-}" ]]; then KIT=$HOP_KIT_DIR
else
  KIT=$RUN/pam-hop-kit; mkdir -p "$KIT"
  for f in install.sh values.yaml audit-fixtures.yaml verify.sh; do
    gh api -H 'Accept: application/vnd.github.raw' "repos/krateo-agentiko/agentgateway-policies/contents/hack/pam-hop-kit/$f?ref=$HOP_KIT_SHA" > "$KIT/$f" \
      || die "cannot read hack/pam-hop-kit/$f at $HOP_KIT_SHA (a private repo: needs a gh login that can read it)"
  done
  chmod +x "$KIT/install.sh" "$KIT/verify.sh"
fi
"$KIT/install.sh" --kubeconfig "$KUBECONFIG" --context "$CTX" --kind-cluster "$CLUSTER" --namespace "$NS" \
  --jwks-url "http://authn.$NS.svc:8082/.well-known/jwks.json" --issuer krateo.io --ca-out "$CA" || die "hop kit install (private chart and image: helm registry login ghcr.io, docker login ghcr.io)"

step "authn: break-glass exchange on (credentials namespace from the kit's break-glass chart) and audit to the kit's collector"
# The namespace exists only now (the kit's break-glass chart makes it), so authn is upgraded here, not at its first install.
helm --kubeconfig "$KUBECONFIG" --kube-context "$CTX" upgrade authn "$AUTHN_CHART" -n "$NS" --reuse-values \
  --set pam.credentialsNamespace=krateo-pam-credentials --set "otel.endpoint=http://audit-test-audit.$NS.svc:4318" \
  --wait --timeout 4m >/dev/null || die "helm upgrade authn"
"${K[@]}" -n "$NS" rollout status deploy/authn --timeout=180s || die "authn rollout"
for _ in $(seq 1 60); do curl -sf -o /dev/null "$AUTHN_URL/strategies" && break; sleep 2; done # cluster.sh's port-forward restarts itself
curl -sf -o /dev/null "$AUTHN_URL/strategies" || die "authn not reachable at $AUTHN_URL after the upgrade"

HOP=$("${K[@]}" -n "$NS" get deploy -l app.kubernetes.io/component=pam-hop -o jsonpath='{.items[0].metadata.name}') || die "no hop"
GW=$("${K[@]}" -n "$NS" get httproute "$HOP" -o jsonpath='{.spec.parentRefs[0].name}') || die "no gateway"
"${K[@]}" -n "$NS" port-forward "deploy/$GW" :8443 > "$RUN/gw-pf.log" 2>&1 &
PIDS+=($!)
GWPORT=""
for _ in $(seq 1 40); do GWPORT=$(sed -nE 's/.*127\.0\.0\.1:([0-9]+).*/\1/p' "$RUN/gw-pf.log" | head -1); [[ -n "$GWPORT" ]] && break; sleep 0.5; done
[[ -n "$GWPORT" ]] || die "gateway port-forward: $(cat "$RUN/gw-pf.log")"
SERVER=https://localhost:$GWPORT/pam/k8s
echo "gateway $SERVER, issuer $ISSUER, authn $AUTHN_URL, grant $G"
"$KIT/verify.sh" --kubeconfig "$KUBECONFIG" --context "$CTX" --namespace "$NS" || die "the kit's own verify.sh failed"

# session <name> <user> <marker|checks>: one `kubectl-krateo-pam session --grant $G` as <user>. HOME and TMPDIR are the run's own.
# Sets RC; the output is in $RUN/<name>/{stdout,stderr}, what the shell recorded in the same directory.
RC=0
session() {
  local name=$1 user=$2 mode=$3 d=$RUN/$1 pid n=0
  rm -rf "$d"; mkdir -p "$d"
  env HOME="$RUN/home" TMPDIR="$RUN/t" PAM_E2E_USER="$user" PAM_E2E_OUT="$d" PAM_E2E_MODE="$mode" PAM_E2E_STATE="$RUN/otp" \
    PAM_E2E_PLUGIN="$BIN" PAM_E2E_CA="$CA" "$BIN" session --grant "$G" --authn "$AUTHN_URL" --issuer "$ISSUER" --server "$SERVER" \
    --oidc-config keycloak-pam --client-id krateo-pam-cli --certificate-authority "$CA" \
    --browser-command "$HERE/pam-browser.sh" --shell "$HERE/pam-session-shell.sh" </dev/null >"$d/stdout" 2>"$d/stderr" &
  pid=$!
  while kill -0 "$pid" 2>/dev/null; do
    sleep 1
    (( ++n > SESSION_TIMEOUT )) && { echo "  session $name: no end after ${SESSION_TIMEOUT}s, stopping it"; kill -TERM "$pid" 2>/dev/null; break; }
  done
  wait "$pid"; RC=$?
  echo "  session $name ($user): exit $RC"; sed 's/^/    | /' "$d/stderr"
  [[ -s "$RUN/otp/browser.log" ]] && tail -3 "$RUN/otp/browser.log" | sed 's/^/    browser: /'
}
# refused <name> <cause>: the session ended non-zero with that cause, and its shell never ran.
refused() {
  local d=$RUN/$1
  if (( RC != 0 )) && grep -q "$2" "$d/stderr" && [[ ! -e "$d/shell-ran" ]]; then
    pass "$3: refused $2, exit $RC, no shell ($(grep -m1 "$2" "$d/stderr"))"
  else fail "$3: expected a refusal $2 and no shell (exit $RC, shell ran: $([[ -e $d/shell-ran ]] && echo yes || echo no))"; fi
}
phase() { "${K[@]}" get grant "$G" -o jsonpath='{.status.phase}' 2>/dev/null; }
wait_phase() { local n=0; until [[ "$(phase)" == "$1" ]]; do (( ++n > 60 )) && return 1; sleep 3; done; }

step "G: one Grant, scope view, 30m, requested by $R"
"${KR[@]}" create -f - <<YAML >/dev/null || die "create the Grant"
apiVersion: breakglass.krateo.io/v1alpha1
kind: Grant
metadata: { name: $G }
spec: { requester: $R, reason: "pam-plugin e2e", scope: view, duration: 30m }
YAML
wait_phase Requested || die "the break-glass controller did not stamp $G Requested (phase: '$(phase)')"
"${K[@]}" get grant "$G"

step "T1 $R: session before approval"
session t1 "$R" marker
refused t1 grant_not_active "T1"

step "T2 $A approves $G (status.phase Approved, approvedBy $A, as the portal writes it); $A: session"
"${KA[@]}" patch grant "$G" --subresource=status --type=merge -p "{\"status\":{\"phase\":\"Approved\",\"approvedBy\":\"$A\"}}" >/dev/null || die "approve"
wait_phase Active || die "$G did not become Active (phase: '$(phase)')"
"${K[@]}" get grant "$G"
[[ "$("${K[@]}" get grant "$G" -o jsonpath='{.status.approvedBy}')" == "$A" ]] && pass "T2: approvedBy $A" || fail "T2: approvedBy is not $A"
session t2 "$A" marker
refused t2 requester_mismatch "T2"

step "T3 $R: session with the shell (T4, T6 run inside it)"
session t3 "$R" checks
D3=$RUN/t3
(( RC == 0 )) && [[ -e "$D3/shell-ran" ]] && grep -q "grant $G active" "$D3/stderr" \
  && pass "T3: step-up and exchange done, the shell ran and exited 0 ($(grep -m1 "grant $G active" "$D3/stderr"))" || fail "T3: no session (exit $RC)"
SDIR=""
if [[ -f "$D3/session-env" ]]; then
  SDIR=$(dirname "$(sed -n 's/^KUBECONFIG=//p' "$D3/session-env")")
  ok=1
  [[ "$(sed -n 's/^KUBECONFIG=//p' "$D3/session-env")" == "$SDIR/kubeconfig" ]] || ok=0
  [[ "$(sed -n 's/^KRATEO_PAM_SOCKET=//p' "$D3/session-env")" == "$SDIR/socket" ]] || ok=0
  [[ "$(sed -n 's/^KUBECACHEDIR=//p' "$D3/session-env")" == "$SDIR/cache" ]] || ok=0
  (( ok )) && pass "T3: KUBECONFIG, KRATEO_PAM_SOCKET and KUBECACHEDIR are in the session directory $SDIR" || fail "T3: session environment: $(tr '\n' ' ' < "$D3/session-env")"
else fail "T3: the shell recorded no environment"; fi

if [[ "$(cat "$D3/t4.rc" 2>/dev/null)" == 0 ]] && grep -q "$NS" "$D3/t4.out"; then
  pass "T4: kubectl get pods -A through the hop: exit 0, $(grep -c . "$D3/t4.out") lines, e.g. $(sed -n 2p "$D3/t4.out" | tr -s ' ' | cut -d' ' -f1-3)"
else fail "T4: kubectl get pods -A: rc $(cat "$D3/t4.rc" 2>/dev/null) $(head -c 300 "$D3/t4.err" 2>/dev/null)"; fi

rc6=$(cat "$D3/t6.kubectl.rc" 2>/dev/null); http6=$(cat "$D3/t6.http" 2>/dev/null); why6=$(jq -r '.details.causes[0].reason // empty' "$D3/t6.body" 2>/dev/null)
if [[ "$http6" == 403 && "$why6" == subresource_not_allowed && -n "$rc6" && "$rc6" != 0 ]]; then
  pass "T6: exec on $(cat "$D3/t6.pod") refused by the hop: HTTP 403, details.causes[0].reason $why6; kubectl exit $rc6: $(head -c 200 "$D3/t6.kubectl.err")"
else fail "T6: exec: kubectl rc '$rc6', curl HTTP '$http6', reason '$why6', body $(head -c 300 "$D3/t6.body" 2>/dev/null)"; fi

step "T7 after exit: the session directory, \$HOME/.kube, credential outside a session"
[[ -n "$SDIR" && ! -e "$SDIR" ]] && pass "T7: session directory $SDIR is gone" || fail "T7: session directory '$SDIR' still exists"
if [[ ! -d "$RUN/home/.kube" ]]; then pass "T7: $RUN/home/.kube was never created, so nothing mentions krateo-pam"
elif ! grep -rqi krateo-pam "$RUN/home/.kube" && [[ -z "$(find "$RUN/home/.kube" -iname '*krateo-pam*')" ]]; then pass "T7: nothing under $RUN/home/.kube mentions krateo-pam"
else fail "T7: $RUN/home/.kube mentions krateo-pam: $(grep -rli krateo-pam "$RUN/home/.kube" | head -3)"; fi
env -u KRATEO_PAM_SOCKET -u KUBECONFIG HOME="$RUN/home" "$BIN" credential >"$RUN/cred.out" 2>"$RUN/cred.err"; rc=$?
(( rc != 0 )) && grep -q "not inside a session" "$RUN/cred.err" && [[ ! -s "$RUN/cred.out" ]] \
  && pass "T7: credential outside a session: exit $rc, '$(head -c 100 "$RUN/cred.err")'" || fail "T7: credential outside a session: exit $rc, stderr '$(head -c 200 "$RUN/cred.err")'"

step "T8 $R revokes $G; session"
"${KR[@]}" patch grant "$G" --subresource=status --type=merge -p "{\"status\":{\"phase\":\"Revoked\",\"revokedBy\":\"$R\"}}" >/dev/null || die "revoke"
session t8 "$R" marker
refused t8 grant_revoked "T8"

step "audit: the hop kit's collector (ClickHouse table default.krateo_audit)"
ROWS=$RUN/audit.jsonl
ch() { "${K[@]}" -n "$NS" exec deploy/ch -- sh -c 'clickhouse-client -u otel_writer --password="$CLICKHOUSE_PASSWORD" -q "$0"' "$1"; }
Q="SELECT toJSONString(LogAttributes) FROM default.krateo_audit WHERE LogAttributes['krateo.action'] IN ('grant.exchange','pam.request') FORMAT TSVRaw"
# n <action> <outcome> [denial_reason]
n() { jq -s --arg a "$1" --arg o "$2" --arg d "${3:-}" '[.[] | select(.["krateo.action"]==$a and .["krateo.audit.outcome"]==$o and ($d=="" or .["krateo.audit.denial_reason"]==$d))] | length' "$ROWS"; }
n_approved() { jq -s --arg a "$A" --arg r "$R" '[.[] | select(.["krateo.action"]=="grant.exchange" and .["krateo.audit.outcome"]=="success"
  and .["krateo.audit.approver.user.name"]==$a and $a != $r and ((to_entries | map(.value) | index($r)) != null))] | length' "$ROWS"; }
if ! ch "$Q" > "$ROWS" 2> "$RUN/audit.err"; then
  info "audit: NOT EXPOSED: the collector's ClickHouse could not be queried ($(head -c 200 "$RUN/audit.err")); audit is not asserted"
else
  # Records reach ClickHouse after the collector's and the hop's batching (up to about 90s).
  for _ in $(seq 1 40); do
    ch "$Q" > "$ROWS" 2>/dev/null
    (( $(n_approved) > 0 && $(n grant.exchange denied grant_not_active) > 0 && $(n grant.exchange denied requester_mismatch) > 0 \
      && $(n grant.exchange denied grant_revoked) > 0 && $(n pam.request success) > 0 && $(n pam.request denied subresource_not_allowed) > 0 )) && break
    sleep 5
  done
  (( $(n_approved) > 0 )) && pass "audit: grant.exchange success, approver $A, user $R ($(n_approved) row(s))" || fail "audit: no grant.exchange success with approver $A for $R"
  for c in grant_not_active requester_mismatch grant_revoked; do
    (( $(n grant.exchange denied "$c") > 0 )) && pass "audit: grant.exchange denied $c ($(n grant.exchange denied "$c") row(s))" || fail "audit: no grant.exchange denied $c"
  done
  (( $(n pam.request success) > 0 )) && pass "audit: pam.request success ($(n pam.request success) row(s), T4)" || fail "audit: no pam.request success"
  (( $(n pam.request denied subresource_not_allowed) > 0 )) && pass "audit: pam.request denied subresource_not_allowed ($(n pam.request denied subresource_not_allowed) row(s), T6)" || fail "audit: no pam.request denied subresource_not_allowed"
  echo "rows by action/outcome/denial_reason:"
  jq -rs 'group_by([.["krateo.action"], .["krateo.audit.outcome"], .["krateo.audit.denial_reason"]]) | .[] | "\(.[0]["krateo.action"]) \(.[0]["krateo.audit.outcome"]) \(.[0]["krateo.audit.denial_reason"] // "-") x\(length)"' "$ROWS"
fi

echo
if (( ${#FAILS[@]} )); then echo "PAM PLUGIN E2E: FAIL"; printf '  %s\n' "${FAILS[@]}"; exit 1; fi
echo "PAM PLUGIN E2E: PASS"
