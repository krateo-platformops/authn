#!/usr/bin/env bash
# "cond && pass || fail" is used on purpose: pass always returns 0. The single quotes in the remote commands are for the pod's shell.
# shellcheck disable=SC2015,SC2016,SC2034 # SC2034: the PRE_/DEAD_/TOK_/CRT_ variables are read through eval
# Leaver access e2e (authn#250): how long does a person's access last after they are disabled in the identity provider?
# It MEASURES it on kind, against a real Keycloak, with authn's lifetime at 10 minutes (AUTHN_KUBECONFIG_CRT_EXPIRES_IN=10m, the
# shortest the Kubernetes CSR API issues). The result backs a written promise (docs/certificate-renewal.md), so every check names
# what it expects and a refusal is told apart by its status AND its cause, never by "not 200".
#
#   1  two people, the leaver and a control person, sign in through Keycloak; the leaver's token and kubeconfig are kept. The token's exp
#      and the certificate's notAfter are each within 10 minutes of the sign-in (and not far below it, so the setting really applied)
#   2  both work: the kubeconfig answers a real authorised request as that username (and a request outside its narrow RBAC is Forbidden);
#      authn accepts the token (POST /exchange: a session token without step-up is answered 403 stepup_missing)
#   3  one `kubectl exec` running a loop that prints a timestamp each second and one `kubectl logs -f` on a pod that does, both writing
#      to files, both shown to be receiving data
#   4  Keycloak's admin API: disable the leaver AND end their sessions. A new sign-in is refused, with the old cookies and with new ones,
#      on Keycloak's own page with no code issued, and no credential is issued; the control person signs in at the same moment
#   5  right after, the token and the kubeconfig issued before STILL work (expected: this is what makes the window real)
#   6  polled every ~10s until their end: the apiserver answers the kubeconfig 401 Unauthorized (not a connection error, not 403),
#      /exchange answers the token 401 token_invalid, each first refused no later than its own end + a stated tolerance, and still
#      accepted shortly before it. Then the control's cluster path works with a fresh sign-in, so the refusal is not a dead cluster
#   7  for 150s past the certificate's end: do the two streams still receive NEW timestamps? MEASURED and reported, not asserted either
#      way ("MEASURED exec: ..."); the run fails only when the measurement is impossible (a stream never started or was dead before the
#      end). A NEW kubectl exec at that point is asserted refused
#
# It ends with a table of the measured times, also written to $GITHUB_STEP_SUMMARY when set.
#
# It runs in CI (the job `leaver` of .github/workflows/keycloak-e2e.yaml, about 16 minutes), not on a developer's machine: it creates its
# own kind cluster (leaver-e2e*, deleted at the end) and never touches the default kubectl context. Needs a GNU userland (date, grep).
#
#   go/authn/hack/e2e/keycloak/leaver.sh
#
# Env:
#   CLUSTER=leaver-e2e   the kind cluster to create (it must start with leaver-e2e); deleted at the end unless KEEP=1
#   KEEP=0   REF=HEAD    as kind.sh
#   WORKDIR=${TMPDIR:-/tmp}/leaver-e2e
#   OBSERVE=150          seconds the streams are watched past the certificate's end (at least 120)
#   TOL=20               the stated tolerance, in seconds: a refusal may come this late after the end, and an acceptance this early
#                        before it counts as "shortly before" (two poll intervals)
# Needs git, docker, kind, kubectl (>= 1.28), helm, curl, jq, openssl and the tools of kind.sh. Test users, passwords and the TOTP
# seed are the harness's own (cluster.sh). No log line carries a token, a key or a password.
set -uo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)

# ---- outer: preflight, then kind.sh builds the cluster (authn at a 10m lifetime, one audience for /exchange) and runs cluster.sh,
# which calls this script back as SCENARIO.
if [[ -z "${LEAVER_INNER:-}" ]]; then
  CLUSTER=${CLUSTER:-leaver-e2e}
  [[ "$CLUSTER" == leaver-e2e* ]] || { echo "leaver.sh: CLUSTER must start with leaver-e2e (got $CLUSTER)" >&2; exit 2; }
  for t in git docker kind kubectl helm curl jq openssl; do command -v "$t" >/dev/null || { echo "leaver.sh: $t is required" >&2; exit 2; }; done
  export CLUSTER KEEP=${KEEP:-0} WORKDIR=${WORKDIR:-${TMPDIR:-/tmp}/leaver-e2e}
  mkdir -p "$WORKDIR"
  AUTHN_HELM_EXTRA='--set env.AUTHN_KUBECONFIG_CRT_EXPIRES_IN=10m --set audienceExchange.audiences[0].audience=leaver-probe --set signIn.returnKubeconfig=true' \
    SCENARIO=$HERE/leaver.sh LEAVER_INNER=1 exec "$HERE/kind.sh"
fi

# ---- inner: runs inside cluster.sh, with its exports (KUBECONFIG, NS, AUTHN_URL, KC_*, REALM, TEST_PASSWORD, TOTP_SEED, ...).
: "${KUBECONFIG:?}" "${NS:?}" "${AUTHN_URL:?}" "${KC_CURL_ARGS:?}" "${KC_URL:?}" "${KC_ADMIN_PASSWORD:?}" "${REALM:?}" "${CLUSTER:?}" "${WORKDIR:?}" "${TEST_PASSWORD:?}" "${TOTP_SEED:?}"
export LC_ALL=C
OBSERVE=${OBSERVE:-150}
TOL=${TOL:-20}
POLL=10
AUD=leaver-probe
OIDC_NAME=keycloak
LEAVER=leaver STAYER=stayer # the leaver and the control person
TNS=leaver-e2e              # the test namespace
CTX=kind-$CLUSTER
A=(kubectl --kubeconfig "$KUBECONFIG" --context "$CTX") # the admin of the kind cluster; every other kubectl names its own kubeconfig file
W=$WORKDIR/leaver
rm -rf "$W"; mkdir -p "$W"; chmod 700 "$W"
umask 077
read -ra CURL_X <<<"${KC_CURL_ARGS}"
FAILS=()
# shellcheck source=lib.sh
. "$HERE/lib.sh"
die() { echo "leaver.sh: $*" >&2; exit 1; }
(( OBSERVE >= 120 )) || die "OBSERVE must be at least 120 (got $OBSERVE)"
PIDS=()
# shellcheck disable=SC2329 # run by the EXIT trap
cleanup() {
  local rc=$?
  for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null || true; done
  if (( rc != 0 )); then # the cluster goes away with the run: say what authn knew (its log carries no token)
    echo "== exit $rc: authn warnings and errors"
    "${A[@]}" -n "$NS" logs deploy/authn --tail=-1 2>&1 | jq -Rrc 'fromjson? | select(.level=="error" or .level=="warn") | {time, level, message, error}' 2>/dev/null | tail -30 | cut -c1-400
  fi
}
trap cleanup EXIT

utc() { date -u -d "@$1" +%H:%M:%SZ; }
rel() { printf '%+ds' $(( $1 - $2 )); } # rel <t> <origin>
adm() { # adm <method> <path> [curl args]: Keycloak's admin API, a fresh admin token per call
  local method=$1 path=$2 tok; shift 2
  tok=$(kc -d grant_type=password -d client_id=admin-cli --data-urlencode "username=${KC_ADMIN_USER:-admin}" \
    --data-urlencode "password=$KC_ADMIN_PASSWORD" "$KC_URL/realms/master/protocol/openid-connect/token" | jq -r .access_token) || return 1
  kc --fail-with-body -X "$method" -H "Authorization: Bearer $tok" -H 'Content-Type: application/json' "$KC_URL/admin/realms/$REALM$path" "$@"
}

step "setup: Keycloak users $LEAVER and $STAYER, the strategy, the namespace $TNS"
for u in "$LEAVER" "$STAYER"; do
  TEST_USER=$u TEST_GROUP=devs "$HERE/realm.sh" >/dev/null || die "realm.sh ($u)"
done
EXT=$(strategy "$OIDC_NAME"); [[ -n "$EXT" ]] || die "no oidc strategy $OIDC_NAME at $AUTHN_URL/strategies"
REDIRECT_URI=$(jq -r .redirectURL <<<"$EXT")
APISERVER=$("${A[@]}" config view --raw --minify -o jsonpath='{.clusters[0].cluster.server}')
CA_B64=$("${A[@]}" config view --raw --minify -o jsonpath='{.clusters[0].cluster.certificate-authority-data}')
[[ -n "$APISERVER" && -n "$CA_B64" ]] || die "no server or CA in the kind kubeconfig"
base64 -d <<<"$CA_B64" > "$W/ca.pem"
echo "apiserver $APISERVER; authn $AUTHN_URL; lifetime setting: $("${A[@]}" -n "$NS" get cm -o json | jq -r '[.items[].data.AUTHN_KUBECONFIG_CRT_EXPIRES_IN // empty][0] // "not found in a ConfigMap"')"
"${A[@]}" create ns "$TNS" >/dev/null || die "namespace"
# Two pods that print a timestamp each second (busybox, pinned by digest like pam-plugin.sh's reader).
IMG=busybox:1.37.0@sha256:5b0da975d434fb4475a57a353c505122dffbe8b066b7414a3a4391e20bc41028
for p in ticker-exec ticker-logs; do
  if [[ $p == ticker-logs ]]; then cmd='while :; do date +%s; sleep 1; done'; else cmd='sleep 86400'; fi
  "${A[@]}" -n "$TNS" run "$p" --image="$IMG" --restart=Never --command -- sh -c "$cmd" >/dev/null || die "pod $p"
done
"${A[@]}" -n "$TNS" wait --for=condition=Ready pod/ticker-exec pod/ticker-logs --timeout=240s >/dev/null || die "the pods are not ready"

# signin <user> <cookie jar> <response file>: a password sign-in through Keycloak's pages, then /oidc/login. Sets SI_START (just before
# /oidc/login) and SI_END; returns 0 on a 200.
signin() {
  local u=$1 c
  TEST_USER=$u
  authorize "$2" "$(login_url "$OIDC_NAME")" >"$W/authorize.log" 2>&1 || { echo "  authorize failed for $u: $(tail -3 "$W/authorize.log")"; return 1; }
  SI_START=$(date +%s)
  c=$(login "$OIDC_NAME" "$CODE" "$3"); SI_END=$(date +%s)
  [[ "$c" == 200 ]] || { echo "  /oidc/login $c for $u: $(reason "$3") $(message "$3" | cut -c1-200)"; return 1; }
}
# mk_kubeconfig <login response> <dir>: <dir>/kubeconfig (the response's kubeconfig, pointed at the kind apiserver and its CA) and the
# certificate, key and CA as PEM files for curl. Nothing is printed.
mk_kubeconfig() {
  mkdir -p "$2"
  jq -r '.data.users[0].user["client-certificate-data"] // empty' "$1" | base64 -d > "$2/crt.pem" 2>/dev/null
  jq -r '.data.users[0].user["client-key-data"] // empty' "$1" | base64 -d > "$2/key.pem" 2>/dev/null
  openssl x509 -in "$2/crt.pem" -noout 2>/dev/null || return 1
  cp "$W/ca.pem" "$2/ca.pem"
  jq --arg s "$APISERVER" --arg ca "$CA_B64" '.data | .clusters[0].cluster.server=$s | .clusters[0].cluster["certificate-authority-data"]=$ca' "$1" > "$2/kubeconfig"
}
cert_end() { openssl x509 -in "$1" -noout -enddate | sed 's/^notAfter=//' | jq -Rr 'gsub(" +"; " ") | strptime("%b %d %H:%M:%S %Y GMT") | mktime'; }
# probe_token: POST /exchange with the leaver's token. Sets TS (HTTP status) and TR (details.causes[0].reason).
probe_token() {
  TS=$(curl -sS --max-time 15 -o "$W/x.json" -w '%{http_code}' -X POST -H "Authorization: Bearer $LTOKEN" -H 'Content-Type: application/json' \
    -d "{\"audience\":\"$AUD\"}" "$AUTHN_URL/exchange" 2>/dev/null) || TS=000
  TR=$(reason "$W/x.json")
}
# probe_cert <dir>: a request to the apiserver with that person's certificate, by curl so the status is the apiserver's own. Sets CS and CR.
probe_cert() {
  CS=$(curl -sS --max-time 15 -o "$W/k.json" -w '%{http_code}' --cacert "$1/ca.pem" --cert "$1/crt.pem" --key "$1/key.pem" \
    "$APISERVER/api/v1/namespaces/$TNS/pods?limit=1" 2>/dev/null) || CS=000
  CR=$(jq -r '.reason // empty' "$W/k.json" 2>/dev/null)
}

########################################################################
step "1. both people sign in through Keycloak; the leaver's token and kubeconfig are kept"
signin "$LEAVER" "$W/jar-leaver" "$W/login-leaver.json" && pass "1: $LEAVER signed in (/oidc/login 200)" || die "$LEAVER cannot sign in"
LSI_START=$SI_START LSI_END=$SI_END
LTOKEN=$(jq -r '.accessToken // empty' "$W/login-leaver.json")
[[ -n "$LTOKEN" ]] || die "no accessToken in the leaver's login response"
mk_kubeconfig "$W/login-leaver.json" "$W/leaver" || die "the leaver's login response carries no usable certificate (data.users[0].user.client-certificate-data)"
LKC=$W/leaver/kubeconfig
signin "$STAYER" "$W/jar-stayer" "$W/login-stayer.json" && pass "1: $STAYER signed in (/oidc/login 200)" || die "$STAYER cannot sign in"
LUSER=$(jq -r .user.username "$W/login-leaver.json")
[[ "$LUSER" == "$LEAVER" ]] && pass "1: the leaver's username is $LEAVER" || fail "1: the leaver's username is '$LUSER'"
LSUBJ=$(openssl x509 -in "$W/leaver/crt.pem" -noout -subject -nameopt RFC2253)
[[ "$LSUBJ" == *"CN=$LEAVER"* ]] && pass "1: the leaver's certificate is for CN=$LEAVER" || fail "1: the leaver's certificate subject is '$LSUBJ'"
EXP=$(jwt "$LTOKEN" | jq -r .exp); IAT=$(jwt "$LTOKEN" | jq -r .iat)
NA=$(cert_end "$W/leaver/crt.pem")
[[ "$EXP" =~ ^[0-9]+$ && "$NA" =~ ^[0-9]+$ ]] || die "cannot read the token's exp ($EXP) or the certificate's notAfter ($NA)"
echo "1: sign-in at $(utc "$LSI_START")..$(utc "$LSI_END"); token iat $(utc "$IAT"), exp $(utc "$EXP") ($(( EXP - IAT ))s); certificate notAfter $(utc "$NA") ($(( NA - LSI_START ))s after the sign-in)"
(( EXP <= LSI_END + 600 + 2 )) && pass "1: token exp is at most 10 minutes after the sign-in" || fail "1: token exp is $(( EXP - LSI_END ))s after the sign-in"
(( NA <= LSI_END + 600 + 2 )) && pass "1: certificate notAfter is at most 10 minutes after the sign-in" || fail "1: certificate notAfter is $(( NA - LSI_END ))s after the sign-in"
(( EXP >= LSI_START + 480 )) && pass "1: token exp is not far below 10 minutes (the setting applied)" || fail "1: token exp is only $(( EXP - LSI_START ))s after the sign-in"
(( NA >= LSI_START + 480 )) && pass "1: certificate notAfter is not far below 10 minutes (the setting applied)" || fail "1: certificate notAfter is only $(( NA - LSI_START ))s after the sign-in"
END=$(( NA > EXP ? NA : EXP )) # the latest end; token and certificate each keep their own below
LKC_SECRET_RV=$("${A[@]}" -n "$NS" get secret "$LEAVER-clientconfig" -o jsonpath='{.metadata.resourceVersion}')

########################################################################
step "2. both work: narrow RBAC for the leaver and the control, a real request with the kubeconfig, /exchange with the token"
cat <<YAML | "${A[@]}" apply -f - >/dev/null || die "RBAC"
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: { name: leaver-e2e, namespace: $TNS }
rules:
- { apiGroups: [""], resources: [pods], verbs: [get, list] }
- { apiGroups: [""], resources: [pods/log], verbs: [get] }
- { apiGroups: [""], resources: [pods/exec], verbs: [create, get] }
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: { name: leaver-e2e, namespace: $TNS }
roleRef: { apiGroup: rbac.authorization.k8s.io, kind: Role, name: leaver-e2e }
subjects:
- { apiGroup: rbac.authorization.k8s.io, kind: User, name: $LEAVER }
- { apiGroup: rbac.authorization.k8s.io, kind: User, name: $STAYER }
YAML
L=(kubectl --kubeconfig "$LKC")
WHO=$("${L[@]}" auth whoami -o jsonpath='{.status.userInfo.username}' 2>"$W/whoami.err")
[[ "$WHO" == "$LEAVER" ]] && pass "2: the apiserver knows the kubeconfig as $LEAVER" || fail "2: whoami '$WHO' $(head -c 200 "$W/whoami.err")"
PODS=$("${L[@]}" -n "$TNS" get pods -o name 2>"$W/pods.err" | sort | tr '\n' ' ')
[[ "$PODS" == "pod/ticker-exec pod/ticker-logs " ]] && pass "2: kubectl get pods as $LEAVER answers: $PODS" || fail "2: get pods as $LEAVER: '$PODS' $(head -c 200 "$W/pods.err")"
"${L[@]}" -n "$TNS" get secrets >/dev/null 2>"$W/sec.err"
grep -q "Forbidden\|forbidden" "$W/sec.err" && pass "2: get secrets is Forbidden: the RBAC is narrow" || fail "2: get secrets as $LEAVER was not Forbidden: $(head -c 200 "$W/sec.err")"
probe_cert "$W/leaver"
[[ "$CS" == 200 ]] && pass "2: the certificate, presented by curl, is answered 200" || fail "2: apiserver $CS $CR"
probe_token
[[ "$TS" == 403 && "$TR" == stepup_missing ]] && pass "2: authn accepts the token: POST /exchange -> 403 stepup_missing (a session without step-up)" || fail "2: /exchange $TS $TR"

########################################################################
step "3. two streams opened with the leaver's kubeconfig: kubectl exec and kubectl logs -f"
"${L[@]}" -n "$TNS" exec ticker-exec -- sh -c 'while :; do date +%s; sleep 1; done' </dev/null >"$W/exec.out" 2>"$W/exec.err" &
EXEC_PID=$!; PIDS+=("$EXEC_PID")
"${L[@]}" -n "$TNS" logs -f ticker-logs </dev/null >"$W/logs.out" 2>"$W/logs.err" &
LOGS_PID=$!; PIDS+=("$LOGS_PID")
lines() { grep -cE '^[0-9]{10}$' "$1" 2>/dev/null || true; }
lastts() { grep -E '^[0-9]{10}$' "$1" 2>/dev/null | tail -1; }
for _ in $(seq 1 60); do (( $(lines "$W/exec.out") >= 3 && $(lines "$W/logs.out") >= 3 )) && break; sleep 1; done
for s in exec logs; do
  n1=$(lines "$W/$s.out"); sleep 3; n2=$(lines "$W/$s.out")
  (( n1 >= 3 && n2 > n1 )) && pass "3: the $s stream is receiving ($n1 -> $n2 lines in 3s)" || die "3: the $s stream is not receiving ($n1 -> $n2 lines): $(head -c 300 "$W/$s.err")"
done

########################################################################
step "4. disable $LEAVER and end their sessions in Keycloak; new sign-ins"
LID=$(adm GET "/users?username=$LEAVER&exact=true" | jq -r '.[0].id // empty'); [[ -n "$LID" ]] || die "no Keycloak user $LEAVER"
SESS=$(adm GET "/users/$LID/sessions" | jq 'length')
echo "4: $LEAVER has $SESS Keycloak session(s) before"
(( SESS >= 1 )) && pass "4: $LEAVER has a Keycloak session to end" || fail "4: $LEAVER has no Keycloak session before the logout"
adm PUT "/users/$LID" -d '{"enabled":false}' >/dev/null && adm POST "/users/$LID/logout" >/dev/null || die "disabling or logging out $LEAVER"
T_DISABLE=$(date +%s)
[[ "$(adm GET "/users/$LID" | jq -r .enabled)" == false ]] && pass "4: $LEAVER is disabled in Keycloak at $(utc "$T_DISABLE")" || fail "4: $LEAVER is still enabled"
[[ "$(adm GET "/users/$LID/sessions" | jq 'length')" == 0 ]] && pass "4: $LEAVER has no Keycloak session left" || fail "4: $LEAVER still has sessions"
# refused <label> <jar>: a sign-in attempt that must be refused on Keycloak's page, with no code issued.
refused() {
  local rc
  TEST_USER=$LEAVER
  authorize "$2" "$(login_url "$OIDC_NAME")" >"$W/refused-$1.log" 2>&1; rc=$?
  local fb; fb=$(grep -oE '(kc-feedback-text|alert)[^>]*>[^<]+' "$W/b.html" | sed -E 's/.*>//' | head -1)
  echo "4: $1: authorize rc=$rc, code issued: $([[ -n "$CODE" ]] && echo yes || echo no), forms shown: ${PAGES:-none}, Keycloak says: ${fb:-nothing}"
  (( rc != 0 )) && [[ -z "$CODE" ]] && pass "4: $1: no code was issued" || fail "4: $1: a sign-in was not refused (rc=$rc)"
  # The refusal is Keycloak's own page: the login form shown again with its error, not a redirect, not an authn answer.
  grep -qE 'name="password"' "$W/b.html" && grep -qiE 'disabled|invalid username or password' <<<"$fb" \
    && pass "4: $1: Keycloak's login page refused it ($fb)" || fail "4: $1: not refused by Keycloak's page (feedback '$fb')"
  [[ ",$PAGES," == *,password,* ]] && pass "4: $1: Keycloak asked for the password (the session was not honoured)" || fail "4: $1: forms shown '$PAGES'"
}
refused "reusing the old cookies" "$W/jar-leaver"
refused "a new browser" "$W/jar-leaver-new"
[[ "$("${A[@]}" -n "$NS" get secret "$LEAVER-clientconfig" -o jsonpath='{.metadata.resourceVersion}')" == "$LKC_SECRET_RV" ]] \
  && pass "4: no credential was issued: $LEAVER-clientconfig is unchanged (resourceVersion $LKC_SECRET_RV)" || fail "4: $LEAVER-clientconfig changed after the refusals"
signin "$STAYER" "$W/jar-stayer-2" "$W/login-stayer-2.json" && pass "4: the control person $STAYER signs in at the same moment (/oidc/login 200)" || fail "4: the control person cannot sign in"

########################################################################
step "5. right after: the token and the kubeconfig issued before still work"
probe_token
[[ "$TS" == 403 && "$TR" == stepup_missing ]] && pass "5: the token is still accepted ($TS $TR), $(rel "$(date +%s)" "$T_DISABLE") after the disable" || fail "5: /exchange $TS $TR"
PODS=$("${L[@]}" -n "$TNS" get pods -o name 2>"$W/pods.err" | sort | tr '\n' ' ')
[[ "$PODS" == "pod/ticker-exec pod/ticker-logs " ]] && pass "5: the kubeconfig still works: kubectl get pods answers" || fail "5: get pods: '$PODS' $(head -c 200 "$W/pods.err")"
probe_cert "$W/leaver"
[[ "$CS" == 200 ]] && pass "5: the certificate is still answered 200" || fail "5: apiserver $CS $CR"

########################################################################
step "6+7. polling every ${POLL}s: token end $(utc "$EXP"), certificate end $(utc "$NA"); the streams are watched until $(utc $(( END + OBSERVE )))"
TOK_LA=0 TOK_FR=0 CRT_LA=0 CRT_FR=0       # last accepted / first refused poll, per path (epoch)
TOK_BAD="" CRT_BAD=""                      # anything that is neither the accepted nor the refused answer
PRE_exec="" PRE_logs="" DEAD_exec=0 DEAD_logs=0
next=$(date +%s)
while :; do
  t=$(date +%s)
  probe_token; probe_cert "$W/leaver"
  # the token: accepted = 403 stepup_missing, refused = 401 token_invalid
  if [[ "$TS" == 403 && "$TR" == stepup_missing ]]; then
    (( TOK_FR )) && TOK_BAD+=" accepted again at $t;" || TOK_LA=$t
  elif [[ "$TS" == 401 && "$TR" == token_invalid ]]; then (( TOK_FR )) || TOK_FR=$t
  else TOK_BAD+=" $TS/$TR at $t;"; fi
  # the certificate: accepted = 200, refused = 401 Unauthorized
  if [[ "$CS" == 200 ]]; then
    (( CRT_FR )) && CRT_BAD+=" accepted again at $t;" || CRT_LA=$t
  elif [[ "$CS" == 401 && "$CR" == Unauthorized ]]; then (( CRT_FR )) || CRT_FR=$t
  else CRT_BAD+=" $CS/$CR at $t;"; fi
  line="[$(utc "$t")] cert end $(rel "$t" "$NA"): token $TS/${TR:--}  certificate $CS/${CR:--}"
  for s in exec logs; do
    pid=EXEC_PID; [[ $s == logs ]] && pid=LOGS_PID
    last=$(lastts "$W/$s.out"); alive=dead; kill -0 "${!pid}" 2>/dev/null && alive=alive
    fresh=0; [[ -n "$last" ]] && (( last >= t - 4 )) && fresh=1
    [[ $alive == dead && $(eval echo "\$DEAD_$s") == 0 ]] && printf -v "DEAD_$s" '%s' "$t"
    (( t < NA - 3 )) && { (( fresh )) && [[ $alive == alive ]] && printf -v "PRE_$s" %s ok || printf -v "PRE_$s" %s "$alive,fresh=$fresh"; }
    ago=none; [[ -n "$last" ]] && ago="$(( t - last ))s ago"
    line+="  $s=$alive(last data $ago)"
  done
  echo "$line"
  (( t > END + OBSERVE )) && break
  next=$(( next + POLL )); sl=$(( next - $(date +%s) )); (( sl > 0 )) && sleep "$sl"
done
T_LAST=$t

step "6. the refusals"
for p in token:TOK:"$EXP":"token 401 token_invalid" certificate:CRT:"$NA":"apiserver 401 Unauthorized"; do
  IFS=: read -r name v e what <<<"$p"
  la=$(eval echo "\$${v}_LA"); fr=$(eval echo "\$${v}_FR"); bad=$(eval echo "\$${v}_BAD")
  [[ -z "$bad" ]] && pass "6: the $name was only ever answered with its accepted or its refused answer" || fail "6: the $name: unexpected answers:$bad"
  if (( fr == 0 )); then fail "6: the $name was never refused (last accepted $(rel "$la" "$e") from its end)"; continue; fi
  echo "6: $name: end $(utc "$e"); last accepted $(utc "$la") ($(rel "$la" "$e") from the end); first refused $(utc "$fr") ($(rel "$fr" "$e") from the end, $(rel "$fr" "$T_DISABLE") from the disable): $what"
  (( fr <= e + TOL )) && pass "6: the $name was refused no later than its end + ${TOL}s" || fail "6: the $name was first refused $(rel "$fr" "$e") from its end (tolerance ${TOL}s)"
  (( fr >= e - 5 )) && pass "6: the $name was not refused before its end" || fail "6: the $name was refused early: $(rel "$fr" "$e") from its end"
  (( la >= e - TOL )) && pass "6: the $name was still accepted shortly before its end ($(rel "$la" "$e"))" || fail "6: the $name was last accepted $(rel "$la" "$e") from its end"
done
TOK_FR_V=$TOK_FR CRT_FR_V=$CRT_FR
probe_cert "$W/leaver"; [[ "$CS" == 401 && "$CR" == Unauthorized ]] && pass "6: still refused at the end: 401 Unauthorized" || fail "6: at the end: apiserver $CS $CR"

step "6. the control person, with a fresh sign-in, reaches the cluster"
signin "$STAYER" "$W/jar-stayer-3" "$W/login-stayer-3.json" && pass "6: $STAYER signs in again (/oidc/login 200)" || fail "6: $STAYER cannot sign in after the leaver's end"
if mk_kubeconfig "$W/login-stayer-3.json" "$W/stayer"; then
  probe_cert "$W/stayer"; [[ "$CS" == 200 ]] && pass "6: the control's new certificate is answered 200 by the apiserver" || fail "6: the control's apiserver answer $CS $CR"
  OUT=$(kubectl --kubeconfig "$W/stayer/kubeconfig" -n "$TNS" exec ticker-exec -- echo reachable 2>"$W/stayer-exec.err")
  [[ "$OUT" == reachable ]] && pass "6: the control's kubectl exec works" || fail "6: the control's kubectl exec: '$OUT' $(head -c 200 "$W/stayer-exec.err")"
else fail "6: the control's login response carries no usable certificate"; fi

########################################################################
step "7. the open streams, $(rel "$T_LAST" "$NA") after the certificate's end, and a new exec"
declare -A VERDICT
for s in exec logs; do
  pid=EXEC_PID; [[ $s == logs ]] && pid=LOGS_PID
  pre=$(eval echo "\$PRE_$s"); dead=$(eval echo "\$DEAD_$s"); last=$(lastts "$W/$s.out"); first=$(grep -m1 -E '^[0-9]{10}$' "$W/$s.out")
  if [[ "$pre" != ok ]]; then fail "7: $s: the measurement is impossible: before the certificate's end the stream was '${pre:-never sampled}'"; VERDICT[$s]="not measurable"; continue; fi
  if (( dead == 0 )) && kill -0 "${!pid}" 2>/dev/null && (( last >= T_LAST - 4 )); then
    echo "MEASURED $s: still receiving $(( last - NA )) s after the certificate's end (new timestamps up to $(utc "$last"); watched until $(utc "$T_LAST"), $(( T_LAST - NA )) s after the end; opened at $(utc "$first"))"
    VERDICT[$s]="still receiving $(( last - NA )) s after the certificate's end (watched $(( T_LAST - NA )) s)"
  elif kill -0 "${!pid}" 2>/dev/null; then
    echo "MEASURED $s: connection still open but silent: no new data since $(( last - NA )) s after the certificate's end (last data at $(utc "$last"); watched until $(utc "$T_LAST"))"
    VERDICT[$s]="open but silent since $(( last - NA )) s after the certificate's end"
  else
    wait "${!pid}" 2>/dev/null; rc=$?
    echo "MEASURED $s: ended $(( last - NA )) s after the certificate's end (last data at $(utc "$last"); the poll saw it closed at $(utc "$dead"), $(( dead - NA )) s after the end; kubectl exit status $rc: $(tail -1 "$W/$s.err" | cut -c1-200))"
    VERDICT[$s]="ended $(( last - NA )) s after the certificate's end (last data; exit status $rc)"
  fi
done
"${L[@]}" -n "$TNS" exec ticker-exec -- echo reachable </dev/null >"$W/new-exec.out" 2>"$W/new-exec.err"; rc=$?
NEW_EXEC=$(tail -1 "$W/new-exec.err" | cut -c1-200)
(( rc != 0 )) && grep -q Unauthorized "$W/new-exec.err" && ! grep -qi forbidden "$W/new-exec.err" && [[ ! -s "$W/new-exec.out" ]] \
  && pass "7: a NEW kubectl exec with the leaver's kubeconfig is refused: Unauthorized ($NEW_EXEC)" || fail "7: a new kubectl exec: rc=$rc out '$(head -c 80 "$W/new-exec.out")' err '$NEW_EXEC'"

########################################################################
step "summary"
{
  echo "| What | When (UTC) | Seconds after the disable |"
  echo "|---|---|---|"
  row() { printf '| %s | %s | %s |\n' "$1" "$(utc "$2")" "$(rel "$2" "$T_DISABLE")"; }
  row "leaver signed in" "$LSI_END"
  row "leaver disabled in Keycloak (sessions ended)" "$T_DISABLE"
  row "token exp (recorded at sign-in)" "$EXP"
  row "certificate notAfter (recorded at sign-in)" "$NA"
  (( TOK_FR_V )) && row "token first refused (401 token_invalid)" "$TOK_FR_V"
  (( CRT_FR_V )) && row "kubeconfig first refused (apiserver 401 Unauthorized)" "$CRT_FR_V"
  echo
  echo "Connections opened before the end (watched ${OBSERVE}s past the certificate's end, measured on kind):"
  echo
  echo "- kubectl exec: ${VERDICT[exec]:-n/a}"
  echo "- kubectl logs -f: ${VERDICT[logs]:-n/a}"
} | tee "$W/summary.md"
[[ -n "${GITHUB_STEP_SUMMARY:-}" ]] && { echo "### Leaver access (authn#250): lifetime 10m, measured on kind"; cat "$W/summary.md"; } >> "$GITHUB_STEP_SUMMARY"

if (( ${#FAILS[@]} )); then echo; echo "${#FAILS[@]} FAILED:"; printf '  - %s\n' "${FAILS[@]}"; exit 1; fi
echo; echo "leaver.sh: all checks passed"
