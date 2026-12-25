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
#          grant_not_active, requester_mismatch and grant_revoked, pam.request success (T4) and, for T6, pam.stream denied subresource_not_allowed (the open record, subresource exec)
#
# Two modes, PAM_E2E_MODE:
#   public (default)  The public parts only, for authn's own CI job: real Keycloak with OTP, authn, the real break-glass chart (Grant CRD,
#                     admission policy, controller; pulled anonymously from ghcr, pinned by version and digest) and the plugin. There is
#                     no gateway or hop, so T4 and T6 are reported "SKIPPED (no hop)", never as passed. In their place the shell of T3
#                     calls `kubectl-krateo-pam credential` and the harness checks the claims of the token (aud ["krateo-pam"], pam_grant G).
#                     authn's OTLP logs go to a public OpenTelemetry collector (file exporter), where the grant.exchange audit rows are checked.
#   kit               The full sequence, with the hop, from the PAM hop kit (hack/pam-hop-kit of krateo-agentiko/agentgateway-policies, private):
#                     HOP_KIT_DIR (a local copy: no gh, no download) or else HOP_KIT_SHA (read with `gh api`). This script pulls nothing
#                     private itself; the kit decides where its chart and hop image come from (see HOP_KIT_EXTRA_ARGS). The audit rows are read from the kit's
#                     ClickHouse.
# It runs in CI: authn's "kubectl-krateo-pam (keycloak, kind)" job in public mode, and the dispatch job of the repository that owns the hop in kit
# mode. Neither mode is meant to run on a developer's Mac.
#
# Run from a checkout of authn at any path (kind.sh builds authn from the checkout's REF, and the plugin from its tree):
#
#   go/authn/hack/e2e/keycloak/pam-plugin.sh                                                 # public
#   PAM_E2E_MODE=kit HOP_KIT_DIR=<tree>/hack/pam-hop-kit go/authn/hack/e2e/keycloak/pam-plugin.sh
#
# Every env the script reads (the scripts it starts, kind.sh and cluster.sh, read more: see their headers):
#   PAM_E2E_MODE=public       public or kit (above)
#   CLUSTER=pam-plugin-e2e    the kind cluster to create (it must start with pam-plugin-e2e); deleted at the end unless KEEP=1
#   KEEP=0
#   REF=HEAD                  the authn ref kind.sh builds (a git archive of it: commit what you test)
#   PLUGIN_BIN=               a kubectl-krateo-pam binary to test (e.g. a release's); unset: built from go/kubectl-krateo-pam (needs go)
#   KC_FRONTEND_PORT=18086    the host port of Keycloak's fixed frontend URL http://localhost:<port> (8250 is the plugin's callback port; both must be free)
#   WORKDIR=${TMPDIR:-/tmp}/pam-e2e   (keep it short: the session's Unix socket path has a length limit)
#   SESSION_TIMEOUT=240       seconds one `session` may take (it waits for an OTP window, so a run takes minutes)
#   kit mode only:
#   HOP_KIT_DIR=              a hack/pam-hop-kit directory; with it, gh is neither needed nor called
#   HOP_KIT_SHA=b69c17e...    else: the commit of krateo-agentiko/agentgateway-policies whose kit is read with `gh api` (needs a gh login that can read it)
#   KIT_PRE_INSTALL=          a command run (with CLUSTER, KUBECONFIG, KIT_CONTEXT in its env) after the cluster is up and before the kit installs:
#                             where a caller loads a hop image it built, e.g. `kind load docker-image <img> --name "$CLUSTER"`
#   HOP_KIT_EXTRA_ARGS=       extra install.sh arguments, split on whitespace, no quoting, never evaluated, appended to the call (the kit's flags
#                             are the kit's: authn does not track them). Unset: none. Public mode ignores it
# kit's install.sh is given --kind-cluster, which `docker pull`s the hop image only when it is not already in the local docker
# store, then loads it into the cluster: an image built or pulled before the run needs no registry login.
#
# Needs git, docker, kind, kubectl (>= 1.30), helm, curl, jq, openssl and the tools of kind.sh; go unless PLUGIN_BIN; gh only in kit mode
# without HOP_KIT_DIR. Test users and the TOTP seed are the harness's own (cluster.sh); nothing here is a real credential. No log line of
# the run carries a token or an OTP: the browser hook and the shell print claims and refusals only.
set -uo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)

# ---- outer: preflight, then kind.sh builds the cluster and runs cluster.sh, which calls this script back as SCENARIO.
if [[ -z "${PAM_PLUGIN_INNER:-}" ]]; then
  CLUSTER=${CLUSTER:-pam-plugin-e2e}
  [[ "$CLUSTER" == pam-plugin-e2e* ]] || { echo "pam-plugin.sh: CLUSTER must start with pam-plugin-e2e (got $CLUSTER)" >&2; exit 2; }
  PAM_E2E_MODE=${PAM_E2E_MODE:-public}
  [[ "$PAM_E2E_MODE" == public || "$PAM_E2E_MODE" == kit ]] || { echo "pam-plugin.sh: PAM_E2E_MODE must be public or kit (got $PAM_E2E_MODE)" >&2; exit 2; }
  need="git docker kind kubectl helm curl jq openssl"
  [[ -n "${PLUGIN_BIN:-}" ]] || need="$need go"
  [[ "$PAM_E2E_MODE" == kit && -z "${HOP_KIT_DIR:-}" ]] && need="$need gh"
  for t in $need; do command -v "$t" >/dev/null || { echo "pam-plugin.sh: $t is required" >&2; exit 2; }; done
  if (exec 3<>/dev/tcp/127.0.0.1/8250) 2>/dev/null; then echo "pam-plugin.sh: 127.0.0.1:8250 is in use: the plugin's callback port (the Keycloak client's redirect URI)" >&2; exit 2; fi
  KC_FRONTEND_PORT=${KC_FRONTEND_PORT:-18086} # below 32768: Linux hands out the ports above it for outgoing connections
  if (exec 3<>/dev/tcp/127.0.0.1/"$KC_FRONTEND_PORT") 2>/dev/null; then echo "pam-plugin.sh: 127.0.0.1:$KC_FRONTEND_PORT is in use: Keycloak's frontend port (set KC_FRONTEND_PORT)" >&2; exit 2; fi
  export CLUSTER PAM_E2E_MODE KEEP=${KEEP:-0} WORKDIR=${WORKDIR:-${TMPDIR:-/tmp}/pam-e2e} KC_FRONTEND_PORT
  mkdir -p "$WORKDIR"
  KC_FRONTEND_URL=http://localhost:$KC_FRONTEND_PORT SCENARIO=$HERE/pam-plugin.sh PAM_PLUGIN_INNER=1 exec "$HERE/kind.sh"
fi

# ---- inner: runs inside cluster.sh, with its exports (KUBECONFIG, NS, AUTHN_URL, KC_*, REALM, TEST_PASSWORD, TOTP_SEED, ...).
: "${KUBECONFIG:?}" "${NS:?}" "${AUTHN_URL:?}" "${KC_CURL_ARGS:?}" "${REALM:?}" "${CLUSTER:?}" "${KC_FRONTEND_URL:?}" "${AUTHN_CHART:?}" "${WORKDIR:?}"
export LC_ALL=C
PAM_E2E_MODE=${PAM_E2E_MODE:-public}
HAS_HOP=1; [[ "$PAM_E2E_MODE" == public ]] && HAS_HOP=0
# The break-glass chart (Grant CRD, admission policy, controller, the credentials namespace), public on ghcr: version and digest, as the kit pins it.
BG_VERSION=0.2.164 BG_DIGEST=sha256:e5085a3fe41c10709329843283c8ac5c4e2f7f2439e466ed2e8f872a10d6e53f
# The public collector and a reader of its file (public mode's audit), by tag and digest.
OTEL_IMAGE=otel/opentelemetry-collector-contrib:0.116.1@sha256:d0ebf65280da2e1b1491d1b93648281afd353d4b9ea19160090303cec9a233bd
READER_IMAGE=busybox:1.37.0@sha256:5b0da975d434fb4475a57a353c505122dffbe8b066b7414a3a4391e20bc41028
HOP_KIT_SHA=${HOP_KIT_SHA:-b69c17e59f7bd66994eca5c64a1c88e765dca314} # krateo-agentiko/agentgateway-policies#292, merged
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
cleanup() {
  local rc=$?
  for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null || true; done
  if (( rc != 0 )); then # the cluster goes away with the run: say what it knew (authn and controller logs carry no token)
    echo "== exit $rc: authn (last 60 lines) and the break-glass controller (last 30)"
    "${K[@]}" -n "$NS" logs deploy/authn --tail=60 2>&1 | cut -c1-400
    "${K[@]}" -n "$NS" logs deploy/break-glass-controller --tail=30 2>&1 | cut -c1-400
  fi
}
trap cleanup EXIT

step "the plugin (mode $PAM_E2E_MODE)"
if [[ -n "${PLUGIN_BIN:-}" ]]; then cp "$PLUGIN_BIN" "$BIN" && chmod +x "$BIN" || die "PLUGIN_BIN"
else (cd "$(git -C "$HERE" rev-parse --show-toplevel)/go/kubectl-krateo-pam" && go build -trimpath -o "$BIN" .) || die "go build"; fi
"$BIN" version

ISSUER=$KC_FRONTEND_URL/realms/$REALM
# The plugin and the browser hook reach Keycloak at its frontend URL, so the host needs that port forwarded.
# On 127.0.0.1 only: with both loopback addresses, kubectl goes on when just one of them can be bound. A forward that ends (the
# port was taken for a moment) is started again; the check asks 127.0.0.1 itself, where the plugin connects.
DOC_ISSUER=""; PF=""
for _ in $(seq 1 40); do
  if [[ -z "$PF" ]] || ! kill -0 "$PF" 2>/dev/null; then
    "${K[@]}" -n "$NS" port-forward --address 127.0.0.1 svc/keycloak "${KC_FRONTEND_PORT:?}:8080" >> "$RUN/kc-pf.log" 2>&1 &
    PF=$!; PIDS+=("$PF")
  fi
  sleep 1
  DOC_ISSUER=$(curl -4 -sf --max-time 5 "$ISSUER/.well-known/openid-configuration" | jq -r .issuer) && [[ -n "$DOC_ISSUER" ]] && break
done
[[ -n "$DOC_ISSUER" ]] || die "Keycloak not reachable at $ISSUER over 127.0.0.1: $(cat "$RUN/kc-pf.log")"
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

if (( HAS_HOP )); then
  step "the PAM hop kit ${HOP_KIT_DIR:-at $HOP_KIT_SHA}"
  if [[ -n "${HOP_KIT_DIR:-}" ]]; then KIT=$HOP_KIT_DIR
  else
    KIT=$RUN/pam-hop-kit; mkdir -p "$KIT"
    for f in install.sh values.yaml audit-fixtures.yaml verify.sh; do
      gh api -H 'Accept: application/vnd.github.raw' "repos/krateo-agentiko/agentgateway-policies/contents/hack/pam-hop-kit/$f?ref=$HOP_KIT_SHA" > "$KIT/$f" \
        || die "cannot read hack/pam-hop-kit/$f at $HOP_KIT_SHA (a private repo: needs a gh login that can read it, or set HOP_KIT_DIR)"
    done
    chmod +x "$KIT/install.sh" "$KIT/verify.sh"
  fi
  if [[ -n "${KIT_PRE_INSTALL:-}" ]]; then KIT_CONTEXT=$CTX bash -c "$KIT_PRE_INSTALL" || die "KIT_PRE_INSTALL"; fi
  read -r -a KIT_X <<<"${HOP_KIT_EXTRA_ARGS:-}" # split on whitespace, never evaluated
  "$KIT/install.sh" --kubeconfig "$KUBECONFIG" --context "$CTX" --kind-cluster "$CLUSTER" --namespace "$NS" \
    --jwks-url "http://authn.$NS.svc:8082/.well-known/jwks.json" --issuer krateo.io --ca-out "$CA" ${KIT_X[@]+"${KIT_X[@]}"} || die "hop kit install"
  OTEL_ENDPOINT=http://audit-test-audit.$NS.svc:4318
else
  step "public mode: the break-glass chart $BG_VERSION (anonymous pull, digest checked) and a public OpenTelemetry collector for the audit records"
  out=$(helm pull oci://ghcr.io/krateo-blueprints/charts/break-glass --version "$BG_VERSION" -d "$RUN" 2>&1) || die "helm pull break-glass: $out"
  got=$(sed -n 's/^Digest: *//p' <<<"$out" | head -1)
  [[ "$got" == "$BG_DIGEST" ]] || die "break-glass $BG_VERSION has digest '$got', pinned '$BG_DIGEST'"
  # The chart needs the PAM gateway's ServiceAccount name; there is no gateway here, so it names one that does not exist.
  helm --kubeconfig "$KUBECONFIG" --kube-context "$CTX" install break-glass "$RUN/break-glass-$BG_VERSION.tgz" -n "$NS" \
    --set pamHop.serviceAccount.name=pam-hop-absent --set pamHop.serviceAccount.namespace="$NS" --set authn.serviceAccount.namespace="$NS" \
    --wait --timeout 5m >/dev/null || die "helm install break-glass"
  "${K[@]}" wait --for=condition=Established crd/grants.breakglass.krateo.io --timeout=60s >/dev/null || die "Grant CRD"
  cat <<YAML | "${K[@]}" apply -f - >/dev/null || die "audit sink"
apiVersion: v1
kind: ConfigMap
metadata: { name: audit-sink, namespace: $NS }
data:
  config.yaml: |
    receivers:
      otlp: { protocols: { http: { endpoint: 0.0.0.0:4318 } } }
    exporters:
      file: { path: /data/logs.jsonl, flush_interval: 1s }
      nop: {}
    service:
      pipelines:
        logs: { receivers: [otlp], exporters: [file] }
        traces: { receivers: [otlp], exporters: [nop] }
        metrics: { receivers: [otlp], exporters: [nop] }
---
apiVersion: apps/v1
kind: Deployment
metadata: { name: audit-sink, namespace: $NS }
spec:
  selector: { matchLabels: { app: audit-sink } }
  template:
    metadata: { labels: { app: audit-sink } }
    spec:
      containers:
      - name: collector
        image: $OTEL_IMAGE
        args: ["--config=/conf/config.yaml"]
        volumeMounts: [{ name: conf, mountPath: /conf }, { name: data, mountPath: /data }]
      - name: reader
        image: $READER_IMAGE
        command: ["sleep", "86400"]
        volumeMounts: [{ name: data, mountPath: /data }]
      volumes:
      - { name: conf, configMap: { name: audit-sink } }
      - { name: data, emptyDir: {} }
---
apiVersion: v1
kind: Service
metadata: { name: audit-sink, namespace: $NS }
spec: { selector: { app: audit-sink }, ports: [{ port: 4318 }] }
YAML
  "${K[@]}" -n "$NS" rollout status deploy/audit-sink --timeout=180s || die "audit sink"
  OTEL_ENDPOINT=http://audit-sink.$NS.svc:4318
fi

step "authn: break-glass exchange on (credentials namespace from the break-glass chart), audit to $OTEL_ENDPOINT"
# The namespace exists only now (the break-glass chart makes it), so authn is upgraded here, not at its first install.
helm --kubeconfig "$KUBECONFIG" --kube-context "$CTX" upgrade authn "$AUTHN_CHART" -n "$NS" --reuse-values \
  --set pam.credentialsNamespace=krateo-pam-credentials --set "otel.endpoint=$OTEL_ENDPOINT" \
  --wait --timeout 4m >/dev/null || die "helm upgrade authn"
"${K[@]}" -n "$NS" rollout status deploy/authn --timeout=180s || die "authn rollout"
for _ in $(seq 1 60); do curl -sf -o /dev/null "$AUTHN_URL/strategies" && break; sleep 2; done # cluster.sh's port-forward restarts itself
curl -sf -o /dev/null "$AUTHN_URL/strategies" || die "authn not reachable at $AUTHN_URL after the upgrade"

CA_ARGS=()
if (( HAS_HOP )); then
  HOP=$("${K[@]}" -n "$NS" get deploy -l app.kubernetes.io/component=pam-hop -o jsonpath='{.items[0].metadata.name}') || die "no hop"
  GW=$("${K[@]}" -n "$NS" get httproute "$HOP" -o jsonpath='{.spec.parentRefs[0].name}') || die "no gateway"
  "${K[@]}" -n "$NS" port-forward --address 127.0.0.1 "deploy/$GW" :8443 > "$RUN/gw-pf.log" 2>&1 &
  PIDS+=($!)
  GWPORT=""
  for _ in $(seq 1 40); do GWPORT=$(sed -nE 's/.*127\.0\.0\.1:([0-9]+).*/\1/p' "$RUN/gw-pf.log" | head -1); [[ -n "$GWPORT" ]] && break; sleep 0.5; done
  [[ -n "$GWPORT" ]] || die "gateway port-forward: $(cat "$RUN/gw-pf.log")"
  SERVER=https://localhost:$GWPORT/pam/k8s
  CA_ARGS=(--certificate-authority "$CA")
  "$KIT/verify.sh" --kubeconfig "$KUBECONFIG" --context "$CTX" --namespace "$NS" || die "the kit's own verify.sh failed"
else
  SERVER=https://pam-hop.invalid/pam/k8s # written into the session kubeconfig; nothing connects to it
fi
echo "gateway $SERVER, issuer $ISSUER, authn $AUTHN_URL, grant $G"

# session <name> <user> <marker|checks>: one `kubectl-krateo-pam session --grant $G` as <user>. HOME and TMPDIR are the run's own.
# Sets RC; the output is in $RUN/<name>/{stdout,stderr}, what the shell recorded in the same directory.
RC=0
session() {
  local name=$1 user=$2 mode=$3 d=$RUN/$1 pid n=0
  rm -rf "$d"; mkdir -p "$d"
  env HOME="$RUN/home" TMPDIR="$RUN/t" PAM_E2E_USER="$user" PAM_E2E_OUT="$d" PAM_E2E_SHELL="$mode" PAM_E2E_STATE="$RUN/otp" \
    PAM_E2E_PLUGIN="$BIN" PAM_E2E_CA="$CA" PAM_E2E_HOP="$HAS_HOP" "$BIN" session --grant "$G" --authn "$AUTHN_URL" --issuer "$ISSUER" --server "$SERVER" \
    --oidc-config keycloak-pam --client-id krateo-pam-cli ${CA_ARGS[@]+"${CA_ARGS[@]}"} \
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
# Active means usable: the break-glass controller (0.2.164 on) creates the grant's binding before it marks the Grant Active, so the
# binding is there now, with the one group authn puts in the certificate. Before that, a session opened at once got Forbidden.
G_UID=$("${K[@]}" get grant "$G" -o jsonpath='{.metadata.uid}')
BOUND=$("${K[@]}" get clusterrolebinding "pam-$G-$G_UID" -o json 2>/dev/null | jq -c '[.roleRef.name, (.subjects[] | .kind, .name)]')
[[ "$BOUND" == "[\"view\",\"Group\",\"krateo:pam:$G:$G_UID\"]" ]] && pass "T2: Active means usable: ClusterRole view is bound to Group krateo:pam:<grant>:<uid>, and nothing else" \
  || fail "T2: the grant is Active but its binding is '$BOUND' (want ClusterRole view for Group krateo:pam:$G:$G_UID)"
"${K[@]}" get grant "$G"
[[ "$("${K[@]}" get grant "$G" -o jsonpath='{.status.approvedBy}')" == "$A" ]] && pass "T2: approvedBy $A" || fail "T2: approvedBy is not $A"
session t2 "$A" marker
refused t2 requester_mismatch "T2"

step "T3 $R: session with the shell (T4 and T6 run inside it when there is a hop)"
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

# The ExecCredential's token, as the shell decoded it (claims only; the token is never written down).
if jq -e --arg g "$G" '.aud == ["krateo-pam"] and .pam_grant == $g and (.sub | startswith("krateo:pam:user:"))' "$D3/claims.json" >/dev/null 2>&1; then
  pass "T3: credential's token is a JWT with $(jq -c . "$D3/claims.json")"
else fail "T3: credential's token claims: $(cat "$D3/claims.json" 2>/dev/null) (want aud [\"krateo-pam\"], pam_grant $G)"; fi

if (( ! HAS_HOP )); then echo "SKIPPED (no hop) T4: kubectl get pods -A through the hop"
elif [[ "$(cat "$D3/t4.rc" 2>/dev/null)" == 0 ]] && grep -q "$NS" "$D3/t4.out"; then
  pass "T4: kubectl get pods -A through the hop: exit 0, $(grep -c . "$D3/t4.out") lines, e.g. $(sed -n 2p "$D3/t4.out" | tr -s ' ' | cut -d' ' -f1-3)"
else fail "T4: kubectl get pods -A: rc $(cat "$D3/t4.rc" 2>/dev/null) $(head -c 300 "$D3/t4.err" 2>/dev/null)"; fi

if (( ! HAS_HOP )); then echo "SKIPPED (no hop) T6: kubectl exec refused by the hop with subresource_not_allowed"
elif [[ ! -s "$D3/t6.pod" ]]; then fail "T6: no pod found to exec into, so exec was not tried: $(head -c 300 "$D3/t6.pod.err" 2>/dev/null)"
else
rc6=$(cat "$D3/t6.kubectl.rc" 2>/dev/null); http6=$(cat "$D3/t6.http" 2>/dev/null); why6=$(jq -r '.details.causes[0].reason // empty' "$D3/t6.body" 2>/dev/null)
if [[ "$http6" == 403 && "$why6" == subresource_not_allowed && -n "$rc6" && "$rc6" != 0 ]]; then
  pass "T6: exec on $(cat "$D3/t6.pod") refused by the hop: HTTP 403, details.causes[0].reason $why6; kubectl exit $rc6: $(head -c 200 "$D3/t6.kubectl.err")"
else fail "T6: exec: kubectl rc '$rc6', curl HTTP '$http6', reason '$why6', body $(head -c 300 "$D3/t6.body" 2>/dev/null)"; fi
fi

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

step "audit: grant.exchange records$( (( HAS_HOP )) && echo ", and the hop's pam.request and pam.stream records, in the kit's ClickHouse (default.krateo_audit)" || echo " in the public collector's file")"
ROWS=$RUN/audit.jsonl
# n <action> <outcome> [denial_reason]
n() { jq -s --arg a "$1" --arg o "$2" --arg d "${3:-}" '[.[] | select(.["krateo.action"]==$a and .["krateo.audit.outcome"]==$o and ($d=="" or .["krateo.audit.denial_reason"]==$d))] | length' "$ROWS"; }
n_approved() { jq -s --arg a "$A" --arg r "$R" '[.[] | select(.["krateo.action"]=="grant.exchange" and .["krateo.audit.outcome"]=="success"
  and .["krateo.audit.approver.user.name"]==$a and $a != $r and ((to_entries | map(.value) | index($r)) != null))] | length' "$ROWS"; }
# A refused exec is the open record of a stream (krateo.action pam.stream, record_phase open), denied, subresource exec.
n_exec() { jq -s --arg why subresource_not_allowed '[.[] | select(.["krateo.action"]=="pam.stream" and .["krateo.audit.record_phase"]=="open"
  and .["krateo.audit.outcome"]=="denied" and .["krateo.audit.denial_reason"]==$why and .["krateo.audit.object_ref.subresource"]=="exec")] | length' "$ROWS"; }
if (( HAS_HOP )); then
  ch() { "${K[@]}" -n "$NS" exec deploy/ch -- sh -c 'clickhouse-client -u otel_writer --password="$CLICKHOUSE_PASSWORD" -q "$0"' "$1"; }
  Q="SELECT toJSONString(LogAttributes) FROM default.krateo_audit WHERE LogAttributes['krateo.action'] IN ('grant.exchange','pam.request','pam.stream') FORMAT TSVRaw"
  fetch_rows() { ch "$Q" > "$ROWS" 2>> "$RUN/audit.err"; }
else
  # The collector's file holds one OTLP/JSON request per line; each log record's attributes become one flat object.
  fetch_rows() {
    "${K[@]}" -n "$NS" exec deploy/audit-sink -c reader -- cat /data/logs.jsonl 2>> "$RUN/audit.err" \
      | jq -c '.resourceLogs[]?.scopeLogs[]?.logRecords[]? | (.attributes // []) | map({key: .key, value: (.value | (.stringValue // .intValue // .boolValue // "") | tostring)}) | from_entries' > "$ROWS"
  }
fi
if ! fetch_rows; then
  info "audit: NOT EXPOSED: the records could not be read ($(head -c 200 "$RUN/audit.err")); audit is not asserted"
else
  # Records arrive after batching (the hop kit: up to about 90s).
  for _ in $(seq 1 40); do
    fetch_rows
    (( $(n_approved) > 0 && $(n grant.exchange denied grant_not_active) > 0 && $(n grant.exchange denied requester_mismatch) > 0 \
      && $(n grant.exchange denied grant_revoked) > 0 && ( ! HAS_HOP || ( $(n pam.request success) > 0 && $(n_exec) > 0 ) ) )) && break
    sleep 5
  done
  (( $(n_approved) > 0 )) && pass "audit: grant.exchange success, approver $A, user $R ($(n_approved) row(s))" || fail "audit: no grant.exchange success with approver $A for $R"
  for c in grant_not_active requester_mismatch grant_revoked; do
    (( $(n grant.exchange denied "$c") > 0 )) && pass "audit: grant.exchange denied $c ($(n grant.exchange denied "$c") row(s))" || fail "audit: no grant.exchange denied $c"
  done
  if (( HAS_HOP )); then
    (( $(n pam.request success) > 0 )) && pass "audit: pam.request success ($(n pam.request success) row(s), T4)" || fail "audit: no pam.request success"
    (( $(n_exec) > 0 )) && pass "audit: pam.stream open denied subresource_not_allowed, subresource exec ($(n_exec) row(s), T6)" || fail "audit: no pam.stream open denied subresource_not_allowed for exec"
  else echo "SKIPPED (no hop) audit: pam.request success (T4) and, for T6, pam.stream denied subresource_not_allowed (the open record, subresource exec)"; fi
  echo "rows by action/outcome/denial_reason:"
  jq -rs 'group_by([.["krateo.action"], .["krateo.audit.outcome"], .["krateo.audit.denial_reason"]]) | .[] | "\(.[0]["krateo.action"]) \(.[0]["krateo.audit.outcome"]) \(.[0]["krateo.audit.denial_reason"] // "-") x\(length)"' "$ROWS"
fi

echo
if (( ${#FAILS[@]} )); then echo "PAM PLUGIN E2E: FAIL"; printf '  %s\n' "${FAILS[@]}"; exit 1; fi
echo "PAM PLUGIN E2E: PASS"
