#!/usr/bin/env bash
# "cond && pass || fail" is used on purpose: pass always returns 0. The variables set here are read by the scenario that sources the file.
# shellcheck disable=SC2015,SC2034
# What every scenario of kubectl-krateo-pam needs, sourced by pam-plugin.sh and by scenarios kept in other repositories (the one that owns
# the hop): the kind cluster with Keycloak and authn, the plugin, the Keycloak client and users, the break-glass chart or the hop kit, authn's
# break-glass exchange switched on, the port-forwards, and session(). The env it reads is in the header of pam-plugin.sh.
#
# A scenario is an executable script:
#
#   set -uo pipefail
#   . <authn>/go/authn/hack/e2e/keycloak/pam-setup.sh
#   pam_outer "$0"                             # first run: preflight, then kind.sh, which calls the script back; returns only inside the cluster
#   PAM_USERS="alice=admins,auditors bob=auditors" # <user>=<group>[,<group>...], separated by spaces, each user once: password and OTP of the harness
#   G=my-grant-$(date +%s)                     # the Grant session() asks for; the scenario creates it
#   pam_setup
#   session s1 alice marker
#
# PAM_SESSION_SHELL is the shell session() starts (an executable file); unset, it is pam-session-shell.sh, whose env is in its header.
#
# pam_setup sets: K (kubectl as the cluster's admin), CTX, RUN (the run's directory), BIN (the plugin), CA, ISSUER, SERVER, HAS_HOP, KIT, OTEL_ENDPOINT,
# FAILS, PIDS (ended on exit) and the EXIT trap `cleanup`. authn settings beyond these go in AUTHN_HELM_EXTRA before pam_outer (cluster.sh applies it
# at the first install and the upgrade here keeps it), e.g. '--set audienceExchange.audiences[0].audience=my-audience' for POST /exchange.
PAM_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
PAM_NAME=$(basename "$0")
die() { echo "$PAM_NAME: $*" >&2; exit 1; }

# pam_outer <script>: outside the cluster it checks the tools and ports and hands over to kind.sh (it does not return); inside it does nothing.
# kind.sh builds the cluster and runs cluster.sh, which calls <script> back as SCENARIO with PAM_PLUGIN_INNER=1.
pam_outer() {
  [[ -z "${PAM_PLUGIN_INNER:-}" ]] || return 0
  local script need t
  script=$(cd "$(dirname "$1")" && pwd)/$(basename "$1") || exit 2
  CLUSTER=${CLUSTER:-pam-plugin-e2e}
  [[ "$CLUSTER" == pam-plugin-e2e* ]] || { echo "$PAM_NAME: CLUSTER must start with pam-plugin-e2e (got $CLUSTER)" >&2; exit 2; }
  PAM_E2E_MODE=${PAM_E2E_MODE:-public}
  [[ "$PAM_E2E_MODE" == public || "$PAM_E2E_MODE" == kit ]] || { echo "$PAM_NAME: PAM_E2E_MODE must be public or kit (got $PAM_E2E_MODE)" >&2; exit 2; }
  need="git docker kind kubectl helm curl jq openssl"
  [[ -n "${PLUGIN_BIN:-}" ]] || need="$need go"
  [[ "$PAM_E2E_MODE" == kit && -z "${HOP_KIT_DIR:-}" ]] && need="$need gh"
  for t in $need; do command -v "$t" >/dev/null || { echo "$PAM_NAME: $t is required" >&2; exit 2; }; done
  if (exec 3<>/dev/tcp/127.0.0.1/8250) 2>/dev/null; then echo "$PAM_NAME: 127.0.0.1:8250 is in use: the plugin's callback port (the Keycloak client's redirect URI)" >&2; exit 2; fi
  KC_FRONTEND_PORT=${KC_FRONTEND_PORT:-18086} # below 32768: Linux hands out the ports above it for outgoing connections
  if (exec 3<>/dev/tcp/127.0.0.1/"$KC_FRONTEND_PORT") 2>/dev/null; then echo "$PAM_NAME: 127.0.0.1:$KC_FRONTEND_PORT is in use: Keycloak's frontend port (set KC_FRONTEND_PORT)" >&2; exit 2; fi
  export CLUSTER PAM_E2E_MODE KEEP=${KEEP:-0} WORKDIR=${WORKDIR:-${TMPDIR:-/tmp}/pam-e2e} KC_FRONTEND_PORT
  mkdir -p "$WORKDIR"
  KC_FRONTEND_URL=http://localhost:$KC_FRONTEND_PORT SCENARIO=$script PAM_PLUGIN_INNER=1 exec "$PAM_DIR/kind.sh"
}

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

# pam_setup: runs inside cluster.sh, with its exports (KUBECONFIG, NS, AUTHN_URL, KC_*, REALM, TEST_PASSWORD, TOTP_SEED, ...). Its body is not indented,
# because of the YAML documents in it.
pam_setup() {
local u out got
: "${PAM_USERS:?}" "${G:?}" "${KUBECONFIG:?}" "${NS:?}" "${AUTHN_URL:?}" "${KC_CURL_ARGS:?}" "${REALM:?}" "${CLUSTER:?}" "${KC_FRONTEND_URL:?}" "${AUTHN_CHART:?}" "${WORKDIR:?}"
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
RUN=$WORKDIR/r; BIN=$RUN/kubectl-krateo-pam; CA=$RUN/listener-ca.crt
rm -rf "$RUN"; mkdir -p "$RUN/home" "$RUN/t" "$RUN/otp"
FAILS=()
# shellcheck source=lib.sh
. "$PAM_DIR/lib.sh"
trap cleanup EXIT

step "the plugin (mode $PAM_E2E_MODE)"
if [[ -n "${PLUGIN_BIN:-}" ]]; then cp "$PLUGIN_BIN" "$BIN" && chmod +x "$BIN" || die "PLUGIN_BIN"
else (cd "$(git -C "$PAM_DIR" rev-parse --show-toplevel)/go/kubectl-krateo-pam" && go build -trimpath -o "$BIN" .) || die "go build"; fi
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

step "Keycloak: public client krateo-pam-cli, users $PAM_USERS (<user>=<groups>; password + OTP)"
for u in $PAM_USERS; do
  CLIENT_ID=krateo-pam-cli PUBLIC_CLIENT=true REDIRECT_URI=http://127.0.0.1:8250/callback TEST_USER=${u%%=*} TEST_GROUP=${u#*=} \
    "$PAM_DIR/realm.sh" | tail -3 || die "realm.sh ($u)"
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
# The port-forward stays on the pod it was opened to until that pod is gone, and a pod that stops still serves for a moment.
for _ in $(seq 1 60); do
  [[ $("${K[@]}" -n "$NS" get pods -l app.kubernetes.io/name=authn -o name | wc -l) -eq 1 ]] && break; sleep 2
done
[[ $("${K[@]}" -n "$NS" get pods -l app.kubernetes.io/name=authn -o name | wc -l) -eq 1 ]] || die "the old authn pod is still there"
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
}

# session <name> <user> <marker|checks>: one `kubectl-krateo-pam session --grant $G` as <user>. HOME and TMPDIR are the run's own.
# Sets RC; the output is in $RUN/<name>/{stdout,stderr}, what the shell recorded in the same directory.
RC=0
session() {
  local name=$1 user=$2 mode=$3 d=$RUN/$1 pid n=0
  rm -rf "$d"; mkdir -p "$d"
  env HOME="$RUN/home" TMPDIR="$RUN/t" PAM_E2E_USER="$user" PAM_E2E_OUT="$d" PAM_E2E_SHELL="$mode" PAM_E2E_STATE="$RUN/otp" \
    PAM_E2E_PLUGIN="$BIN" PAM_E2E_CA="$CA" PAM_E2E_HOP="$HAS_HOP" "$BIN" session --grant "$G" --authn "$AUTHN_URL" --issuer "$ISSUER" --server "$SERVER" \
    --oidc-config keycloak-pam --client-id krateo-pam-cli ${CA_ARGS[@]+"${CA_ARGS[@]}"} \
    --browser-command "$PAM_DIR/pam-browser.sh" --shell "${PAM_SESSION_SHELL:-$PAM_DIR/pam-session-shell.sh}" </dev/null >"$d/stdout" 2>"$d/stderr" &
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
