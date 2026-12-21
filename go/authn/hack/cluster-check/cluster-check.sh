#!/usr/bin/env bash
# Can this Kubernetes cluster run authn? Run it BEFORE authn is installed.
#
#   cluster-check.sh --context <kubectl context> [options]
#
# It needs kubectl and openssl, and an explicit --context: it never reads or
# changes the current context. See README.md in this directory.
#
# A wrong PASS is the worst outcome, so: a check that could not run is a FAIL,
# one failure does not stop the others, and the verdict is PASS only when every
# check recorded a PASS. It works with bash 3.2 (macOS) and GNU/BSD userland.
# shellcheck disable=SC2329 # the checks are run by name from run_check
set -uo pipefail
export LC_ALL=C

DEFAULT_IMAGE=registry.k8s.io/e2e-test-images/agnhost:2.68.0
DEFAULT_TLS_IMAGE=docker.io/curlimages/curl:8.24.0
CHECK_IDS="C0 C1 C2 C3 C4 C5 C6"
EXPECTED_PASSES=7

CTX=""
CERT_TTL=24h
IMAGE=$DEFAULT_IMAGE
TLS_IMAGE=$DEFAULT_TLS_IMAGE
TIMEOUT=120s
KEEP=0

usage() {
  cat <<EOF
Usage: cluster-check.sh --context <name> [options]

Answers "can this cluster run authn?" before authn is installed. Creates a
temporary namespace, a CertificateSigningRequest and a few small pods, checks,
and removes them.

  --context <name>    the kubectl context to check (required; the current
                      context is never used or changed)
  --cert-ttl <dur>    the certificate lifetime authn will request
                      (default 24h; h, m and s, e.g. 24h, 90m, 1h30m; at least 10m)
  --image <ref>       test image for the network checks, needs /agnhost
                      (default $DEFAULT_IMAGE)
  --tls-image <ref>   image with curl, for the apiserver-name check
                      (default $DEFAULT_TLS_IMAGE)
  --timeout <dur>     how long each wait lasts (default 120s)
  --keep              leave the namespace and the CSR in the cluster, and say which
  --help              this text

Exit status: 0 only if every check passed; 1 if any failed; 2 on a usage error.
EOF
}

die_usage() { echo "cluster-check.sh: $*" >&2; echo "try --help" >&2; exit 2; }

# parse_duration 1h30m -> seconds on stdout; nonzero if it is not h/m/s units.
parse_duration() {
  local s=$1 total=0 n u
  [[ $s =~ ^([0-9]+[hms])+$ ]] || return 1
  while [[ -n $s ]]; do
    [[ $s =~ ^([0-9]+)([hms])(.*)$ ]] || return 1
    n=${BASH_REMATCH[1]} u=${BASH_REMATCH[2]} s=${BASH_REMATCH[3]}
    case $u in
      h) total=$((total + 10#$n * 3600)) ;;
      m) total=$((total + 10#$n * 60)) ;;
      s) total=$((total + 10#$n)) ;;
    esac
  done
  echo "$total"
}

while [[ $# -gt 0 ]]; do
  case $1 in
    --context) [[ $# -ge 2 ]] || die_usage "--context needs a value"; CTX=$2; shift 2 ;;
    --context=*) CTX=${1#*=}; shift ;;
    --cert-ttl) [[ $# -ge 2 ]] || die_usage "--cert-ttl needs a value"; CERT_TTL=$2; shift 2 ;;
    --cert-ttl=*) CERT_TTL=${1#*=}; shift ;;
    --image) [[ $# -ge 2 ]] || die_usage "--image needs a value"; IMAGE=$2; shift 2 ;;
    --image=*) IMAGE=${1#*=}; shift ;;
    --tls-image) [[ $# -ge 2 ]] || die_usage "--tls-image needs a value"; TLS_IMAGE=$2; shift 2 ;;
    --tls-image=*) TLS_IMAGE=${1#*=}; shift ;;
    --timeout) [[ $# -ge 2 ]] || die_usage "--timeout needs a value"; TIMEOUT=$2; shift 2 ;;
    --timeout=*) TIMEOUT=${1#*=}; shift ;;
    --keep) KEEP=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) die_usage "unknown argument: $1" ;;
  esac
done

[[ -n $CTX ]] || die_usage "--context is required: name the cluster to check; the current context is never used"
TTL_SECS=$(parse_duration "$CERT_TTL") || die_usage "--cert-ttl '$CERT_TTL': use h, m and s units, e.g. 24h or 90m"
[[ $TTL_SECS -ge 600 ]] || die_usage "--cert-ttl '$CERT_TTL': the API refuses a CSR lifetime under 10m"
WAIT_SECS=$(parse_duration "$TIMEOUT") || die_usage "--timeout '$TIMEOUT': use h, m and s units, e.g. 120s"
[[ $WAIT_SECS -ge 1 ]] || die_usage "--timeout must be at least 1s"
command -v kubectl >/dev/null 2>&1 || die_usage "kubectl not found in PATH"
command -v openssl >/dev/null 2>&1 || die_usage "openssl not found in PATH"
kubectl config get-contexts -o name 2>/dev/null | grep -Fxq -- "$CTX" || die_usage "no kubectl context named '$CTX'"

# Every kubectl call names the context. Nothing here uses the current one.
kc() { kubectl --context "$CTX" --request-timeout=30s "$@"; }

RAND=$(openssl rand -hex 4) || die_usage "openssl rand failed"
NAME=authn-cluster-check-$RAND
GROUP=authn-cluster-check
NS=$NAME
SA=check
CSR_CREATED=0
NS_CREATED=0
CLEANED=0
VERDICT_PRINTED=0

umask 077
WORK=$(mktemp -d "${TMPDIR:-/tmp}/authn-cluster-check.XXXXXX") || die_usage "cannot create a temporary directory"
chmod 700 "$WORK"

NPASS=0
NFAIL=0
NRESULTS=0

pass() { NPASS=$((NPASS + 1)); NRESULTS=$((NRESULTS + 1)); echo "PASS $1 $2"; }
fail() { NFAIL=$((NFAIL + 1)); NRESULTS=$((NRESULTS + 1)); echo "FAIL $1 $2"; }

# first_line: the first line of its stdin, cut to 300 characters (kubectl errors can be long).
first_line() { head -n 1 | cut -c 1-300; }

# cleanup removes what this run created and the temporary directory (and with it
# the private key). It runs once, before the verdict, and again from the EXIT
# trap if the run was cut short.
cleanup() {
  [[ $CLEANED -eq 1 ]] && return 0
  CLEANED=1
  if [[ $KEEP -eq 1 ]]; then
    echo "KEPT (--keep), remove them yourself when done:"
    [[ $NS_CREATED -eq 1 ]] && echo "  kubectl --context $CTX delete namespace $NS"
    [[ $CSR_CREATED -eq 1 ]] && echo "  kubectl --context $CTX delete certificatesigningrequest $NAME"
  else
    if [[ $NS_CREATED -eq 1 ]]; then
      # The wait outlives kc's 30s request timeout, which would cut its watch and warn about a namespace that is only slow to go.
      kc delete namespace "$NS" --ignore-not-found --wait=true --timeout=90s --request-timeout=100s >/dev/null 2>&1 \
        || echo "WARNING: could not delete namespace $NS; delete it yourself: kubectl --context $CTX delete namespace $NS"
    fi
    if [[ $CSR_CREATED -eq 1 ]]; then
      kc delete certificatesigningrequest "$NAME" --ignore-not-found --wait=false >/dev/null 2>&1 \
        || echo "WARNING: could not delete CSR $NAME; delete it yourself: kubectl --context $CTX delete certificatesigningrequest $NAME"
    fi
  fi
  rm -rf "$WORK"
}

# shellcheck disable=SC2329 # run by the EXIT trap
on_exit() {
  cleanup
  if [[ $VERDICT_PRINTED -eq 0 ]]; then
    echo "the run was cut short before every check finished"
    echo "CLUSTER CHECK: FAIL"
  fi
}
trap on_exit EXIT
trap 'exit 130' INT
trap 'exit 143' TERM HUP

# ---------------------------------------------------------------- helpers

now() { date +%s; }

# apply_yaml: stdin -> kubectl apply (stdout/stderr first line returned on failure)
apply_yaml() { kc apply -f - 2>&1; }

# ensure_ns creates the temporary namespace and its ServiceAccount once.
# The namespace enforces the "restricted" Pod Security level, so a pod of ours
# that is not restricted-compliant is refused rather than quietly allowed.
NS_STATE=untried   # untried | ok | failed
NS_ERR=""
ensure_ns() {
  [[ $NS_STATE != untried ]] && return 0
  NS_CREATED=1
  local out
  if ! out=$(cat <<EOF | apply_yaml
apiVersion: v1
kind: Namespace
metadata:
  name: $NS
  labels:
    app.kubernetes.io/managed-by: authn-cluster-check
    pod-security.kubernetes.io/enforce: restricted
---
apiVersion: v1
kind: ServiceAccount
metadata:
  name: $SA
  namespace: $NS
EOF
  ); then
    NS_STATE=failed
    NS_ERR=$(printf '%s\n' "$out" | first_line)
    return 1
  fi
  NS_STATE=ok
}

# pod_yaml <name> <image> <labels as 'k: v' lines, 4-space indent> <args as a yaml flow list>
pod_yaml() {
  local name=$1 image=$2 labels=$3 args=$4
  cat <<EOF
apiVersion: v1
kind: Pod
metadata:
  name: $name
  namespace: $NS
  labels:
$labels
spec:
  serviceAccountName: $SA
  restartPolicy: Never
  terminationGracePeriodSeconds: 1
  securityContext:
    runAsNonRoot: true
    runAsUser: 65534
    runAsGroup: 65534
    seccompProfile:
      type: RuntimeDefault
  containers:
    - name: main
      image: $image
      args: $args
      securityContext:
        allowPrivilegeEscalation: false
        readOnlyRootFilesystem: true
        capabilities:
          drop: ["ALL"]
      resources:
        requests:
          cpu: 10m
          memory: 16Mi
        limits:
          memory: 64Mi
EOF
}

# wait_pods_ready <pod>...: 0 when all are Ready; else 1 with WAIT_ERR set
# (an image that cannot be pulled and a pod that is not admitted are named).
WAIT_ERR=""
wait_pods_ready() {
  local deadline p phase waiting
  deadline=$(( $(now) + WAIT_SECS ))
  while :; do
    local all=1
    for p in "$@"; do
      phase=$(kc -n "$NS" get pod "$p" -o jsonpath='{.status.phase}' 2>/dev/null)
      waiting=$(kc -n "$NS" get pod "$p" -o jsonpath='{.status.containerStatuses[0].state.waiting.reason}' 2>/dev/null)
      case $waiting in
        ErrImagePull|ImagePullBackOff|InvalidImageName|CreateContainerConfigError|CreateContainerError)
          WAIT_ERR="pod $p cannot start: $waiting ($(kc -n "$NS" get pod "$p" -o jsonpath='{.status.containerStatuses[0].state.waiting.message}' 2>/dev/null | cut -c 1-200))"
          return 1 ;;
      esac
      if [[ $phase == Failed ]]; then WAIT_ERR="pod $p failed"; return 1; fi
      if [[ $(kc -n "$NS" get pod "$p" -o jsonpath='{.status.conditions[?(@.type=="Ready")].status}' 2>/dev/null) != True ]]; then all=0; fi
    done
    [[ $all -eq 1 ]] && return 0
    if [[ $(now) -ge $deadline ]]; then WAIT_ERR="pods not Ready within ${TIMEOUT}"; return 1; fi
    sleep 2
  done
}

# probe <pod> <host:port> -> 0 connected, 1 refused/blocked (the command ran and
# its connect failed), 2 could not run the probe at all (exec refused, no pod...).
probe() {
  local out rc
  out=$(kc -n "$NS" exec "$1" -c main -- /agnhost connect --timeout=3s "$2" 2>&1)
  rc=$?
  [[ $rc -eq 0 ]] && return 0
  if printf '%s' "$out" | grep -q 'command terminated with exit code 1$' \
     && ! printf '%s' "$out" | grep -qiE 'OCI runtime|no such file|not found|executable file'; then
    return 1
  fi
  PROBE_ERR=$(printf '%s\n' "$out" | first_line)
  return 2
}
PROBE_ERR=""

# ---------------------------------------------------------------- the plan

cat <<EOF
authn cluster check
  context            $CTX
  requested cert TTL $CERT_TTL ($TTL_SECS s)
  test image         $IMAGE
  tls test image     $TLS_IMAGE
  per-wait timeout   $TIMEOUT

It will create, and remove at the end (unless --keep):
  - one CertificateSigningRequest $NAME (signer kubernetes.io/kube-apiserver-client)
  - one namespace $NS (Pod Security "restricted") with a ServiceAccount, three
    small pods that serve or connect on TCP 8080, one pod that calls the
    apiserver's in-cluster name, and one NetworkPolicy
  - a service-account token for audience "authn", and two TokenReviews (not stored)
Nothing is installed, no RBAC is granted to the test certificate, and the
private key stays in a private temporary directory that is deleted on exit.

EOF

# ---------------------------------------------------------------- C0

C0_OK=0
echo "checking the cluster (context $CTX)..."
if ver=$(kc get --raw /version 2>&1); then
  gv=$(printf '%s' "$ver" | grep -o '"gitVersion": *"[^"]*"' | head -n 1 | sed 's/.*: *//; s/"//g')
  pass C0 "apiserver-reachable: the context answers (server ${gv:-version unknown})"
  C0_OK=1
else
  fail C0 "apiserver-reachable: the context does not answer: $(printf '%s\n' "$ver" | first_line). Nothing else can be checked; authn needs the apiserver."
fi

not_run() { fail "$1" "$2: could not run: $3"; }

# ---------------------------------------------------------------- C1

KEY=$WORK/key.pem
CRT=$WORK/crt.pem
C1_OK=0
T_CSR=0

check_c1() {
  local out csrb64 deadline cert conds
  if [[ $C0_OK -ne 1 ]]; then not_run C1 csr-signing "the apiserver is unreachable (C0)"; return; fi
  if ! openssl req -new -newkey rsa:2048 -nodes -keyout "$KEY" -subj "/O=$GROUP/CN=$NAME" -out "$WORK/csr.pem" >/dev/null 2>&1; then
    not_run C1 csr-signing "openssl could not create a key and a certificate request"; return
  fi
  csrb64=$(openssl base64 -A -in "$WORK/csr.pem") || { not_run C1 csr-signing "cannot encode the request"; return; }
  T_CSR=$(now)
  CSR_CREATED=1
  if ! out=$(cat <<EOF | kc create -f - 2>&1
apiVersion: certificates.k8s.io/v1
kind: CertificateSigningRequest
metadata:
  name: $NAME
  labels:
    app.kubernetes.io/managed-by: authn-cluster-check
spec:
  request: $csrb64
  signerName: kubernetes.io/kube-apiserver-client
  expirationSeconds: $TTL_SECS
  usages: ["client auth"]
EOF
  ); then
    fail C1 "csr-signing: the CertificateSigningRequest was refused: $(printf '%s\n' "$out" | first_line). authn creates one per login; it would fail every login. (Is the caller allowed to create certificatesigningrequests, and does an admission policy refuse the signer or the lifetime?)"
    return
  fi
  if ! out=$(kc certificate approve "$NAME" 2>&1); then
    fail C1 "csr-signing: approval was refused: $(printf '%s\n' "$out" | first_line). authn approves its own CSRs, so its ServiceAccount needs the same right (update on certificatesigningrequests/approval and approve on signers kubernetes.io/kube-apiserver-client); the chart grants it, but a policy that blocks approval would break every login."
    return
  fi
  deadline=$(( $(now) + WAIT_SECS ))
  while :; do
    cert=$(kc get csr "$NAME" -o jsonpath='{.status.certificate}' 2>/dev/null)
    if [[ -n $cert ]]; then
      if printf '%s' "$cert" | openssl base64 -d -A -out "$CRT" 2>/dev/null && openssl x509 -in "$CRT" -noout >/dev/null 2>&1; then
        C1_OK=1
        pass C1 "csr-signing: the signer kubernetes.io/kube-apiserver-client issued a certificate for the approved request"
      else
        fail C1 "csr-signing: the CSR carries a certificate that is not a valid x509 certificate"
      fi
      return
    fi
    conds=$(kc get csr "$NAME" -o jsonpath='{range .status.conditions[*]}{.type}{"|"}{.status}{"|"}{.reason}{"|"}{.message}{"\n"}{end}' 2>/dev/null)
    if printf '%s\n' "$conds" | grep -E '^(Failed|Denied)\|True' >/dev/null; then
      fail C1 "csr-signing: the signer refused the request: $(printf '%s\n' "$conds" | grep -E '^(Failed|Denied)\|True' | head -n 1 | cut -c 1-300). authn could not mint any login certificate here."
      return
    fi
    if [[ $(now) -ge $deadline ]]; then
      fail C1 "csr-signing: no certificate within $TIMEOUT after approval: nothing signs kubernetes.io/kube-apiserver-client on this cluster (the kube-controller-manager's CSR signing is off or the provider has no such signer). Every authn login would hang and then fail."
      return
    fi
    sleep 2
  done
}

# ---------------------------------------------------------------- C2

check_c2() {
  local need elapsed end_date end_epoch granted
  if [[ $C1_OK -ne 1 ]]; then not_run C2 csr-lifetime "no certificate was issued (C1)"; return; fi
  end_date=$(openssl x509 -in "$CRT" -noout -enddate 2>/dev/null | sed 's/^notAfter=//')
  [[ -n $end_date ]] || { not_run C2 csr-lifetime "cannot read the certificate's end date"; return; }
  # Signers backdate notBefore by 5 minutes, and a default kind cluster was seen to end the
  # certificate those 5 minutes early too (24h requested, 23h55m granted), so measure from
  # now and allow the time this run has used, the 5 minutes and two minutes of slack.
  elapsed=$(( $(now) - T_CSR ))
  need=$(( TTL_SECS - elapsed - 420 ))
  [[ $need -ge 1 ]] || need=1
  if openssl x509 -in "$CRT" -noout -checkend "$need" >/dev/null 2>&1; then
    pass C2 "csr-lifetime: the certificate lasts the requested $CERT_TTL (notAfter $end_date)"
    return
  fi
  # Only for the message: the granted lifetime from now, when this platform's date can parse the end date.
  end_epoch=$(date -u -d "$end_date" +%s 2>/dev/null || date -u -j -f "%b %e %T %Y %Z" "$end_date" +%s 2>/dev/null || true)
  if [[ -n $end_epoch ]]; then
    granted=$(( end_epoch - $(now) ))
    granted="about $((granted / 3600))h$(( (granted % 3600) / 60 ))m left (notAfter $end_date)"
  else
    granted="notAfter $end_date"
  fi
  fail C2 "csr-lifetime: the signer granted less than the requested $CERT_TTL: $granted. authn reads the granted end date and clamps each login session and certificate to it, so sessions here will be shorter than configured (raise the signer's lifetime, e.g. kube-controller-manager --cluster-signing-duration, or lower AUTHN_KUBECONFIG_CRT_EXPIRES_IN)."
}

# ---------------------------------------------------------------- C3

check_c3() {
  local server ca_data ca_path proxy sni insecure kcfg out user groups sets
  if [[ $C1_OK -ne 1 ]]; then not_run C3 csr-authenticates "no certificate was issued (C1)"; return; fi
  server=$(kc config view --minify --raw -o jsonpath='{.clusters[0].cluster.server}' 2>/dev/null)
  ca_data=$(kc config view --minify --raw -o jsonpath='{.clusters[0].cluster.certificate-authority-data}' 2>/dev/null)
  ca_path=$(kc config view --minify --raw -o jsonpath='{.clusters[0].cluster.certificate-authority}' 2>/dev/null)
  proxy=$(kc config view --minify --raw -o jsonpath='{.clusters[0].cluster.proxy-url}' 2>/dev/null)
  sni=$(kc config view --minify --raw -o jsonpath='{.clusters[0].cluster.tls-server-name}' 2>/dev/null)
  insecure=$(kc config view --minify --raw -o jsonpath='{.clusters[0].cluster.insecure-skip-tls-verify}' 2>/dev/null)
  [[ -n $server ]] || { not_run C3 csr-authenticates "the context has no server address"; return; }

  kcfg=$WORK/kubeconfig
  : > "$kcfg"
  chmod 600 "$kcfg"
  sets=(--kubeconfig "$kcfg" config set-cluster chk --server "$server")
  if [[ -n $ca_data ]]; then
    printf '%s' "$ca_data" | openssl base64 -d -A -out "$WORK/ca.pem" 2>/dev/null || { not_run C3 csr-authenticates "cannot decode the context's CA"; return; }
    sets+=(--certificate-authority "$WORK/ca.pem" --embed-certs=true)
  elif [[ -n $ca_path ]]; then
    sets+=(--certificate-authority "$ca_path" --embed-certs=true)
  fi
  [[ $insecure == true ]] && sets+=(--insecure-skip-tls-verify=true)
  [[ -n $sni ]] && sets+=(--tls-server-name "$sni")
  [[ -n $proxy ]] && sets+=(--proxy-url "$proxy")
  kubectl "${sets[@]}" >/dev/null 2>&1 || { not_run C3 csr-authenticates "cannot build the temporary kubeconfig"; return; }
  kubectl --kubeconfig "$kcfg" config set-credentials chk --client-certificate "$CRT" --client-key "$KEY" --embed-certs=true >/dev/null 2>&1 \
    || { not_run C3 csr-authenticates "cannot build the temporary kubeconfig"; return; }
  kubectl --kubeconfig "$kcfg" config set-context chk --cluster chk --user chk >/dev/null 2>&1 \
    || { not_run C3 csr-authenticates "cannot build the temporary kubeconfig"; return; }

  if ! out=$(kubectl --kubeconfig "$kcfg" --context chk --request-timeout=30s auth whoami \
      -o go-template='{{.status.userInfo.username}}{{"\n"}}{{range .status.userInfo.groups}}{{.}}{{"\n"}}{{end}}' 2>&1); then
    fail C3 "csr-authenticates: the apiserver did not accept the issued certificate ($(printf '%s\n' "$out" | first_line)). Either it does not trust the signer's CA (authn's minted identities would be rejected), or the context's server address is behind a proxy or load balancer that terminates TLS and drops client certificates, or the cluster is older than 1.28 (no 'kubectl auth whoami'). authn's own users reach the apiserver directly with these certificates, so the server address in AUTHN_KUBECONFIG_SERVER_URL must not terminate TLS either."
    return
  fi
  user=$(printf '%s\n' "$out" | sed -n '1p')
  groups=$(printf '%s\n' "$out" | sed '1d')
  if [[ $user != "$NAME" ]]; then
    fail C3 "csr-authenticates: the apiserver authenticated the certificate as a different user than its CN (got '$user', want '$NAME'): a proxy or an authenticating front end is rewriting identities."
    return
  fi
  if ! printf '%s\n' "$groups" | grep -Fxq -- "$GROUP"; then
    fail C3 "csr-authenticates: the apiserver authenticated '$NAME' without the certificate's O as a group ('$GROUP'): authn's RBAC bindings on groups would never match."
    return
  fi
  pass C3 "csr-authenticates: the apiserver authenticated the certificate as its CN with the O as a group"
}

# ---------------------------------------------------------------- C4

check_c4() {
  local out deadline phase waiting logs rc code
  if [[ $C0_OK -ne 1 ]]; then not_run C4 apiserver-name "the apiserver is unreachable (C0)"; return; fi
  if ! ensure_ns; then not_run C4 apiserver-name "cannot create the test namespace: $NS_ERR"; return; fi
  if ! out=$(pod_yaml tls "$TLS_IMAGE" '    app: cc-tls' '["-sS","--max-time","15","--cacert","/var/run/secrets/kubernetes.io/serviceaccount/ca.crt","-o","/dev/null","-w","HTTP %{http_code}\\n","https://kubernetes.default.svc/version"]' | apply_yaml); then
    not_run C4 apiserver-name "cannot create the test pod: $(printf '%s\n' "$out" | first_line)"; return
  fi
  deadline=$(( $(now) + WAIT_SECS ))
  while :; do
    phase=$(kc -n "$NS" get pod tls -o jsonpath='{.status.phase}' 2>/dev/null)
    waiting=$(kc -n "$NS" get pod tls -o jsonpath='{.status.containerStatuses[0].state.waiting.reason}' 2>/dev/null)
    case $waiting in
      ErrImagePull|ImagePullBackOff|InvalidImageName|CreateContainerConfigError|CreateContainerError)
        not_run C4 apiserver-name "the test pod cannot start ($waiting): the image $TLS_IMAGE cannot be pulled here; pass --tls-image with a mirror"; return ;;
    esac
    [[ $phase == Succeeded || $phase == Failed ]] && break
    if [[ $(now) -ge $deadline ]]; then not_run C4 apiserver-name "the test pod did not finish within $TIMEOUT"; return; fi
    sleep 2
  done
  logs=$(kc -n "$NS" logs tls -c main 2>&1)
  rc=$(kc -n "$NS" get pod tls -o jsonpath='{.status.containerStatuses[0].state.terminated.exitCode}' 2>/dev/null)
  code=$(printf '%s\n' "$logs" | sed -n 's/^HTTP \([0-9][0-9]*\)$/\1/p' | tail -n 1)
  if [[ $rc == 0 && -n $code && $code != 000 ]]; then
    pass C4 "apiserver-name: https://kubernetes.default.svc resolves and its certificate verifies against the pod's own CA (HTTP $code)"
    return
  fi
  case $rc in
    6) fail C4 "apiserver-name: https://kubernetes.default.svc does not resolve from a pod. authn's default AUTHN_KUBECONFIG_SERVER_URL is that name; cluster DNS must serve it (or set the variable to an address that works)." ;;
    35|51|58|60|77|83|91) fail C4 "apiserver-name: https://kubernetes.default.svc resolves but its TLS certificate does not verify against the pod's mounted CA (curl exit $rc): $(printf '%s\n' "$logs" | first_line). The apiserver's serving certificate lacks that name, so authn's default AUTHN_KUBECONFIG_SERVER_URL would be refused by clients." ;;
    7|28) fail C4 "apiserver-name: could not reach https://kubernetes.default.svc from a pod (curl exit $rc): $(printf '%s\n' "$logs" | first_line). Pod to apiserver traffic is blocked or slow; the name and its certificate were not verified." ;;
    *) fail C4 "apiserver-name: the in-cluster call did not complete (exit '${rc:-unknown}'): $(printf '%s\n' "$logs" | first_line). The name and its certificate were not verified." ;;
  esac
}

# ---------------------------------------------------------------- C5

check_c5() {
  local out ip addr deadline streak=0 allowed_rc denied_rc last_allowed=ok last_denied=none
  if [[ $C0_OK -ne 1 ]]; then not_run C5 networkpolicy "the apiserver is unreachable (C0)"; return; fi
  if ! ensure_ns; then not_run C5 networkpolicy "cannot create the test namespace: $NS_ERR"; return; fi
  if ! out=$( { pod_yaml server "$IMAGE" '    app: cc-server' '["netexec","--http-port=8080"]'
                echo '---'
                pod_yaml allowed "$IMAGE" '    app: cc-client
    role: allowed' '["pause"]'
                echo '---'
                pod_yaml denied "$IMAGE" '    app: cc-client
    role: denied' '["pause"]'; } | apply_yaml ); then
    not_run C5 networkpolicy "cannot create the test pods: $(printf '%s\n' "$out" | first_line)"; return
  fi
  if ! wait_pods_ready server allowed denied; then
    not_run C5 networkpolicy "$WAIT_ERR (if the image cannot be pulled, pass --image with a mirror)"; return
  fi
  ip=$(kc -n "$NS" get pod server -o jsonpath='{.status.podIP}' 2>/dev/null)
  [[ -n $ip ]] || { not_run C5 networkpolicy "the server pod has no IP"; return; }
  addr=$ip:8080
  [[ $ip == *:* ]] && addr=[$ip]:8080

  # Positive control: with no policy both clients must connect. Otherwise a
  # "blocked" later could be a broken probe, not a policy.
  probe allowed "$addr"; allowed_rc=$?
  probe denied "$addr"; denied_rc=$?
  if [[ $allowed_rc -ne 0 || $denied_rc -ne 0 ]]; then
    fail C5 "networkpolicy: the positive control failed before any policy existed (allowed client rc=$allowed_rc, denied client rc=$denied_rc${PROBE_ERR:+, $PROBE_ERR}): pod to pod traffic on TCP 8080 does not work or 'kubectl exec' is not permitted, so enforcement cannot be judged. Fix pod networking first."
    return
  fi

  # An ingress policy shaped like authn's internal-port policy: one port, one allowed peer.
  if ! out=$(cat <<EOF | apply_yaml
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: internal-port
  namespace: $NS
spec:
  podSelector:
    matchLabels:
      app: cc-server
  policyTypes: ["Ingress"]
  ingress:
    - from:
        - podSelector:
            matchLabels:
              role: allowed
      ports:
        - protocol: TCP
          port: 8080
EOF
  ); then
    not_run C5 networkpolicy "the NetworkPolicy was refused: $(printf '%s\n' "$out" | first_line)"; return
  fi

  # Enforcement can start late: poll until the denied client is blocked, then
  # require several blocked attempts in a row, each with the allowed client still connecting.
  deadline=$(( $(now) + WAIT_SECS ))
  while :; do
    probe allowed "$addr"; allowed_rc=$?
    probe denied "$addr"; denied_rc=$?
    case $allowed_rc in 0) last_allowed=ok ;; 1) last_allowed=blocked ;; *) last_allowed="probe error: $PROBE_ERR" ;; esac
    case $denied_rc in 0) last_denied=connected ;; 1) last_denied=blocked ;; *) last_denied="probe error: $PROBE_ERR" ;; esac
    if [[ $allowed_rc -eq 0 && $denied_rc -eq 1 ]]; then
      streak=$((streak + 1))
      if [[ $streak -ge 4 ]]; then
        pass C5 "networkpolicy: enforced; the allowed pod connects, the other pod is blocked ($streak consecutive rounds, positive control passed first)"
        return
      fi
    else
      streak=0
    fi
    if [[ $(now) -ge $deadline ]]; then break; fi
    sleep 2
  done
  if [[ $last_allowed == blocked ]]; then
    fail C5 "networkpolicy: with the policy applied the pod it admits was blocked too. The network's policy engine does not honour the pod selector in 'from'; authn's internal port would be unreachable for its legitimate callers."
  elif [[ $last_denied == connected ]]; then
    fail C5 "networkpolicy: NetworkPolicy is not enforced: authn's internal port would be reachable from any pod (a pod the policy does not admit still connected for $TIMEOUT after the policy was applied)."
  else
    fail C5 "networkpolicy: enforcement could not be established within $TIMEOUT (allowed client: $last_allowed; denied client: $last_denied)."
  fi
}

# ---------------------------------------------------------------- C6

# token_review <audience> -> prints "authenticated|error"; token comes in on the
# variable TOKEN and goes to kubectl on stdin only.
token_review() {
  kc create -f - -o jsonpath='{.status.authenticated}{"|"}{.status.error}' <<EOF 2>&1
apiVersion: authentication.k8s.io/v1
kind: TokenReview
spec:
  token: $TOKEN
  audiences: ["$1"]
EOF
}

check_c6() {
  local r1 r2 TOKEN
  if [[ $C0_OK -ne 1 ]]; then not_run C6 tokenreview "the apiserver is unreachable (C0)"; return; fi
  if ! ensure_ns; then not_run C6 tokenreview "cannot create the test namespace: $NS_ERR"; return; fi
  if ! TOKEN=$(kc -n "$NS" create token "$SA" --audience authn --duration 10m 2>/dev/null) || [[ -z $TOKEN ]]; then
    fail C6 "tokenreview: the cluster did not issue a ServiceAccount token for audience 'authn' (kubectl create token --audience). authn's service-account login (TokenReview bound to 'authn') cannot work."
    return
  fi
  r1=$(token_review authn); r1=$(printf '%s\n' "$r1" | first_line)
  case $r1 in
    true\|*) ;;
    *)
      fail C6 "tokenreview: a token for audience 'authn' was not authenticated by a TokenReview bound to 'authn' (${r1/*|/}). authn's service-account login would refuse every caller. (Is the caller allowed to create tokenreviews?)"
      return ;;
  esac
  r2=$(token_review krateo-cluster-check-other-audience); r2=$(printf '%s\n' "$r2" | first_line)
  case $r2 in
    true\|*)
      fail C6 "tokenreview: the same token was also accepted for a different audience: the apiserver does not enforce audiences, so a service-account token meant for another service would be accepted by authn."
      return ;;
    false\|*|\|*) ;;
    *)
      fail C6 "tokenreview: the second review (other audience) did not give a clear answer ($r2)"
      return ;;
  esac
  pass C6 "tokenreview: a token for audience 'authn' is authenticated by a TokenReview bound to 'authn', and refused for another audience"
}

# ---------------------------------------------------------------- run

run_check() {
  local fn=$1 before=$NRESULTS
  "$fn"
  if [[ $NRESULTS -ne $((before + 1)) ]]; then
    fail "$2" "internal error: the check recorded $((NRESULTS - before)) results instead of one; treat as FAIL"
  fi
}

run_check check_c1 C1
run_check check_c2 C2
run_check check_c3 C3
run_check check_c4 C4
run_check check_c5 C5
run_check check_c6 C6

cleanup

echo "$NPASS passed, $NFAIL failed ($CHECK_IDS)"
VERDICT_PRINTED=1
if [[ $NFAIL -eq 0 && $NPASS -eq $EXPECTED_PASSES && $NRESULTS -eq $EXPECTED_PASSES ]]; then
  echo "CLUSTER CHECK: PASS"
  exit 0
fi
echo "CLUSTER CHECK: FAIL"
exit 1
