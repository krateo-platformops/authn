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
spec:${AFF:+
$AFF}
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

# affinity <podAffinity|podAntiAffinity>: a PREFERRED (never required) term on the server's node,
# so the pods still schedule on a one-node cluster. Indented for the pod spec.
affinity() {
  cat <<EOF
  affinity:
    $1:
      preferredDuringSchedulingIgnoredDuringExecution:
        - weight: 100
          podAffinityTerm:
            topologyKey: kubernetes.io/hostname
            labelSelector:
              matchLabels:
                app: cc-server
EOF
}

# unscheduled <pod>: 0 and the PodScheduled message on stdout when the pod was never given a node.
unscheduled() {
  local node msg
  node=$(kc -n "$NS" get pod "$1" -o jsonpath='{.spec.nodeName}' 2>/dev/null)
  [[ -z $node ]] || return 1
  msg=$(kc -n "$NS" get pod "$1" -o jsonpath='{.status.conditions[?(@.type=="PodScheduled")].message}' 2>/dev/null)
  msg=${msg:-the scheduler has not reported a reason}
  printf '%s\n' "${msg%.}" | first_line
}

NEVER_SCHEDULED="This is not a network result: no node accepted the pod (every node is tainted, cordoned, not Ready or full, or a node pool is at zero). If an autoscaler is adding a node, raise --timeout."

# wait_pods_ready <pod>...: 0 when all are Ready; else 1 with WAIT_ERR set
# (an image that cannot be pulled and a pod that is not admitted are named).
WAIT_ERR=""
wait_pods_ready() {
  local deadline p phase waiting msg
  deadline=$(( $(now) + WAIT_SECS ))
  while :; do
    local all=1
    for p in "$@"; do
      phase=$(kc -n "$NS" get pod "$p" -o jsonpath='{.status.phase}' 2>/dev/null)
      waiting=$(kc -n "$NS" get pod "$p" -o jsonpath='{.status.containerStatuses[0].state.waiting.reason}' 2>/dev/null)
      case $waiting in
        ErrImagePull|ImagePullBackOff|InvalidImageName|CreateContainerConfigError|CreateContainerError)
          WAIT_ERR="pod $p cannot start: $waiting ($(kc -n "$NS" get pod "$p" -o jsonpath='{.status.containerStatuses[0].state.waiting.message}' 2>/dev/null | cut -c 1-200)); if the image cannot be pulled here, pass --image or --tls-image with a mirror"
          return 1 ;;
      esac
      if [[ $phase == Failed ]]; then WAIT_ERR="pod $p failed"; return 1; fi
      if [[ $(kc -n "$NS" get pod "$p" -o jsonpath='{.status.conditions[?(@.type=="Ready")].status}' 2>/dev/null) != True ]]; then all=0; fi
    done
    [[ $all -eq 1 ]] && return 0
    if [[ $(now) -ge $deadline ]]; then
      for p in "$@"; do
        if msg=$(unscheduled "$p"); then
          WAIT_ERR="pod $p was never scheduled within $TIMEOUT: $msg. $NEVER_SCHEDULED"
          return 1
        fi
      done
      WAIT_ERR="pods not Ready within ${TIMEOUT}"
      return 1
    fi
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
  - one namespace $NS (Pod Security "restricted") with a ServiceAccount, four
    small pods (a server on TCP 8080 and three clients), one pod that calls the
    apiserver's in-cluster name, and one NetworkPolicy
  - after C5, for information only: one more pod and a temporary egress NetworkPolicy on it,
    to see whether an egress rule can name the apiserver by ipBlock (one NOTE line, never a verdict)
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

# The nodes an ordinary pod can go to: Ready, not cordoned, no NoSchedule or NoExecute taint.
# It is information, not a check: it never changes EXPECTED_PASSES. With none the pod checks
# still run, because a pending pod is what makes an autoscaler add a node.
NODE_TMPL=$(cat <<'EOF'
{{range .items}}{{$n := .metadata.name}}{{$ready := "False"}}{{range .status.conditions}}{{if eq .type "Ready"}}{{$ready = .status}}{{end}}{{end}}{{$bad := false}}{{range .spec.taints}}{{if or (eq .effect "NoSchedule") (eq .effect "NoExecute")}}{{$bad = true}}{{end}}{{end}}{{if and (eq $ready "True") (not .spec.unschedulable) (not $bad)}}{{$n}}{{"\n"}}{{end}}{{end}}
EOF
)
report_nodes() {
  local out n
  if ! out=$(kc get nodes -o go-template="$NODE_TMPL" 2>&1); then
    echo "NOTE cannot list nodes ($(printf '%s\n' "$out" | first_line)); whether an ordinary pod can be scheduled is not checked up front, and a pod that stays Pending is reported by C4 and C5"
    return
  fi
  n=$(printf '%s\n' "$out" | grep -c .)
  echo "nodes that accept ordinary pods: $n"
  if [[ $n -eq 0 ]]; then
    echo "NOTE no node accepts ordinary pods: C4 and C5 will wait up to $TIMEOUT for one (an autoscaled pool may add it; raise --timeout if that takes longer)"
  fi
}
[[ $C0_OK -eq 1 ]] && report_nodes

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
  local out deadline phase waiting logs rc code retry_secs retries
  if [[ $C0_OK -ne 1 ]]; then not_run C4 apiserver-name "the apiserver is unreachable (C0)"; return; fi
  if ! ensure_ns; then not_run C4 apiserver-name "cannot create the test namespace: $NS_ERR"; return; fi
  # On a new cluster the DNS pods may still be starting, so one failed lookup proves nothing: curl
  # retries for half of --timeout, at most two minutes (the rest is for the pull and the last try). The last error is the one reported.
  retry_secs=$(( WAIT_SECS / 2 ))
  [[ $retry_secs -le 120 ]] || retry_secs=120
  [[ $retry_secs -ge 1 ]] || retry_secs=1
  if ! out=$(pod_yaml tls "$TLS_IMAGE" '    app: cc-tls' '["-sS","--max-time","15","--retry","100","--retry-delay","3","--retry-all-errors","--retry-max-time","'"$retry_secs"'","--cacert","/var/run/secrets/kubernetes.io/serviceaccount/ca.crt","-o","/dev/null","-w","HTTP %{http_code} retries %{num_retries}\\n","https://kubernetes.default.svc/version"]' | apply_yaml); then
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
    if [[ $(now) -ge $deadline ]]; then
      if logs=$(unscheduled tls); then not_run C4 apiserver-name "the test pod was never scheduled within $TIMEOUT: $logs. $NEVER_SCHEDULED"; return; fi
      not_run C4 apiserver-name "the test pod did not finish within $TIMEOUT"; return
    fi
    sleep 2
  done
  logs=$(kc -n "$NS" logs tls -c main 2>&1)
  rc=$(kc -n "$NS" get pod tls -o jsonpath='{.status.containerStatuses[0].state.terminated.exitCode}' 2>/dev/null)
  code=$(printf '%s\n' "$logs" | sed -n 's/^HTTP \([0-9][0-9]*\) retries [0-9]*$/\1/p' | tail -n 1)
  retries=$(printf '%s\n' "$logs" | sed -n 's/^HTTP [0-9][0-9]* retries \([0-9][0-9]*\)$/\1/p' | tail -n 1)
  if [[ $rc == 0 && -n $code && $code != 000 ]]; then
    pass C4 "apiserver-name: https://kubernetes.default.svc resolves and its certificate verifies against the pod's own CA (HTTP $code$([[ ${retries:-0} -eq 0 ]] || echo ", after $retries retries: cluster DNS or the network was still starting"))"
    return
  fi
  out=$(printf '%s\n' "$logs" | grep -v '^HTTP ' | tail -n 1 | first_line) # the last try's error
  case $rc in
    6) fail C4 "apiserver-name: https://kubernetes.default.svc did not resolve from a pod in ${retry_secs}s of retries. authn's default AUTHN_KUBECONFIG_SERVER_URL is that name; cluster DNS must serve it (or set the variable to an address that works)." ;;
    35|51|58|60|77|83|91) fail C4 "apiserver-name: https://kubernetes.default.svc resolves but its TLS certificate does not verify against the pod's mounted CA (curl exit $rc): $out. The apiserver's serving certificate lacks that name, so authn's default AUTHN_KUBECONFIG_SERVER_URL would be refused by clients." ;;
    7|28) fail C4 "apiserver-name: could not reach https://kubernetes.default.svc from a pod (curl exit $rc): $out. Pod to apiserver traffic is blocked or slow; the name and its certificate were not verified." ;;
    *) fail C4 "apiserver-name: the in-cluster call did not complete (exit '${rc:-unknown}'): $out. The name and its certificate were not verified." ;;
  esac
}

# ---------------------------------------------------------------- C5

check_c5() {
  local out ip addr deadline streak=0 rc_a rc_s rc_o st_a st_s st_o
  local n_srv n_a n_s n_o far tested paths hit
  if [[ $C0_OK -ne 1 ]]; then not_run C5 networkpolicy "the apiserver is unreachable (C0)"; return; fi
  if ! ensure_ns; then not_run C5 networkpolicy "cannot create the test namespace: $NS_ERR"; return; fi
  # The server first, so the clients can be placed relative to the node it actually got.
  if ! out=$(pod_yaml server "$IMAGE" '    app: cc-server' '["netexec","--http-port=8080"]' | apply_yaml); then
    not_run C5 networkpolicy "cannot create the test pods: $(printf '%s\n' "$out" | first_line)"; return
  fi
  if ! wait_pods_ready server; then not_run C5 networkpolicy "$WAIT_ERR"; return; fi
  # allowed and denied-other prefer a node other than the server's; denied-same prefers its node.
  if ! out=$( { AFF=$(affinity podAntiAffinity) pod_yaml allowed "$IMAGE" '    app: cc-client
    role: allowed' '["pause"]'
                echo '---'
                AFF=$(affinity podAffinity) pod_yaml denied-same "$IMAGE" '    app: cc-client
    role: denied' '["pause"]'
                echo '---'
                AFF=$(affinity podAntiAffinity) pod_yaml denied-other "$IMAGE" '    app: cc-client
    role: denied' '["pause"]'; } | apply_yaml ); then
    not_run C5 networkpolicy "cannot create the test pods: $(printf '%s\n' "$out" | first_line)"; return
  fi
  if ! wait_pods_ready allowed denied-same denied-other; then not_run C5 networkpolicy "$WAIT_ERR"; return; fi
  ip=$(kc -n "$NS" get pod server -o jsonpath='{.status.podIP}' 2>/dev/null)
  [[ -n $ip ]] || { not_run C5 networkpolicy "the server pod has no IP"; return; }
  addr=$ip:8080
  [[ $ip == *:* ]] && addr=[$ip]:8080

  # Where the pods really are (spec.nodeName once Ready), not where they were asked to be.
  n_srv=$(kc -n "$NS" get pod server -o jsonpath='{.spec.nodeName}' 2>/dev/null)
  n_a=$(kc -n "$NS" get pod allowed -o jsonpath='{.spec.nodeName}' 2>/dev/null)
  n_s=$(kc -n "$NS" get pod denied-same -o jsonpath='{.spec.nodeName}' 2>/dev/null)
  n_o=$(kc -n "$NS" get pod denied-other -o jsonpath='{.spec.nodeName}' 2>/dev/null)
  if [[ -z $n_srv || -z $n_a || -z $n_s || -z $n_o ]]; then not_run C5 networkpolicy "cannot read which node each test pod runs on"; return; fi
  echo "C5 placement: server=$n_srv allowed=$n_a denied-same=$n_s denied-other=$n_o"

  # Positive control: with no policy every client must connect. Otherwise a
  # "blocked" later could be a broken probe, not a policy.
  probe allowed "$addr"; rc_a=$?
  probe denied-same "$addr"; rc_s=$?
  probe denied-other "$addr"; rc_o=$?
  if [[ $rc_a -ne 0 || $rc_s -ne 0 || $rc_o -ne 0 ]]; then
    fail C5 "networkpolicy: the positive control failed before any policy existed (allowed client rc=$rc_a, denied-same rc=$rc_s, denied-other rc=$rc_o${PROBE_ERR:+, $PROBE_ERR}): pod to pod traffic on TCP 8080 does not work (on the same node or between nodes) or 'kubectl exec' is not permitted, so enforcement cannot be judged. Fix pod networking first."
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

  # Enforcement can start late: poll until both denied clients are blocked, then require
  # several rounds in a row, each with the allowed client still connecting.
  deadline=$(( $(now) + WAIT_SECS ))
  while :; do
    probe allowed "$addr"; rc_a=$?
    st_a=$rc_a; [[ $rc_a -eq 2 ]] && st_a="2 ($PROBE_ERR)"
    probe denied-same "$addr"; rc_s=$?
    st_s=$rc_s; [[ $rc_s -eq 2 ]] && st_s="2 ($PROBE_ERR)"
    probe denied-other "$addr"; rc_o=$?
    st_o=$rc_o; [[ $rc_o -eq 2 ]] && st_o="2 ($PROBE_ERR)"
    if [[ $rc_a -eq 0 && $rc_s -eq 1 && $rc_o -eq 1 ]]; then
      streak=$((streak + 1))
      if [[ $streak -ge 4 ]]; then
        # Which paths this run really exercised, from the placement above.
        far=0; [[ $n_s != "$n_srv" || $n_o != "$n_srv" ]] && far=1
        tested=0; [[ $n_s == "$n_srv" || $n_o == "$n_srv" ]] && tested=1
        paths=""
        [[ $tested -eq 1 ]] && paths="same node"
        [[ $far -eq 1 ]] && paths="${paths:+$paths and }node to node"
        out="networkpolicy: enforced; the allowed pod connects, both other pods are blocked ($streak consecutive rounds, positive control passed first). Nodes: server=$n_srv allowed=$n_a denied-same=$n_s denied-other=$n_o. Paths tested: $paths."
        [[ $far -eq 0 ]] && out="$out Node-to-node enforcement was NOT tested: every denied pod ran on node $n_srv with the server (a one-node cluster, or no other node accepted the pods)."
        [[ $tested -eq 0 ]] && out="$out Same-node enforcement was NOT tested: no denied pod shared the server's node."
        pass C5 "$out"
        return
      fi
    else
      streak=0
    fi
    if [[ $(now) -ge $deadline ]]; then break; fi
    sleep 2
  done
  if [[ $rc_a -eq 1 ]]; then
    fail C5 "networkpolicy: with the policy applied the pod it admits was blocked too. The network's policy engine does not honour the pod selector in 'from'; authn's internal port would be unreachable for its legitimate callers."
    return
  fi
  hit=""
  if [[ $rc_s -eq 0 ]]; then
    if [[ $n_s == "$n_srv" ]]; then hit="the same-node path (denied-same, on $n_s with the server)"; else hit="the node-to-node path (denied-same, on $n_s, server on $n_srv)"; fi
  fi
  if [[ $rc_o -eq 0 ]]; then
    if [[ $n_o == "$n_srv" ]]; then hit="${hit:+$hit and }the same-node path (denied-other, on $n_o with the server)"; else hit="${hit:+$hit and }the node-to-node path (denied-other, on $n_o, server on $n_srv)"; fi
  fi
  if [[ -n $hit ]]; then
    if [[ $rc_s -eq 0 && $rc_o -eq 0 ]]; then
      fail C5 "networkpolicy: NetworkPolicy is not enforced: authn's internal port would be reachable from any pod (pods the policy does not admit still connected for $TIMEOUT after it was applied, over $hit)."
    else
      fail C5 "networkpolicy: NetworkPolicy is enforced on one path only: a pod the policy does not admit still connected over $hit, while the other denied pod was blocked. authn's internal port would be reachable from pods on that path."
    fi
  else
    fail C5 "networkpolicy: enforcement could not be established within $TIMEOUT (allowed client: $st_a; denied-same: $st_s; denied-other: $st_o)."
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

# ---------------------------------------------------------------- apiserver egress (information)

# egress_policy <name> <mode>: a Egress NetworkPolicy on the egress pod.
#   deny  no rule: all egress is refused
#   addr  one rule per endpoint address as an ipBlock, on the endpoint port
#   port  one rule on the endpoint port and no destination
# EG_CIDRS (space separated) and EG_PORT come from the apiserver's EndpointSlices.
egress_policy() {
  local c
  {
    cat <<EOF
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: $1
  namespace: $NS
spec:
  podSelector:
    matchLabels:
      app: cc-egress
  policyTypes: ["Egress"]
EOF
    case $2 in
      addr)
        echo "  egress:"
        for c in $EG_CIDRS; do
          printf '    - to:\n        - ipBlock:\n            cidr: %s\n      ports:\n        - protocol: TCP\n          port: %s\n' "$c" "$EG_PORT"
        done ;;
      port)
        printf '  egress:\n    - ports:\n        - protocol: TCP\n          port: %s\n' "$EG_PORT" ;;
    esac
  } | apply_yaml >/dev/null 2>&1
}

# egress_wait <connected|blocked|either> <seconds> <overall deadline>: probe the apiserver from the
# egress pod. connected: 0 once it connects twice in a row, else 1. blocked: 0 after three blocked
# probes in a row, else 1. either: 0 connected, 1 blocked on every probe for the whole budget and at
# least four probes, 2 otherwise (unstable or a probe error). EG_LAST is the last answer.
EG_LAST=""
egress_wait() {
  local want=$1 end=$(( $(now) + $2 )) rc streak=0 prev=-1 n=0
  PROBE_ERR=""
  [[ $end -gt $3 ]] && end=$3
  while :; do
    probe egress "$EG_ADDR"; rc=$?
    n=$((n + 1))
    EG_LAST=$rc
    if [[ $rc -eq 2 ]]; then return 2; fi
    if [[ $rc -eq $prev ]]; then streak=$((streak + 1)); else streak=1; fi
    prev=$rc
    case $want in
      connected) [[ $rc -eq 0 && $streak -ge 2 ]] && return 0 ;;
      blocked) [[ $rc -eq 1 && $streak -ge 3 ]] && return 0 ;;
      either) [[ $rc -eq 0 && $streak -ge 2 ]] && return 0 ;;
    esac
    if [[ $(now) -ge $end ]]; then
      if [[ $want == either && $rc -eq 1 && $streak -eq $n && $n -ge 4 ]]; then return 1; fi
      return 2
    fi
    sleep 1
  done
}

# note_apiserver_egress prints exactly one line, "NOTE apiserver-egress: ...". It is information, not
# a check: it never records a PASS or a FAIL. authn has no egress policy; the answer matters to charts
# that restrict egress to the apiserver by ipBlock. Whole step: about 90 seconds at most.
note_apiserver_egress() {
  local overall=$(( $(now) + 90 )) out why="" save_wait
  local addrs ports cidrs a svc_ip svc_port
  EG_CIDRS="" EG_PORT="" EG_ADDR=""
  if [[ $C0_OK -ne 1 || $NS_STATE != ok ]]; then
    echo "NOTE apiserver-egress: could not be determined: no test namespace"; return
  fi
  addrs=$(kc -n default get endpointslices -l kubernetes.io/service-name=kubernetes -o jsonpath='{range .items[*].endpoints[*]}{.addresses[*]}{"\n"}{end}' 2>&1) \
    || { echo "NOTE apiserver-egress: could not be determined: cannot read the apiserver's EndpointSlices ($(printf '%s\n' "$addrs" | first_line))"; return; }
  ports=$(kc -n default get endpointslices -l kubernetes.io/service-name=kubernetes -o jsonpath='{range .items[*].ports[*]}{.port}{"\n"}{end}' 2>/dev/null | head -n 1)
  addrs=$(printf '%s\n' "$addrs" | tr ' ' '\n' | grep -v '^$' | sort -u)
  if [[ -z $addrs || -z $ports ]]; then
    echo "NOTE apiserver-egress: could not be determined: the EndpointSlices of default/kubernetes list no address or port"; return
  fi
  for a in $addrs; do
    case $a in
      *:*) cidrs="${cidrs:+$cidrs }$a/128" ;;
      *) cidrs="${cidrs:+$cidrs }$a/32" ;;
    esac
  done
  EG_CIDRS=$cidrs EG_PORT=$ports
  svc_ip=$(kc -n default get svc kubernetes -o jsonpath='{.spec.clusterIP}' 2>/dev/null)
  svc_port=$(kc -n default get svc kubernetes -o jsonpath='{.spec.ports[0].port}' 2>/dev/null)
  if [[ -z $svc_ip || -z $svc_port ]]; then
    echo "NOTE apiserver-egress: could not be determined: cannot read the Service default/kubernetes"; return
  fi
  EG_ADDR=$svc_ip:$svc_port
  [[ $svc_ip == *:* ]] && EG_ADDR=[$svc_ip]:$svc_port

  if ! out=$(pod_yaml egress "$IMAGE" '    app: cc-egress' '["pause"]' | apply_yaml); then
    echo "NOTE apiserver-egress: could not be determined: cannot create the test pod ($(printf '%s\n' "$out" | first_line))"; return
  fi
  save_wait=$WAIT_SECS
  [[ $WAIT_SECS -gt 30 ]] && WAIT_SECS=30
  if ! wait_pods_ready egress; then
    WAIT_SECS=$save_wait
    echo "NOTE apiserver-egress: could not be determined: $WAIT_ERR"; return
  fi
  WAIT_SECS=$save_wait
  overall=$(( $(now) + 75 ))

  # (1) no policy: the Service address must connect, or the probe says nothing.
  if ! egress_wait connected 20 "$overall"; then
    echo "NOTE apiserver-egress: could not be determined: the pod cannot reach $EG_ADDR (the in-cluster apiserver address) even with no policy${PROBE_ERR:+ ($PROBE_ERR)}"; return
  fi
  # (2) deny-all egress must block it, or egress policy is not enforced for this destination.
  if ! egress_policy egress-test deny; then
    echo "NOTE apiserver-egress: could not be determined: the egress NetworkPolicy was refused"; return
  fi
  if ! egress_wait blocked 30 "$overall"; then
    if [[ $EG_LAST == 0 ]]; then why="egress policies are not enforced for the apiserver (a deny-all egress policy did not block $EG_ADDR)"; else why="a deny-all egress policy gave no stable answer${PROBE_ERR:+ ($PROBE_ERR)}"; fi
    echo "NOTE apiserver-egress: could not be determined: $why"; return
  fi
  # (3) deny-all plus an ipBlock rule for the endpoint address(es).
  egress_policy egress-test addr || { echo "NOTE apiserver-egress: could not be determined: the ipBlock egress NetworkPolicy was refused"; return; }
  egress_wait either 20 "$overall"
  case $? in
    0) echo "NOTE apiserver-egress: by address works: an egress rule naming the apiserver endpoint ($EG_CIDRS, port $EG_PORT) by ipBlock reaches it"; return ;;
    2) echo "NOTE apiserver-egress: could not be determined: the ipBlock rule gave no stable answer${PROBE_ERR:+ ($PROBE_ERR)}"; return ;;
  esac
  # (4) the ipBlock rule is replaced by a rule with the port only and no destination.
  egress_policy egress-test port || { echo "NOTE apiserver-egress: could not be determined: the port-only egress NetworkPolicy was refused"; return; }
  egress_wait either 25 "$(( $(now) + 25 ))"
  case $? in
    0) echo "NOTE apiserver-egress: by address is BLOCKED, by port only works: charts that limit egress to the apiserver with an ipBlock will not work on this cluster, whatever address they are given (endpoint $EG_CIDRS, port $EG_PORT). authn itself has no egress policy, so this does not change the verdict." ;;
    1) echo "NOTE apiserver-egress: could not be determined: neither an ipBlock rule nor a port-only rule reached the apiserver ($EG_CIDRS, port $EG_PORT)" ;;
    *) echo "NOTE apiserver-egress: could not be determined: the port-only rule gave no stable answer${PROBE_ERR:+ ($PROBE_ERR)}" ;;
  esac
}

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
note_apiserver_egress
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
