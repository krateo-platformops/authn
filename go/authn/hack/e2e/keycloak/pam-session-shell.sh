#!/usr/bin/env bash
# The --shell of kubectl-krateo-pam in pam-plugin.sh: a non-interactive stand-in for the person's shell.
# PAM_E2E_MODE=marker: only records that it ran (a refused session must never start it).
# PAM_E2E_MODE=checks: records the session environment, then runs the checks that need the session's
# kubeconfig: T4 (get pods through the hop) and T6 (exec is refused by the hop). Results go to files
# in PAM_E2E_OUT for the harness to assert; nothing secret is written (the token is used in one curl and not kept).
set -uo pipefail
: "${PAM_E2E_OUT:?}"
mkdir -p "$PAM_E2E_OUT"
echo ran > "$PAM_E2E_OUT/shell-ran"
[[ "${PAM_E2E_MODE:-marker}" == checks ]] || exit 0

{
  echo "KUBECONFIG=$KUBECONFIG"
  echo "KRATEO_PAM_SOCKET=$KRATEO_PAM_SOCKET"
  echo "KUBECACHEDIR=$KUBECACHEDIR"
} > "$PAM_E2E_OUT/session-env"

# T4: a read through the hop.
kubectl get pods -A > "$PAM_E2E_OUT/t4.out" 2> "$PAM_E2E_OUT/t4.err"; echo $? > "$PAM_E2E_OUT/t4.rc"

# T6: exec. kubectl first reads the pod (allowed), then asks for pods/<pod>/exec, which the hop refuses.
NS=${PAM_E2E_EXEC_NS:-krateo-system}
POD=$(kubectl get pods -n "$NS" -o jsonpath='{.items[0].metadata.name}' 2> /dev/null)
echo "$NS/$POD" > "$PAM_E2E_OUT/t6.pod"
kubectl exec -n "$NS" "$POD" -- sh -c true > "$PAM_E2E_OUT/t6.kubectl.out" 2> "$PAM_E2E_OUT/t6.kubectl.err"; echo $? > "$PAM_E2E_OUT/t6.kubectl.rc"
# The same request with curl, to read the hop's Status body (kubectl prints only its message). The token comes from
# the plugin's own `credential` call, as kubectl gets it, and stays in this process.
SERVER=$(kubectl config view --minify -o jsonpath='{.clusters[0].cluster.server}')
TOKEN=$("$PAM_E2E_PLUGIN" credential | jq -r .status.token)
curl -sS -o "$PAM_E2E_OUT/t6.body" -w '%{http_code}' --cacert "$PAM_E2E_CA" \
  -X POST -H "Authorization: Bearer $TOKEN" -H 'Connection: Upgrade' -H 'Upgrade: SPDY/3.1' \
  "$SERVER/api/v1/namespaces/$NS/pods/$POD/exec?command=sh&stdout=true&stderr=true" > "$PAM_E2E_OUT/t6.http" 2> "$PAM_E2E_OUT/t6.curl.err"
TOKEN=
exit 0
