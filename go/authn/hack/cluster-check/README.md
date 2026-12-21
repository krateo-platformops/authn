# Can this cluster run authn?

`cluster-check.sh` answers that question **before authn is installed**. It is meant to be the
first thing you run on a new cluster. It needs `kubectl`, `openssl` and bash (3.2 or later, so a
stock macOS shell works).

```sh
go/authn/hack/cluster-check/cluster-check.sh --context my-cluster
```

`--context` is required. The script passes it on every `kubectl` call and never reads or changes
your current context.

| Option | Default | |
|---|---|---|
| `--cert-ttl` | `24h` | The certificate lifetime authn will ask for (`AUTHN_KUBECONFIG_CRT_EXPIRES_IN`). Units `h`, `m`, `s`; at least `10m`. |
| `--image` | pinned `agnhost` from `registry.k8s.io` | Image for the network checks (needs `/agnhost`). Point it at a mirror if the cluster cannot pull it. |
| `--tls-image` | pinned `curl` image | Image for the apiserver-name check. Mirror it the same way. |
| `--timeout` | `120s` | How long each wait lasts. |
| `--keep` | off | Leave the namespace and the CSR in the cluster and print how to remove them. The key is deleted either way. |

It prints what it will create, then one line per check (`PASS <id> …` or `FAIL <id> …`), then
`CLUSTER CHECK: PASS` or `CLUSTER CHECK: FAIL`. The exit status is 0 only when every check
passed. A check that could not run is a `FAIL`, never a pass or a skip, and one failure does not
stop the rest.

## What it checks, and why authn needs it

| Id | Check | Why authn needs it |
|---|---|---|
| C0 | The context answers. | Everything else. |
| C1 | **csr-signing**: a CSR for signer `kubernetes.io/kube-apiserver-client` (client auth, the requested lifetime) is approved and gets a certificate. | Every login creates, approves and waits for such a CSR (`internal/helpers/kube/certs.go`). |
| C2 | **csr-lifetime**: the certificate really lasts the requested TTL, within seven minutes (signers backdate by five). | authn clamps sessions and certificates to what the signer granted. A signer capped at 1h makes every session 1h. |
| C3 | **csr-authenticates**: the certificate, used against the context's server, authenticates as its CN with its O as a group (`kubectl auth whoami`). | The identities authn mints are only useful if the apiserver trusts the signer, and if the server address clients use does not terminate TLS. |
| C4 | **apiserver-name**: from a pod, `https://kubernetes.default.svc` resolves and its certificate verifies against the pod's own CA. | It is the default `AUTHN_KUBECONFIG_SERVER_URL`. An HTTP 401 or 403 counts as a pass; only DNS and TLS errors fail. |
| C5 | **networkpolicy**: in a temporary namespace, both clients reach a server pod first (positive control). Then a policy admits only one of them on that port, shaped like authn's internal-port policy, and the other must be blocked in four consecutive rounds. | The chart's `internal.networkPolicy` only protects the internal port where the network enforces policies. |
| C6 | **tokenreview**: a ServiceAccount token for audience `authn` is authenticated by a TokenReview bound to `authn`, and refused for another audience. | The service-account login (`internal/routes/auth/serviceaccount`). |

## What the caller needs

The identity behind `--context` needs to: create and delete namespaces; create pods, `pods/exec`,
`pods/log`, service accounts, `serviceaccounts/token` and NetworkPolicies in the temporary
namespace; create, get, delete CSRs and `approve` them (update on `certificatesigningrequests/approval`
and `approve` on signer `kubernetes.io/kube-apiserver-client`); create TokenReviews. Cluster admin
does it. A missing right shows up as the `FAIL` of the check that needed it.

## What it creates and removes

- One CSR `authn-cluster-check-<rand>` and one namespace of the same name, labelled
  `pod-security.kubernetes.io/enforce: restricted`. The pods meet that level (non-root, all
  capabilities dropped, `RuntimeDefault` seccomp, no privilege escalation, read-only root, 10m CPU
  and 16Mi memory requested).
- In the namespace: a ServiceAccount, three agnhost pods, one curl pod and a NetworkPolicy.
- The test certificate's identity (`CN=authn-cluster-check-<rand>`, `O=authn-cluster-check`) gets
  no RBAC. The private key and every temporary file live in a `mktemp -d` directory (mode 0700)
  that is removed on exit, also on failure or Ctrl-C. Keys, tokens and certificates are never
  printed.
- The namespace and the CSR are deleted on exit unless you pass `--keep`.

## What a FAIL means

| Id | Meaning | Usual remedy |
|---|---|---|
| C1 | No signer answers, the signer refused, or approval or creation was refused. | Enable the controller manager's CSR signing for `kubernetes.io/kube-apiserver-client` (`--cluster-signing-cert-file` and `--cluster-signing-key-file`), or use a distribution that provides it; check the caller's rights and admission policies. |
| C2 | The signer granted less than the request. | Raise the signer's lifetime (`--cluster-signing-duration`), or lower `AUTHN_KUBECONFIG_CRT_EXPIRES_IN` to what the signer grants, and accept shorter sessions. |
| C3 | The apiserver did not accept the certificate, or the context's server address terminates TLS in front of the apiserver (a proxy or load balancer that drops client certificates). Also fails on clusters older than 1.28, which have no `auth whoami`. | Use an apiserver address that passes client certificates through; set `AUTHN_KUBECONFIG_SERVER_URL` to it. |
| C4 | The name does not resolve, or its certificate does not match it. | Fix cluster DNS or the apiserver's serving certificate SANs, or set `AUTHN_KUBECONFIG_SERVER_URL` to a name that works. |
| C5 | The network does not enforce NetworkPolicy, or the pods could not talk before any policy existed (the positive control). | Use a network plugin that enforces NetworkPolicy, or set `internal.networkPolicy.enabled=false` and protect the internal port another way. |
| C6 | Tokens for audience `authn` are not issued, not authenticated, or accepted for the wrong audience. | Check the apiserver's service-account token support and the caller's right to create TokenReviews. |

A PASS says the cluster behaves as authn needs at the moment of the run, with the options given. It
does not check authn's own RBAC, its images, or the identity provider.
