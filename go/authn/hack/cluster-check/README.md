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
| `--timeout` | `120s` | How long each wait lasts: for the CSR, for pods to be scheduled and Ready, for NetworkPolicy to start being enforced. On a cluster whose nodes come from an autoscaled pool, raise it to cover the time a new node takes. |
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
| C4 | **apiserver-name**: from a pod, `https://kubernetes.default.svc` resolves and its certificate verifies against the pod's own CA. | It is the default `AUTHN_KUBECONFIG_SERVER_URL`. It retries for half of `--timeout` (at most two minutes), because DNS may still be starting on a new cluster, and the PASS says when it had to. An HTTP 401 or 403 counts as a pass; only DNS and TLS errors fail. |
| C5 | **networkpolicy**: in a temporary namespace a server pod and three clients: `allowed`, `denied-same` (it prefers the server's node) and `denied-other` (it prefers another node). All three reach the server first (positive control). Then a policy admits only `allowed` on that port, shaped like authn's internal-port policy, and both denied clients must be blocked while `allowed` still connects, in four consecutive rounds. A denied client that still connects fails the check and the message names the path (same node or node to node). | The chart's `internal.networkPolicy` only protects the internal port where the network enforces policies, and enforcement often differs between traffic on one node and traffic between nodes. |
| C6 | **tokenreview**: a ServiceAccount token for audience `authn` is authenticated by a TokenReview bound to `authn`, and refused for another audience. | The service-account login (`internal/routes/auth/serviceaccount`). |

## Nodes and scheduling

Before the pod checks the script lists the nodes and prints `nodes that accept ordinary pods: N`: Ready, not cordoned, and with no `NoSchedule` or `NoExecute` taint. With none it prints a note at once and carries on, because a pending pod is what makes an autoscaler add a node; C4 and C5 then wait up to `--timeout`. A pod that is still Pending at the deadline fails the check with the scheduler's `PodScheduled` message and says that this is not a network result. If the caller may not list nodes, it says so and continues; the node count is information, not a check.

C5 uses *preferred* (never required) pod affinity, so it also runs on a one-node cluster. Where each pod ran is read from `spec.nodeName` after the pods are Ready, not from what was requested, and printed. The PASS line says which paths were tested; if every pod landed on one node it says plainly that node-to-node enforcement was NOT tested.

## The `NOTE apiserver-egress:` line

After C5 the script prints one line starting `NOTE apiserver-egress:`. It is information only: it is never a PASS or a FAIL and it never changes the verdict, because authn itself has no egress policy. It matters to charts that restrict a pod's egress to the apiserver with an `ipBlock`.

From a test pod the script reaches the in-cluster apiserver address (the `kubernetes` Service) with no policy, then with a deny-all egress policy (which must block it), then with a rule naming the apiserver's endpoint addresses (read from the `kubernetes` EndpointSlices) by `ipBlock`, and if that is blocked with a rule for the endpoint port and no destination. The whole step is bounded to about 90 seconds. It says one of:

- **by address works**: an `ipBlock` rule for the endpoint reaches the apiserver. Nothing to do.
- **by address is BLOCKED, by port only works**: on this network an `ipBlock` rule does not match the apiserver's endpoint, whatever address it is given (some networks give that address a special "host" identity). A chart that limits egress to the apiserver by CIDR will not work here: allow the port without a destination, or use the network's own selector for the apiserver (for example an entity or host rule), or leave egress to the apiserver unrestricted.
- **could not be determined: <reason>**: the probe could not reach the apiserver with no policy, egress policies are not enforced for it, neither rule worked, the endpoints could not be read, or the pod did not start. Nothing is guessed.

The caller needs to read EndpointSlices and the Service in `default`; without that right the line says it could not be determined.

## What the caller needs

The identity behind `--context` needs to: list nodes (without it the node count is skipped); create and delete namespaces; create pods, `pods/exec`,
`pods/log`, service accounts, `serviceaccounts/token` and NetworkPolicies in the temporary
namespace; create, get, delete CSRs and `approve` them (update on `certificatesigningrequests/approval`
and `approve` on signer `kubernetes.io/kube-apiserver-client`); create TokenReviews. Cluster admin
does it. A missing right shows up as the `FAIL` of the check that needed it.

## What it creates and removes

- One CSR `authn-cluster-check-<rand>` and one namespace of the same name, labelled
  `pod-security.kubernetes.io/enforce: restricted`. The pods meet that level (non-root, all
  capabilities dropped, `RuntimeDefault` seccomp, no privilege escalation, read-only root, 10m CPU
  and 16Mi memory requested).
- In the namespace: a ServiceAccount, a server pod and three client pods (agnhost), one curl pod, one more agnhost pod for the apiserver-egress note, and NetworkPolicies.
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
| C4, C5 (never scheduled) | No node accepted the test pods before `--timeout`. This is not a network result. | Add a schedulable node, remove the taint or cordon, or raise `--timeout` for an autoscaled pool. |
| C5 | The network does not enforce NetworkPolicy (on every path, or only on the one named), or the pods could not talk before any policy existed (the positive control). | Use a network plugin that enforces NetworkPolicy, or set `internal.networkPolicy.enabled=false` and protect the internal port another way. |
| C6 | Tokens for audience `authn` are not issued, not authenticated, or accepted for the wrong audience. | Check the apiserver's service-account token support and the caller's right to create TokenReviews. |

A PASS says the cluster behaves as authn needs at the moment of the run, with the options given. It
does not check authn's own RBAC, its images, or the identity provider.

## The proof in CI

`kind-proof.sh` runs the script on kind clusters and asserts on its lines (needs docker, kind, kubectl, openssl; the `cilium`
part also helm). It is in parts, each with its own cluster:

```sh
go/authn/hack/cluster-check/kind-proof.sh list     # ok, nodes, shortttl, nonp, cilium
go/authn/hack/cluster-check/kind-proof.sh nonp     # one part
go/authn/hack/cluster-check/kind-proof.sh          # all of them, one after another
```

CI runs the parts side by side, in the groups the job `cluster-check plan` sets in both workflows. The job `cluster-check (kind)`
fails unless every group passed and the groups hold exactly the parts `list` prints: add a new part to a group in both files.
