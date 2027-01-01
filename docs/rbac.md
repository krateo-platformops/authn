---
type: Integration
title: authn — RBAC: binding Kubernetes roles to certificate users and groups
description: How a login's generated client certificate carries the identity (CN=username, O=groups) and how standard Kubernetes RBAC — RoleBinding/ClusterRoleBinding with User and Group subjects — authorizes it. authn issues identity; it never authors RBAC.
resource: oci://ghcr.io/krateo-platformops/charts/authn
tags: [authn, rbac, authorization, certificates, security]
timestamp: 2026-08-08T00:00:00Z
---

# RBAC: binding roles to certificate users and groups

authn does **authentication**, not **authorization**. Every successful login mints a
short-lived **client-certificate kubeconfig** whose certificate *is* the identity; what
that identity is allowed to do is decided entirely by ordinary Kubernetes **RBAC** that
**you** (or a Krateo blueprint) bind to it. authn never creates a `Role`, `ClusterRole`,
`RoleBinding` or `ClusterRoleBinding` for a person's access to the cluster — see [behavior](./behavior.md)
(`spec.groups[]` "become the issued cert's `O=` … authn never authors RBAC"). Two exceptions are
opt-in and narrow. With [`credentialReaders`](#accounts-that-may-read-credential-secrets) set, authn writes the names of credential Secrets into
Roles of the chart, for the accounts listed there. And with `loginTimes.namespace` set, authn gives each person a Role and RoleBinding in that
namespace that let them `get` the one ConfigMap holding their own sign-in times, and nothing else; the RoleBinding owns the ConfigMap and the Role, so deleting it removes them
([behavior](./behavior.md#sign-in-times-previouslogin-and-lastlogin)).

This guide traces the bridge between the two: how the certificate encodes the user and
their groups, how the Kubernetes apiserver reads them, and how to bind roles so those
subjects gain permissions.

## 1. What the generated certificate carries

On login, authn generates a private key + an X.509 **certificate signing request** whose
subject encodes the caller's identity:

- **`CommonName` (CN) = the username**;
- **`Organization` (O) = the groups** — one `O` entry per group; nothing is injected or
  defaulted (authn adds no cluster-side default group).

Code-traced (paths under `go/authn/`):

- `internal/helpers/kube/certs.go:38-45` — `NewCertificateRequest` sets
  `pkix.Name{CommonName: username, Organization: groups}`.
- `internal/helpers/kube/config/gen.go:24-36` — `generateClientCertAndKey` passes the
  resolved `username`/`groups` straight into that request.

**Where the username and groups come from is strategy-specific** — but whatever the
source, they land in the cert's CN and O the same way:

| Strategy | Username (→ CN) | Groups (→ O) |
|---|---|---|
| `basic` | the `User` CR's `metadata.name` | the `User`'s `spec.groups[]` |
| `serviceaccount` | the mapping CR's `metadata.name` | the mapping's `spec.groups[]` |
| `oidc` | the `preferred_username` claim (DNS-1123-normalized) | the `groups` claim |
| `oauth` | the `preferred_username` field (DNS-1123-normalized) | the `groups` field |
| `ldap` | the entry's `uid` attribute | the groups `spec.groupSearch` finds ([api](./api.md#ldap-group-search)); not the entry's `ou` (before #72 it was) |

(`basic/login.go:131`, `oidc/login.go:161`, `oauth/login.go:176`,
`ldap/support.go:226`, and the serviceaccount mapping; see [behavior](./behavior.md)
for the per-strategy detail.) The RBAC below is identical regardless of strategy — it
binds to the resulting **username** and **groups**.

authn wraps the request in a Kubernetes `CertificateSigningRequest` with signer
**`kubernetes.io/kube-apiserver-client`**, creates it, **self-approves** it, and waits for
the cluster's signer (kube-controller-manager, using the cluster CA) to issue the cert
(`certs.go:160-177`, `config/gen.go:36-84`). Because the cert is signed by the cluster CA
under the kube-apiserver-client signer, the apiserver trusts it for client authentication.

> The broad CSR permissions **authn itself** needs to create and approve those requests are
> a separate concern — see [gotchas → "CSR RBAC is mandatory"](./gotchas.md#csr-rbac-is-mandatory--and-broad).
> That RBAC lets authn *mint* certs; the RBAC in this guide governs what the *minted user*
> can then do.

## 2. How Kubernetes turns the certificate into a subject

When the user calls the apiserver with that kubeconfig, the X.509 **client-cert
authenticator** maps the certificate subject onto the request's identity:

| Certificate field | Becomes | RBAC subject `kind` |
|---|---|---|
| `CN` (CommonName) | the **user** name | `User` |
| each `O` (Organization) | a **group** membership | `Group` |

Kubernetes also adds every authenticated caller to the built-in `system:authenticated`
group automatically — so a user with no explicit binding is *authenticated* but
*unauthorized* (`403`) until a Role is bound to their username, one of their groups, or a
group like `system:authenticated`.

## 3. Binding roles to the identity

RBAC has two halves: a **role** (a set of permissions — namespaced `Role` or cluster-wide
`ClusterRole`) and a **binding** (`RoleBinding` for a namespace, `ClusterRoleBinding`
cluster-wide) that grants that role to **subjects**. To authorize an authn identity, make
its user or group a subject.

### Bind to a user (the certificate CN)

Grant one specific person a role. The subject `name` must equal the `User`'s
`metadata.name` (= the CN):

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: cyberjoker-edit
  namespace: demo-system
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: edit                 # a built-in ClusterRole, used namespace-scoped here
subjects:
  - apiGroup: rbac.authorization.k8s.io
    kind: User
    name: cyberjoker         # == User metadata.name == certificate CN
```

### Bind to a group (the certificate O)

Bind once to a group and **every** user that lists it in `spec.groups[]` inherits the
permissions — the scalable lever. Given a `User` with `spec.groups: [devs]`:

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: devs-view
  namespace: demo-system
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: view
subjects:
  - apiGroup: rbac.authorization.k8s.io
    kind: Group
    name: devs               # == an O= entry from User spec.groups
```

### Cluster-wide

For permissions across all namespaces, use a `ClusterRoleBinding` with the same subject
shapes — e.g. grant an admin user `cluster-admin`:

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: admin-cluster-admin
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: cluster-admin
subjects:
  - apiGroup: rbac.authorization.k8s.io
    kind: User
    name: admin
```

## 4. End-to-end example

Define the identity (authn `User` — see [examples/basic-user](../examples/basic-user/README.md)),
then bind RBAC to it:

```yaml
# 1) identity — basic strategy: on login authn mints a cert with CN=cyberjoker, O=devs
apiVersion: basic.authn.krateo.io/v1alpha1
kind: User
metadata:
  name: cyberjoker
  namespace: krateo-system      # MUST be authn's operator namespace
spec:
  displayName: Cyber Joker
  groups:
    - devs
  passwordRef:
    namespace: krateo-system
    name: cyberjoker-password
    key: password
---
# 2) authorization — bind the "devs" group to a namespaced role
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: devs-view
  namespace: demo-system
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: view
subjects:
  - apiGroup: rbac.authorization.k8s.io
    kind: Group
    name: devs
```

In a full Krateo install this is exactly how the seeded users are wired: the **portal**
component provisions an `admin` user bound to `cluster-admin` and a `cyberjoker` demo user
bound namespace-scoped (toggled by `componentValues.portal.enableAdminUser` /
`enableCyberjokerUser` on the installer) — the RBAC lives outside authn, bound to the
identities authn issues.

## 5. Things worth knowing

- **The subject name is a plain string match.** A `RoleBinding` to user `cyberjoker` matches
  the cert CN `cyberjoker` exactly — a typo, or a rename of the `User` CR, silently drops
  the grant. Groups match the same way against the `O=` entries.
- **Groups are the durable, scalable lever.** Bind a role to a group once; add or remove
  members by editing each `User`'s `spec.groups[]`. No RBAC change is needed to onboard a
  new person into an existing group.
- **RBAC outlives the certificate.** The minted cert is short-lived (its lifetime is the
  configured cert duration) and re-issued on every login, but it always carries the same CN
  and O for a given `User`, so bindings — keyed on the stable user/group *names* — keep
  working across re-logins. You bind once, not per session.
- **No binding ⇒ 403.** Authentication succeeding only means the apiserver knows *who* the
  caller is. Without a Role bound to their user, one of their groups, or a broad group like
  `system:authenticated`, every authorized action is denied.
- **`User` CRs must live in authn's operator namespace** (the release namespace) or they are
  invisible to the resolver — but the **RBAC** objects live wherever the permission applies
  (`RoleBinding` in the target namespace, `ClusterRoleBinding` cluster-wide).

### Finding the names to reserve

A group name is reserved by the installation (`groups.reserved`) so that no identity can carry a
name the cluster binds for itself. The candidates are the group names your RoleBindings and
ClusterRoleBindings already grant rights to and that contain no `/` (a full-path group such as
`/admins` can never equal one). This reads bindings only, and writes nothing:

```sh
kubectl get clusterrolebindings,rolebindings --all-namespaces -o json \
  | jq -r '[.items[].subjects[]? | select(.kind == "Group") | .name
            | select(startswith("system:") | not) | select(contains("/") | not)] | unique[]'
```

Each line is a name some binding grants rights to. Entries are compared verbatim: a name written here without a `/` reserves only that bare name. Review them: the ones your own identity
sources legitimately send (a team's `devs`) stay out of the list; the ones that belong to the
cluster or its tooling (`kubeadm:`-style names, a provider's or distribution's) go in, an exact
name or, for a family, a prefix ending in `:`. Names under `system:` are refused already. With
`groups.requireFullPath` on, every group an identity source sends has a `/`, so none of these can
be sent by one at all; an LDAPConfig's `spec.groupPrefix` gives LDAP groups theirs.

### Who may move a username

With `usernames.move.enabled`, `POST /usernames/move` moves a username to a new account of the same person
([behavior](./behavior.md#moving-a-name-to-a-new-identity)). authn asks Kubernetes whether the caller has the verb `move` on
`people.person.authn.krateo.io`, with the username and groups of the caller's step-up token. The chart gives it to nobody. A rule with the
verb `*` on this resource, such as `cluster-admin`, has it already.

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: move-usernames
rules:
  - apiGroups: ["person.authn.krateo.io"]
    resources: ["people"]
    verbs: ["move"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: move-usernames
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: move-usernames
subjects:
  - apiGroup: rbac.authorization.k8s.io
    kind: Group
    name: identity-admins
```

Whoever has this right can give anybody's username, with all its rights, to another account: bind it to as few people as possible.
With `people.namespace` set, a RoleBinding in that namespace is enough; without it, only a ClusterRoleBinding counts.

authn itself gets `create` on `subjectaccessreviews.authorization.k8s.io`, only while the setting is on.

### Who may write Users and ServiceAccount mappings

A `User` or a ServiceAccount mapping carries groups, and RBAC can't say which groups somebody may write into one. `groups.writers`
can, with two `ValidatingAdmissionPolicy` objects for the release namespace (Kubernetes 1.30 or later). It is off by default:

```yaml
groups:
  writers:
    mode: report          # off | report | refuse
    protected: ["/admins"]
    allowed:
      - name: administrators
        userGroups: ["kubeadm:cluster-admins"]
        names: ["*"]
        groups: ["admins"]
        groupPrefixes: ["team-"]
        mappingRights: [delegation, usernameCheck]
      - name: portal-chart
        userPrefixes: ["system:serviceaccount:example-system:portals-v"]
        names: ["admin"]
        groups: ["admins"]
        mayTakeAway: true
```

- **Who:** `users`, `userPrefixes` and `userGroups` of an entry; one match is enough. Nobody else may write one of these objects,
  also without a group. Cluster administrators have to be listed too, and so does the ServiceAccount that installs a chart with a
  User or a mapping in it. A beginning in `userPrefixes` stands for every ServiceAccount of that namespace whose name starts with it.
- **Which objects:** `names`, exact or a beginning with `*` at the end; `*` alone is every name. A User's name is its username, and a
  binding or a delegation policy can name it directly: give `*` only to administrators. An entry doesn't limit which
  ServiceAccount a mapping is for; a ServiceAccount in two mappings can't sign in.
- **Which groups:** `groups` are exact, as written in `spec.groups`; `groupPrefixes` are beginnings. An entry with neither may write
  only objects without a group. If several entries match a writer and the name, each group needs one that covers it.
- **`protected`:** a beginning never covers one of these, only its exact name in `groups` does. `/admins` stands for `admins`,
  `/admins` and everything below, in any case; `/org/leads` also for `leads`.
- **`mappingRights`:** a mapping may have `clientAssertion`, `delegation`, `sessionEnd`, `usernameCheck`, `usernameLookup`,
  `usernameReserve` or `usernameRetire` only if they are listed here.
- **`mayTakeAway`** (default `false`): the writer owns every object in `names`, and may take away groups and mapping rights it may not
  give. Only what the object has after the write is checked, not what it had before. It still can't give anything that isn't in its
  entry. Don't set it on an entry whose `names` cover objects of others.
- A group with an empty, `.` or `..` part, a `/` at the end, `%2e` or `%2f` is refused for every writer.
- **An update is checked** when it changes the groups, a User's `passwordRef`, or any field of a mapping but its `displayName`, and
  when it enables a disabled User. The writer then has to be allowed the groups and mapping rights the object had before, too: somebody
  who may not give a group can't take it away either (unless the entry has `mayTakeAway`), but can disable the object, or delete it if RBAC allows. So take a group or a right
  out of an entry only after the chart no longer uses it. Other updates and every delete go through, and objects that exist keep working.

Switch it on in this order:

1. Set `mode: report` and list the writers. Leave it on through at least one update of every chart that writes these objects. A writer
   gets a warning with `GroupWriterNotAllowed` or `GroupNotPlain`; the API server's audit log has the same under
   `validation.policy.admission.k8s.io/validation_failure`.
2. Look once at the objects that exist: `kubectl -n <namespace> get users.basic.authn.krateo.io,serviceaccounts.serviceaccount.authn.krateo.io -o json | jq -r '.items[] | [.kind, .metadata.name, (.spec.groups // [] | join(" "))] | @tsv'`.
   The policies don't check those.
3. Set `mode: refuse`.

#### Which account wrote last without being on the list

In mode `report` only the writer sees the warning. With `groups.writers.recordLastRefused: true` the object itself shows it, too
(default `false`; it does nothing with `mode: "off"`). The API server writes two annotations at each write that the list doesn't allow:

| Annotation | Value |
|---|---|
| `authn.krateo.io/last-refused-writer` | the account's username, at most 512 characters |
| `authn.krateo.io/last-refused-generation` | the `metadata.generation` this write made |

```sh
kubectl -n <namespace> get users.basic.authn.krateo.io,serviceaccounts.serviceaccount.authn.krateo.io -o json | jq -r '.items[]
  | [.kind, .metadata.name, .metadata.annotations["authn.krateo.io/last-refused-writer"], .metadata.annotations["authn.krateo.io/last-refused-generation"], .metadata.generation]
  | select(.[2]) | @tsv'
```

- **Who sees it:** everybody who may read the object sees the account's name.
- **When:** there is no time, because these policies have no clock. If the recorded generation is still the object's
  `metadata.generation`, nobody has changed its spec since. The API server's audit log has the time.
- **It stays** through later allowed writes, until another write that isn't allowed replaces it. No writer can set, change or remove
  it, administrators included: what they send there is put back to what is stored. To remove it, switch the setting off and then run
  `kubectl annotate <object> authn.krateo.io/last-refused-writer- authn.krateo.io/last-refused-generation-`.
- **With `mode: refuse`** a refused write isn't stored, so nothing new is recorded; the refusal and the audit log name the account. An
  earlier record stays.
- **If recording fails,** the write goes through without a record, and the list decides as before. One exception is Kubernetes' own: for
  some seconds after the CRDs are installed or the API server has started, it can answer a write of these objects with
  `503 ServiceUnavailable`; the writer has to try again.
- **What it needs:** two `MutatingAdmissionPolicy` objects with their bindings, as `admissionregistration.k8s.io/v1` (Kubernetes 1.36 or
  later). On a cluster that doesn't serve them the chart fails with a message. `helm template` doesn't ask the cluster: add
  `--api-versions admissionregistration.k8s.io/v1/MutatingAdmissionPolicy`. Who installs the chart needs `get`, `create`, `update`, `patch` and
  `delete` on `mutatingadmissionpolicies` and `mutatingadmissionpolicybindings`, as on the two validating kinds.

To go back, set `mode: "off"`. Before going back to a chart without this setting, take `groups.writers` out of the values: the older
chart refuses it. If the list shuts everybody out, a cluster administrator can still change the setting with Helm, or delete the two
`ValidatingAdmissionPolicyBinding` objects whose names end in `-users-writers` and `-mappings-writers`; the next Helm upgrade creates them again.

The policies don't cover who may write the Secret a User's password is in, request tokens for a mapped ServiceAccount, or write
authn's sign-in configurations: give those rights only to administrators.

### Accounts that may read credential Secrets

`credentialReaders` (default `[]`) lists accounts that may read single credential Secrets by name:

```yaml
credentialReaders:
- name: reader
  namespace: apps
  serviceIdentities: [nightly-job]   # optional
```

| Who | Gets | Where |
|---|---|---|
| each listed account | `get` on the credential Secrets of persons, by name: `<username>-clientconfig`, `<username>-clientconfig-stepup`, `delegated-<hash>` | 16 Roles `<release>-credential-readers-<0 to 15>` in authn's namespace, whose rules authn writes |
| an account with `serviceIdentities` | `get` on `<username>-clientconfig` of each of them | one Role `<release>-credential-reader-<hash>`, written by the chart, for that account alone |
| authn | `get` and `update` on exactly those 16 Roles | its own Role |

- **A reader can act as any person who is signed in:** a credential Secret holds the certificate and its key. List an account only if
  that is what it is for, and run nothing else under it. There is no `list` and no `watch`, and no right on any other Secret.
- authn may already read every Secret in its namespace, so Kubernetes lets it grant this (it refuses a Role that grants more than its
  author holds). If you take `get` on Secrets from authn, these writes are refused.
- A Role here has no rule while it has no name: a rule without `resourceNames` would be every Secret.
- The chart renders the 16 Roles without a `rules` key, so an upgrade leaves the names alone. `helm upgrade --force` replaces the
  objects, and then the names are missing until the leader's next pass, at most 5 minutes.
- To see what a reader may do: `kubectl auth can-i get secret/<name> -n <authn's namespace> --as system:serviceaccount:<namespace>:<name>`.

How the names get there, and what you see of it: [behavior](./behavior.md#accounts-that-may-read-credential-secrets-credentialreaders).

### Refusing the changes of blocked people

With `people.blockedPolicy.mode`, Kubernetes refuses the changes of a person who is
[blocked](./behavior.md#ending-a-sign-in-and-blocking-a-person-authn260). It is off by default:

```yaml
people:
  namespace: authn-people
  blockedPolicy:
    mode: report          # off | report | refuse
```

authn writes the names of the blocked people into one object, `blocked` of the kind `BlockedPeople`, in `people.namespace`. The
`ValidatingAdmissionPolicy` `<fullname>-blocked-people` compares it with who asks, for create, update, delete and connect requests
(`exec`, for example) on every resource in the cluster. The refusal is `403` with
`AccountBlocked: this account is blocked on this installation; ask an administrator`.

- **Who is compared:** only certificates with the group `krateo:principal:human` or `krateo:principal:delegated`, which authn alone
  gives. ServiceAccounts, nodes and the cluster's own administrator certificate are never refused, whatever is on the list.
- **A missing kind or an error in the policy refuses nobody**, so it can't stop the cluster.
- **Who may write the list:** only authn's ServiceAccount, and nobody may delete it (a second policy,
  `<fullname>-blocked-people-writers`). The one exception is the namespace controller, so that the whole namespace can be deleted.
- **authn's rights**, only while the mode is not `off`, in that namespace: `create` on `blockedpeople.person.authn.krateo.io`, and
  `get` and `update` on the one named `blocked`.
- **Whoever installs the chart** needs `get` on `blockedpeople.person.authn.krateo.io` too: Kubernetes asks this of anybody who
  creates a policy that reads an object. A cluster administrator has it.

Switch it on in this order: upgrade the `authn-crds` chart, set `mode: report`, look at the warnings and at the API server's audit log
(`validation.policy.admission.k8s.io/validation_failure`), then set `mode: refuse`. Wait each time for `list of blocked people compared` in
the log of the leader: before it the list can be old. Right after the kind was installed for the first time, the API server can also need
about half a minute to know it, and until then the policy refuses nobody.

An admission policy sees changes and connections only: Kubernetes never asks it about reads (`get`, `list`, `watch`).

To go back, set `mode: "off"`: both policies and authn's rights go, the object stays and does nothing. Before going back to a chart
without this setting, take `people.blockedPolicy` out of the values: the older chart refuses it. If the list is wrong, a cluster
administrator can delete the `ValidatingAdmissionPolicyBinding` `<fullname>-blocked-people`; the next Helm upgrade creates it again.

## See also

- [behavior](./behavior.md) — the login/response contract and where each strategy sources
  username/groups (CN/O).
- [api](./api.md) — the six `*.authn.krateo.io` CRDs, including `User.spec.groups`.
- [gotchas](./gotchas.md#csr-rbac-is-mandatory--and-broad) — the CSR RBAC **authn itself**
  needs to mint certs (distinct from this guide).
- [examples/basic-user](../examples/basic-user/README.md) — a `User` + password Secret.
