---
type: Configuration
title: authn — configuration
description: The whole config surface — Helm values, the env-var ConfigMap contract, flags and the OTel gates — with defaults.
resource: oci://ghcr.io/krateo-platformops/charts/authn
tags: [helm, values, env, flags]
timestamp: 2026-08-07T00:00:00Z
---

# Configuration

Everything is driven by the `authn` Helm chart
([`helm/authn/values.yaml`](../helm/authn/values.yaml)). The authoritative
machine-readable surface is
[`helm/authn/values.schema.json`](../helm/authn/values.schema.json) — every value is
typed and validated there; this page explains, it does not re-enumerate.

## The env contract

The container takes **no direct `env:` array**. Every value that reaches the process
goes through `envFrom`
([`deployment.yaml`](../helm/authn/templates/deployment.yaml)):

1. the chart-managed ConfigMap
   ([`configmap.yaml`](../helm/authn/templates/configmap.yaml)) — `AUTHN_PORT` (from
   `service.port`), `AUTHN_NAMESPACE` + `POD_NAMESPACE` (the release namespace),
   `AUTHN_EXACT_USERNAMES` (from `exactUsernames.enabled`),
   `AUTHN_STRIP_EXPIRED_CREDENTIALS` (from `expiredCredentials.strip`),
   `AUTHN_BASIC_LISTED` (from `basic.listed`), `AUTHN_RETURN_KUBECONFIG` (from `signIn.returnKubeconfig`),
   `AUTHN_SIGNIN_ACCOUNT_HASH` (from `signIn.accountHash`, only when `true`), `AUTHN_RESERVED_GROUPS` and
   `AUTHN_REQUIRE_FULL_PATH` (from `groups.reserved` and `groups.requireFullPath`),
   `AUTHN_USERNAMES_REFUSED_PREFIXES` and `AUTHN_USERNAMES_REFUSED_PARTS` (from
   `usernames.refusedPrefixes` and `usernames.refusedParts`, each only when not empty),
   `AUTHN_USERNAMES_MOVE_ENABLED` and `AUTHN_USERNAMES_MOVE_STEPUP_MAX_AGE` (from `usernames.move`, only when enabled),
   `AUTHN_SIGNIN_LIMIT_PEOPLE` and `AUTHN_SIGNIN_LIMIT_SERVICES` (from `signInLimit.people` and
   `signInLimit.services`, each only when not 0),
   `AUTHN_CREDENTIAL_READER_ROLES` (the Roles of `credentialReaders`, only with a reader),
   `AUTHN_ONE_INSTALLATION_MODE` (from `oneInstallation.mode`, only when not `off`),
   `AUTHN_PEOPLE_BLOCKED_LIST` (from `people.blockedPolicy.mode`, only when not `off`), plus everything under
   `.Values.env`;
2. the JWT signing-key Secret — `jwt.signKeySecretName` (default `authn-jwt-signing-key`, key
   `jwt.signKeySecretKey` / `private.pem`), mounted as a **file** (not injected as an
   env value) and read via `JWT_SIGN_KEY_FILE`; the pod does not start without it. See
   [jwt-jwks](./jwt-jwks.md).

A `checksum/configmap` pod annotation rolls the Deployment when the ConfigMap
changes. Every flag of the binary has an env fallback (`go/authn/main.go:49-80`), so
`env.*` is the whole runtime surface.

## Helm values (top level)

| Value | Default | Effect |
|---|---|---|
| `image.registry` / `image.repository` | `ghcr.io` / `krateo-platformops/authn` | The app image. `global.imageRegistry` relocates the registry host for mirror/air-gapped installs (repository path preserved). |
| `image.tag` | `""` (= chart `appVersion`) | Pin only to diverge from the released pairing. |
| `service.type` / `service.port` | `ClusterIP` / `8082` | The public port serves logins, `/strategies` and probes; the port value feeds `AUTHN_PORT`. |
| `internal.port` | `8090` | The internal listener (`GET /openapi-internal.json` describes all of it: `POST /usernames/check`, `POST /usernames/lookup`, `POST /usernames/reserve`, `POST /usernames/release`, `POST /sessions/end`, `POST /sessions/unblock`, once the audit library has its action `POST /usernames/retire`, and with `internal.tls` `POST /delegate/token`), served by the ClusterIP Service `<release>-internal`; feeds `AUTHN_INTERNAL_PORT`. Never route it publicly. |
| `internal.networkPolicy.enabled` | `true` | A NetworkPolicy on authn's pods: the public port (`http`) stays open, the internal port admits only `internal.networkPolicy.from`. Enforced only where the cluster's network enforces NetworkPolicies. |
| `internal.tls.issuerRef` | `{kind: "", name: ""}` (TLS off) | A cert-manager CA `Issuer` or `ClusterIssuer` (`kind` one of the two) to serve the internal listener over TLS only (#145): the chart requests a Certificate for `<release>-internal.<namespace>.svc` (and its short forms), mounts `<release>-internal-tls`, and sets `AUTHN_INTERNAL_TLS_CERT_FILE`/`AUTHN_INTERNAL_TLS_KEY_FILE`. Callers trust the CA through a trust-manager Bundle. |
| `internal.networkPolicy.from` | identity-lifecycle's controller pods (`app.kubernetes.io/name` and `app.kubernetes.io/instance`: `identity-lifecycle`) in authn's namespace | NetworkPolicy ingress peers (`namespaceSelector` and/or `podSelector`) allowed to reach the internal port. Never empty: the chart refuses an empty list, which would admit everyone. A gateway that uses `POST /delegate/token` must be listed here too; the list replaces the default, so keep the entries still needed. Example, for identity-lifecycle's people service too: `[{podSelector: {matchLabels: {app.kubernetes.io/name: identity-lifecycle, app.kubernetes.io/instance: identity-lifecycle}}}, {podSelector: {matchLabels: {app.kubernetes.io/name: identity-lifecycle-people, app.kubernetes.io/instance: identity-lifecycle}}}]`. |
| `tls.issuerRef` | `{kind: "", name: ""}` (off) | TLS as an option for the public surface inside the cluster: a cert-manager CA `Issuer` or `ClusterIssuer`. Set, authn serves the public routes over TLS too, on ports of their own next to the plain ones ([behavior](./behavior.md#tls-on-the-public-surface)). The chart requests one Certificate for `<release>` and `<release>-edge`, Secret `<release>-tls`. Feeds `AUTHN_TLS_CERT_FILE`/`AUTHN_TLS_KEY_FILE`. |
| `tls.port` | `8443` | The public routes over TLS, on the Service `<release>` (port name `https`). Used only with `tls.issuerRef`; must differ from every other port. Feeds `AUTHN_TLS_PORT`. |
| `tls.edgePort` | `8444` | The edge listener over TLS, on the Service `<release>-edge` (port name `edge-https`): the same rules as `edge.port`, the client's address included. Used only with `tls.issuerRef`; must differ from every other port. Feeds `AUTHN_EDGE_TLS_PORT`. |
| `edge.port` | `8092` | The edge listener (its container port is named `edge`, a contract other charts select pods by; the number may change, the name never does): the public routes, for the trusted edge proxy, served by the ClusterIP Service `<release>-edge`; always on; feeds `AUTHN_EDGE_PORT`. Must differ from `service.port` and `internal.port`. |
| `edge.clientAddress.enabled` | `false` | Read the client's address from `edge.clientAddress.header`, on the edge port only, and record it as `krateo.request.client_address` ([behavior](./behavior.md#audit-records)). Off: the header is ignored on every port, the edge one too. Feeds `AUTHN_CLIENT_ADDRESS_HEADER` (set only when on). |
| `edge.clientAddress.header` | `X-Krateo-Client-Address` | The header the proxy overwrites with the address it established. Letters, digits and hyphens; never `X-Forwarded-For`. |
| `edge.networkPolicy.from` | `[]` | The NetworkPolicy peers allowed to reach the edge port (`namespaceSelector` and/or `podSelector`, as in `internal.networkPolicy.from`). **Required with `edge.clientAddress.enabled`** (the schema and the template both refuse an empty one: it would admit everyone and let any pod forge the address) unless `managedExternally`. No default: the chart does not know your proxy. For a Gateway API gateway use its namespace plus the label `gateway.networking.k8s.io/gateway-name`. A pod label is not proof: whoever may create pods in that namespace can copy it. |
| `edge.networkPolicy.managedExternally` | `false` | `true` renders no edge rule, for a virtual cluster whose proxy runs in the host cluster. The rule must then be made where the proxy and authn's synced pods are: a NetworkPolicy selecting authn's pods that allows TCP ingress to the edge port from the proxy's pods only, and, because a policy that selects pods isolates every port it does not list, also keeps the public port (and the internal port, unless another policy covers it) as they are. In a virtual cluster the policy may not be synced to the host at all, so the rule has to be made in the host cluster, on the pods where they really run. Whoever administers a virtual cluster can replace its authn, and so can write any address into that cluster's own audit records; the host cluster's records are not affected. Test that a pod that is not the proxy cannot reach the edge port. |
| `exactUsernames.enabled` | `false` | Exact session-Secret names ([#140](https://github.com/krateo-platformops/authn/issues/140)) and the identity keys ([#144](https://github.com/krateo-platformops/authn/issues/144)); feeds `AUTHN_EXACT_USERNAMES` (`"true"`/`"false"`). On, a session Secret is `<username>-clientconfig` exactly (an identity source's name that can't be is refused, `name_not_issued`), is read exact-then-legacy with an ownership check, and every Secret authn writes carries `authn.krateo.io/username` and the labels `authn.krateo.io/principal` and `authn.krateo.io/username-label`, which a startup backfill stamps where absent. **Turn it on for a cluster only once** snowplow's exact-then-legacy reader (snowplow#1382) is rolled out there **and** the Kyverno tenant handover is done (`tenant-namespace-on-login` deleted, acmp's tenant-policy design §3.2 step 3). installer sets it per cluster. With it on, authn refuses to start unless `AUTHN_USERNAME` is already lowercase `[-a-z0-9]` of at most 63 characters (the default `authn` is). Don't also set `env.AUTHN_EXACT_USERNAMES`: the chart fails to render, naming the value to set. Adding this chart version renders the new ConfigMap key even with the flag off, which changes `checksum/configmap` and rolls the pod once. See [behavior](./behavior.md#exact-session-secret-names-exactusernames). |
| `expiredCredentials.strip` | `false` | Strip a person's expired credential, keep the Secret; feeds `AUTHN_STRIP_EXPIRED_CREDENTIALS` (`"true"`/`"false"`). On, the leader replica removes the expired client certificate, key and any kubeconfig or token data from the `<username>-clientconfig` Secret of a basic, ldap, oauth or oidc identity every 5 minutes, and **keeps** the Secret with its claim, labels, annotations and owners, since the claim is what admits the person's next sign-in (deleting it would make that sign-in a first claim, refused `name_bound`). Only a Secret with a claim (and, with `exactUsernames`, the username annotation) is stripped; the rest is kept. **Needs snowplow 1.12.96 or later**, which counts a stripped Secret as a missing credential and answers `401`. Don't also set `env.AUTHN_STRIP_EXPIRED_CREDENTIALS`: the chart fails to render. The ConfigMap key renders even with it off, so upgrading rolls the pod once. Needs no new RBAC (authn already updates Secrets in its namespace). See [behavior](./behavior.md#expired-credentials-are-stripped-never-deleted). |
| `loginTimes.namespace` | unset | Going away: the sign-in's answer has `previousLogin` ([api](./api.md)). Where each person's sign-in times are recorded; feeds `AUTHN_LOGIN_TIMES_NAMESPACE`. Set, the chart creates the namespace (removed with everything in it when you unset the value) and authn's Role in it (ConfigMaps, Roles and RoleBindings: get, create, update; delete on Roles only; update on `rolebindings/finalizers`; nothing cluster-scoped), and every successful basic, oidc, ldap or oauth sign-in writes `login-times-<h>` there. Unset, nothing is recorded and nothing is created. No schema default. Don't also set `env.AUTHN_LOGIN_TIMES_NAMESPACE`: the chart fails to render. See [behavior](./behavior.md#sign-in-times-previouslogin-and-lastlogin). |
| `people.namespace` | unset | Where each person's `Person` object is written; feeds `AUTHN_PEOPLE_NAMESPACE`. Set, the chart creates the namespace (kept on uninstall), authn's Role in it (`get`, `list`, `watch`, `create`, `update`, `delete` on `people`; nothing cluster-scoped), a Role `<fullname>-people-reader` (`get`, `list`, `watch`) bound to nobody, and a ValidatingAdmissionPolicy with its binding that lets only authn's ServiceAccount create or update a person and delete one only when it is `Reserved`. **Needs Kubernetes 1.30 or later** (the chart fails to render below that) and the Person CRD, so **upgrade the `authn-crds` chart first**: without it every write fails and is logged. The leader creates the objects of everybody who already signed in within one pass of starting (and every 5 minutes after), and each sign-in writes its own. A process that removes people needs the `delete` verb from its own Role. Unset, nothing is written or rendered. No schema default. Don't also set `env.AUTHN_PEOPLE_NAMESPACE`: the chart fails to render. See [behavior](./behavior.md#the-person-object). |
| `people.createNamespace` | `true` | Whether the chart creates `people.namespace`. `false`: for a namespace that is there already, with its own labels or quotas; it must exist before the installation, and authn's Role in it, the Role for readers and the admission policy are rendered as before. Changed to `false` on an installed release, the namespace and its objects stay. |
| `people.includeGroups` | `false` | Also write `status.issuedGroups` on each Person object (needs `people.namespace`; feeds `AUTHN_PEOPLE_INCLUDE_GROUPS`): the groups issued with the last session credential, after `onlyAllowedGroups` and every check, without authn's `krateo:principal:*` and `krateo:loa:*` marks; at most 256 of at most 256 characters. As issued at the last sign-in, renewed only by a sign-in, valid at most until `credentialUntil`, not what the identity provider says today. `[]`: there was no group; missing: unknown. `status.issuedGroupsIncomplete: true` beside it: a group was too long or one too many, and is not in the list. Off: not written, and existing values are removed at the next write. Don't also set `env.AUTHN_PEOPLE_INCLUDE_GROUPS`: the chart fails to render. |
| `people.includeAccount` | `false` | Also write `status.account` (`issuer`, `id`) on each Person object (needs `people.namespace`; feeds `AUTHN_PEOPLE_INCLUDE_ACCOUNT`): the account of the last sign-in, for oidc sign-ins only. Personal data: give the reader Role only to who needs it. Off: not written, and an existing one is removed at the next write. Install the authn-crds chart of the same version first: an older one drops the field. Don't also set `env.AUTHN_PEOPLE_INCLUDE_ACCOUNT`: the chart fails to render. |
| `people.keepOwner` | `false` | Keep on each Person object whose username it is (`status.ownerHash`, a SHA-256), and use it when the sign-in Secret is missing ([behavior](./behavior.md#whose-the-username-is-peoplekeepowner)). Needs `people.namespace`: the chart fails without it, and authn refuses to start (feeds `AUTHN_PEOPLE_KEEP_OWNER`). When on, a name without a Secret needs a readable Person object: otherwise `503`. Off: nothing is written or used, and a value that is there stays. Install the authn-crds chart of the same version first: an older one drops the field, and authn warns about it in its log. Don't also set `env.AUTHN_PEOPLE_KEEP_OWNER`. |
| `people.blockedPolicy.mode` | `off` | Kubernetes refuses the changes of a [blocked person](./behavior.md#ending-a-sign-in-and-blocking-a-person-authn260). `off`: nothing is rendered and no list is written. `report`: a change that would be refused goes through, with a warning to the person and an entry in the API server's audit log. `refuse`: it is refused with `AccountBlocked`. Use `report` first. Needs `people.namespace` (the chart fails to render without it) and the `BlockedPeople` CRD, so **upgrade the `authn-crds` chart first**. Rendered as `AUTHN_PEOPLE_BLOCKED_LIST` when it is not `off`; the chart refuses that key in `env`. See [rbac](./rbac.md#refusing-the-changes-of-blocked-people). |
| `basic.listed` | `true` | Whether `GET /strategies` lists `basic`; feeds `AUTHN_BASIC_LISTED` (`"true"`/`"false"`). `true`: `basic` is listed whenever a basic `User` exists (as before). `false`: it is left out although Users exist, so a login page shows only the other strategies (a tenant child with parent SSO shows only the SSO button and keeps a break-glass `admin` User). `/basic/login` is unchanged and still authenticates a direct call. **Not a security control**, like OIDCConfig `spec.listed: false`: it only hides the form; whoever can reach `/basic/login` can still try it. Don't also set `env.AUTHN_BASIC_LISTED`: the chart fails to render. The ConfigMap key is new, so upgrading rolls the pod once (`checksum/configmap`), whatever the value. |
| `signIn.returnKubeconfig` | `false` | Whether the answer to a person's sign-in (basic, ldap, oauth, oidc) carries their kubeconfig as `data`; feeds `AUTHN_RETURN_KUBECONFIG`. `/basic/login?d` is unchanged. Don't also set `env.AUTHN_RETURN_KUBECONFIG`: the chart fails to render. |
| `signIn.accountHash` | `false` | Whether the token of an OIDC sign-in and of a step-up says which account signed in, as a hash ([`account_hash`](./jwt-jwks.md#what-a-token-looks-like)); feeds `AUTHN_SIGNIN_ACCOUNT_HASH`. Off, nothing is rendered. Don't also set `env.AUTHN_SIGNIN_ACCOUNT_HASH`: the chart fails to render. |
| `publicURL` | `""` | The https URL authn is served at from outside the cluster, without a trailing slash (`http://` is refused by the schema and at start); feeds `AUTHN_PUBLIC_URL`. The issuer and endpoints of `GET /.well-known/oauth-authorization-server` are absolute under it, and a client assertion must be addressed to `<publicURL>/token`. Required when `oauthClients.clients` is set (the chart fails to render without it, and authn refuses to start). Don't also set `env.AUTHN_PUBLIC_URL`: the chart refuses both. |
| `oauthClients.clients` | `[]` | The OAuth 2.0 clients of `POST /token` (client credentials): `clientId`, `username`, `groups`, `principal`, `maxTokenTTL`, `secretRef` (the Secret key holding the hex SHA-256 digest of the client secret) and/or `certificateRef` (the certificate of the assertion key). Rendered as a ConfigMap, mounted at `/etc/authn/oauth-clients/` and named by `AUTHN_OAUTH_CLIENTS_FILE`; adding a client rolls the pod. The chart adds a Role per namespace that lets authn `get` exactly the referenced Secrets, by name. Empty: no client, `/token` refuses every request. See [api](./api.md#oauth-clients-post-token). |
| `pam.credentialsNamespace` | `""` (off) | Serves `POST /pam/exchange` (the break-glass exchange; see [behavior](./behavior.md#the-break-glass-exchange-pamexchange)) and names the namespace of the credential Secrets `pam-<grant>`. With it the chart grants authn `get` on `grants.breakglass.krateo.io` (a ClusterRole: Grants are cluster-scoped) and `get`/`create` on Secrets in that namespace only (a Role there; the namespace must exist, unless `pam.createRole` is `false`). Env `AUTHN_PAM_CREDENTIALS_NAMESPACE`. |
| `pam.createRole` | `true` | Whether this chart creates that Role and its RoleBinding. With `true` a missing credentials namespace refuses the whole release, so authn is not installed. With `false` the namespace's owner grants authn's ServiceAccount `get` and `create` on Secrets there, and only `POST /pam/exchange` depends on it. |
| `pam.certSubjectPrefix` / `pam.certGroupPrefix` | `krateo:pam:user:` / `krateo:pam:` | Prefixes of the Grant certificate's CN (followed by the username) and O (followed by the Grant's name, a colon and the Grant's UID). Both must start with the reserved `krateo:pam:`, or authn refuses to start. |
| `pam.stepUpMaxAge` | `5m` | How old the step-up's `auth_time` may be at the exchange (`stepup_stale` beyond). |
| `pam.tokenTTL` | `10m` | The longest life of the exchange's token; it never outlives the Grant. |
| `audienceExchange.audiences` | `[]` (off) | Serves `POST /exchange` (see [behavior](./behavior.md#the-audience-exchange-exchange)): each entry `{audience, ttl, stepUpMaxAge}`. `audience` is required, unique, with no whitespace and not reserved (`krateo-pam`); `ttl` (the token's longest life) and `stepUpMaxAge` (how old the input's `auth_time` may be for this audience) are Go durations, positive and at most `15m`, default `5m` each. Rendered as a ConfigMap mounted at `/etc/authn/audience-exchange/audiences.json` (a change rolls the pod); env `AUTHN_AUDIENCE_EXCHANGE_FILE`, flag `--audience-exchange-file`. authn refuses to start on an invalid entry. |
| `delegation.policies` | `[]` (empty: nothing changes) | Namespace-scoped delegation policies: `name`, `callers.usernames` (names of ServiceAccount mappings; matched by name only), `audience` (required: the `aud` of every token the policy issues), `groupPrefix` (of the form `krateo:<name>:`; must also be in `delegation.reservedPrefixes`; scoping to the namespace is only as good as the RoleBindings: bind `<groupPrefix><namespace>` in that namespace alone), `namespaces` (RE2 patterns matched against the whole name; each must compile on its own), `ttl` (max token lifetime, a positive duration, default `10m`; the credential lasts at least 10 minutes and is not shortened by it or by editing a policy; set it to at least the caller's overall task deadline plus 2 minutes, there is no refresh). Rendered as a ConfigMap at `/etc/authn/delegation/`, named by `AUTHN_DELEGATION_POLICIES_FILE`; changing one rolls the pod. With a policy declared the chart also grants authn `get` on namespaces. See [design/namespace-scoped-delegation](./design/namespace-scoped-delegation.md). |
| `delegation.reservedPrefixes` | `[]` | Group prefixes reserved on EVERY path (basic, ldap, oauth, oidc, step-up, ServiceAccount mappings, clients, ordinary delegation: `403 ReservedGroupNotAllowed`), whether or not a policy uses them. Each entry must have the form `krateo:<name>:`. The built-in `krateo:pam:` (group and username) is always reserved, and `krateo:delegated:` usernames too. Every policy's `groupPrefix` must be listed (authn refuses to start otherwise). At start authn also lists the ServiceAccount mappings and logs an Error for each one that has a group under a reserved prefix (built-in or listed) or is named under a reserved username prefix, naming the mapping and the prefix, and starts anyway (mappings are cluster data: exiting would crash-loop every pod on one bad object, and the login-time refusal already stops that mapping): a shape-valid prefix such as `krateo:cdc:` or `krateo:services:` would otherwise refuse that mapping's every login. Only the mappings that exist at start are checked (one created later is refused at its login), and a failed list is logged as a warning and skips the check. **Removing a policy never un-reserves its prefix**; remove an entry only after every RoleBinding for it is gone. Tokens already issued stay valid until their `exp` (there is no revocation). |
| `groups.reserved` | `[]` | Group names no identity may carry, on EVERY sign-in method (basic, ldap, oauth, oidc, ServiceAccount mappings, OAuth clients, step-up) and on `POST /delegate` (authn's own token and an identity provider's): `403 GroupNameNotAllowed`, before anything is minted, with a `denied` audit record (reason `reserved_group`). An entry ending in `:` is a **prefix**, any other is an **exact name**; entries are compared **verbatim** with the group, no `/` trimmed on either side (`ops:` reserves `ops:x` and not `/ops:x`, which `/ops:` reserves: Kubernetes compares names exactly, and a binding for `viewers` never matches the full-path group `/viewers`), and the comparison is **case-sensitive**. authn's own markers (`krateo:loa:...`, `krateo:principal:human`, `krateo:principal:delegated`) and a scoped delegation's own group are exempt. An entry that is empty, has whitespace at its start or end, holds a control character, or is only `:` or `/` is refused by the schema, and authn refuses to start with one (the message names its position, never the entry). Empty by default: the names come from whoever runs the cluster, never from this chart; [rbac](./rbac.md#finding-the-names-to-reserve) shows how to find them. Feeds `AUTHN_RESERVED_GROUPS` (a JSON array). Set this value, never `env.AUTHN_RESERVED_GROUPS`: the chart refuses both. |
| `groups.requireFullPath` | `false` | `true`: every group an identity **source** (ldap, oauth, oidc, and the groups a RESTAction adds) sends must start with `/`, else `403 GroupNameNotAllowed`. authn's own markers and administrator-provisioned identities (basic Users, ServiceAccount mappings, OAuth clients) are exempt. For LDAP, whose groups have no path, set the LDAPConfig's `spec.groupPrefix` (`/ldap/`). Feeds `AUTHN_REQUIRE_FULL_PATH` (`"true"`/`"false"`). Set this value, never `env.AUTHN_REQUIRE_FULL_PATH`. |
| `groups.writers` | `mode: "off"` | Who may write a basic User or a ServiceAccount mapping in authn's namespace, and with which groups. `mode`: `off`, `report` (a write that would be refused goes through with a warning) or `refuse`. `protected`: groups that only an exact entry covers. `allowed`: the writers, the names each may write, the groups and mapping rights it may give. `recordLastRefused` (default `false`, needs Kubernetes 1.36): each object shows which account wrote last without being allowed by the list, to everybody who may read it. Needs Kubernetes 1.30. See [rbac](./rbac.md#who-may-write-users-and-serviceaccount-mappings). |
| `cors.allowedOrigins` | `["*"]` (any address) | The addresses whose pages may read authn's answers in a browser: every address people open the portal at, such as `https://portal.example.com`, without a path. If one is missing, nobody can sign in from there ([behavior](./behavior.md#frontend)). Rendered as `AUTHN_CORS_ALLOWED_ORIGINS`. |
| `usernames.move.enabled` | `false` | Serves `POST /usernames/move`: an administrator moves a username to a new account of the same person ([behavior](./behavior.md#moving-a-name-to-a-new-identity)). With it the chart grants authn `create` on `subjectaccessreviews.authorization.k8s.io`, and nobody the right to move a username ([RBAC](./rbac.md#who-may-move-a-username)). Rendered as `AUTHN_USERNAMES_MOVE_ENABLED` only when true; the chart refuses that key in `env`. Each call is one audit record, `authn.username.move`: update the audit reader to library 0.38.0 first. |
| `usernames.move.stepUpMaxAge` | `5m` | How old the administrator's step-up may be (`stepup_stale` beyond): seconds up to `999s`, or minutes, at most `1h`. `AUTHN_USERNAMES_MOVE_STEPUP_MAX_AGE`, only with `enabled`. |
| `usernames.refusedPrefixes` / `usernames.refusedParts` | `[]` / `[]` | Beginnings (`team-`) and parts (`-ops-`) of usernames given to nobody new: plain text, compared with the name's shortened form (the label `authn.krateo.io/username-label`), on basic, ldap, oauth and oidc sign-ins, `POST /usernames/check` and `POST /usernames/reserve`, not for ServiceAccount mappings or OAuth clients. The lists apply to names nobody holds. Finish or withdraw open invitations with such names before you set them. Set the same lists on every component that hands out names. An entry that is empty, longer than 56 characters, has a character other than `a-z`, `0-9` and `-`, or (prefixes) starts with `-` is refused by the schema, and authn refuses to start with one. Feed `AUTHN_USERNAMES_REFUSED_PREFIXES` and `AUTHN_USERNAMES_REFUSED_PARTS`; set these values, never the `env.*` keys. See [behavior](./behavior.md#usernames-given-to-nobody-new). |
| `signInLimit.people` / `signInLimit.services` | `0` / `0` (no limit) | How many sign-ins one pod works on at a time: the logins and the step-up of people; `/serviceaccount/login`, `/delegate`, `/delegate/token` and `/token` of services. One more is answered `503 SignInLimitReached` with `Retry-After` at once. See [behavior](./behavior.md#too-many-sign-ins-at-a-time) for how to choose it. Feed `AUTHN_SIGNIN_LIMIT_PEOPLE` and `AUTHN_SIGNIN_LIMIT_SERVICES`; set these values, never the `env.*` keys. |
| `credentialReaders` | `[]` | Accounts that may read single credential Secrets by name. Each item is a ServiceAccount (`name`, `namespace`) that gets `get`, and no `list` or `watch`, on exactly the credential Secrets of persons: authn keeps their names in 16 Roles of its namespace. `serviceIdentities` (default `[]`) lists usernames of service identities whose `<username>-clientconfig` this account may read too: a-z, 0-9 and `-`, at most 63 characters, not authn's own, none that ends in `-stepup`. Empty: nothing is rendered, read or written. Feeds `AUTHN_CREDENTIAL_READER_ROLES`; set this value, never the `env.*` key. See [behavior](./behavior.md#accounts-that-may-read-credential-secrets-credentialreaders) and [RBAC](./rbac.md#accounts-that-may-read-credential-secrets). |
| `oneInstallation.mode` | `off` | One authn per cluster: what a second installation does. `off`: nothing is checked. `report`: it says so in its log and its metric, and issues. `refuse`: it doesn't start; one that already runs is never stopped. Use `report` first. It needs no more rights. See [behavior](./behavior.md#one-authn-per-cluster). |
| `oneInstallation.takeOverFrom` | `""` | The namespace of the installation this one takes over from, for a handover: this one is then the first in its place. Written as the annotation `authn.krateo.io/take-over-from` on authn's ClusterRoleBinding, whatever the mode. |
| `delegation.reuseMinRemaining` | `""` (off) | For a person's exchange at `POST /delegate`: a stored delegated credential that ends before the token would is used again when it has at least this long left. No certificate is requested, and the token ends with the stored credential, so **tokens can be shorter than 15 minutes, down to about this value: callers must go by `expires_in`**. Nothing lives longer than without it. At least `1m` and less than `15m`, in seconds (`90s`) or minutes (`5m`); authn refuses to start with another value. Empty: a stored credential is used only when it lasts as long as the token. See [behavior](./behavior.md#serviceaccount-serviceaccountauthnkrateoio--apisauthnserviceaccountv1alpha1typesgo). Feeds `AUTHN_DELEGATION_REUSE_MIN_REMAINING` (flag `--delegation-reuse-min-remaining`), rendered only when set; set this value, never the `env.*` key: the chart refuses it. |
| `delegation.rateLimit` | `{perMinute: 30, burst: 10}` | Per-caller token bucket on scoped issuance (each grant costs a certificate signing request): over it, `429 RateLimited` with `Retry-After`. The bucket is per route instance and per pod (two routes), so with N replicas the effective rate is up to 2 x N times this. |
| `replicaCount` | `1` | With `autoscaling.enabled: false` (default). For two or more copies see [Several copies](#several-copies). |
| `topologySpreadConstraints` | `[]` | How the pods are spread, as in a pod. An item without `labelSelector` counts this release's pods. |
| `podDisruptionBudget` | `enabled: false`, `maxUnavailable: 1` | How many pods a drain may take away at once, at least 1: the chart refuses `0`, which would keep a machine from ever being emptied. |
| `terminationGracePeriodSeconds` | `60` | How long Kubernetes lets a pod stop before it kills it; at least 30. authn needs up to 50: 30 for its requests, 20 to deliver the audit records, metrics and traces that still wait. It ends as soon as it is done. |
| `livenessProbe` / `readinessProbe` | `GET /health` | `/health` flips 200 once the listener goroutine starts, 503 on shutdown — process lifecycle only ([gotchas](./gotchas.md)). |
| `resources` | requests `cpu: 100m`, `memory: 64Mi`; no limits | See [Memory and CPU](#memory-and-cpu). `resources: null` renders none. |
| `ingress` | `enabled: false` | Standard chart ingress if you need it. |
| `jwt.signKeySecretName` / `jwt.signKeySecretKey` | `authn-jwt-signing-key` / `private.pem` | Secret holding the PEM-encoded RSA private key, mounted as a file. |
| `jwt.kid` | `krateo-authn-key-1` | Key ID (`kid`) stamped into every token header and the JWKS ([jwt-jwks](./jwt-jwks.md)). |
| `jwt.previousKeys` | `[]` | Keys retired by a rotation: `{kid, secretName, secretKey}` (default `private.pem`). Published in the JWKS for verification only, never used to sign ([jwt-jwks](./jwt-jwks.md#rotating-the-signing-key)). |
| `serviceAccount.create` | `true` | The SA the CSR/TokenReview ClusterRoles bind to. |
| `env.*` | see below | Rendered into the ConfigMap. |

## Several copies

Every copy serves sign-ins; one at a time does the background work ([gotchas](./gotchas.md)). Limits such as `delegation.rateLimit`
and `signInLimit` count per copy. To keep two copies on two machines, and at least one of them running while a machine is emptied:

```yaml
replicaCount: 2
topologySpreadConstraints:
  - maxSkew: 1
    topologyKey: kubernetes.io/hostname
    whenUnsatisfiable: DoNotSchedule
    matchLabelKeys: [pod-template-hash]
podDisruptionBudget:
  enabled: true
```

- `matchLabelKeys` counts only the pods of the same version, so the copies are on two machines after an update too.
- `DoNotSchedule` needs two machines that can take the pod. While there is only one, the second copy waits. `ScheduleAnyway` puts both on
  one machine instead.
- A required `podAntiAffinity` on the host name needs one machine more than there are copies: an update starts the new pod first.
- With one copy, the budget doesn't keep authn running during a drain.

## Memory and CPU

Measured with 0.96.0 on a disposable machine (kind, one replica, 1,000 local users, `people.namespace` and `exactUsernames` on). Every
round is 1,000 sign-ins; none was refused.

| | Memory in use | Highest so far |
|---|---|---|
| At rest, no users | 14 MiB | 15 MiB |
| 1,000 local users created | 24 MiB | 25 MiB |
| 20 sign-ins at once | 38 MiB | 49 MiB |
| 50 at once | 48 MiB | 51 MiB |
| 100 at once | 69 MiB | 75 MiB |

- **CPU:** next to nothing at rest, about 10 ms for a sign-in.
- **Speed:** about 20 sign-ins a second, most likely limited by how fast the cluster signs the certificates.
- **A full node:** the CPU request is authn's share when another pod uses every CPU. Measured with 0.100.0 on such a node (8 CPUs),
  60 sign-ins in each round, as half of them / 95% of them / the slowest, in seconds:

  | CPU request | 1 at a time | 5 at once | 20 at once |
  |---|---|---|---|
  | none | 0.2 / 0.5 / 0.7 | 1.1 / 1.6 / 1.7 | 3.1 / 5.3 / 5.9 |
  | `50m` | 0.1 / 0.3 / 0.4 | 0.6 / 0.9 / 0.9 | 2.1 / 2.9 / 3.1 |
  | `100m` (default) | 0.1 / 0.2 / 0.3 | 0.3 / 0.4 / 0.4 | 1.0 / 1.3 / 1.5 |
  | `250m` | 0.1 / 0.2 / 0.2 | 0.3 / 0.5 / 0.5 | 0.8 / 1.3 / 1.3 |
  | `2000m` | 0.1 / 0.2 / 0.3 | 0.3 / 0.6 / 0.7 | 0.8 / 1.0 / 1.1 |

  More than the default brings next to nothing. Don't set a CPU limit: it slows sign-ins down on a node with free CPUs too.
  Up to 0.99.0, with an RSA key for each sign-in, `100m` took 0.6 / 1.4 / 1.8, 2.7 / 5.1 / 6.0 and 9.1 / 18 / 28.
- **A limit:** the memory grows with the local users (about 10 MiB for each 1,000) and with the sign-ins at once. If you set a memory
  limit, leave room: twice the highest value for your numbers.

## `env.*` — the runtime knobs

Chart defaults first, then the env vars the binary reads beyond what the chart sets
(all fallbacks of flags in `go/authn/main.go`):

| Env var | Default | Effect |
|---|---|---|
| `AUTHN_KUBECONFIG_SERVER_URL` | chart: `https://kube-apiserver:6443` | The apiserver URL written into every generated kubeconfig — **set it to a reachable endpoint**. |
| `AUTHN_KUBECONFIG_CLUSTER_NAME` | `krateo` | Cluster name in the generated kubeconfig. |
| `AUTHN_KUBECONFIG_CRT_EXPIRES_IN` | `24h` | Requested lifetime of a login's client certificate, and of its JWT. The JWT is clamped to the certificate's **granted** `NotAfter`, so a signer that grants less ends the session early ([certificate-renewal](./certificate-renewal.md)). |
| `AUTHN_SERVICE_CRT_EXPIRES_IN` | `8760h` | Requested lifetime of authn's own certificate (`authn-clientconfig`). |
| `AUTHN_CRT_RENEWAL_THRESHOLD` | `0.66` | Fraction of the granted lifetime after which authn's own certificate is re-issued (0 < x < 1). |
| `AUTHN_CRT_RENEWAL_ENABLED` | `true` | Background renewal of authn's own certificate; `false` lets it expire until a restart. |
| `AUTHN_CORS_ALLOWED_ORIGINS` | unset (any) | The addresses whose pages may read authn's answers, separated by commas. Set the chart value `cors.allowedOrigins`; the chart refuses this key under `env`. authn doesn't start with an entry that isn't an origin. |
| `AUTHN_CORS` | `true` | CORS for the browser hop, for any origin unless `cors.allowedOrigins` is set (allows `X-Auth-Code`, `X-Code-Verifier` + W3C trace-context headers). |
| `AUTHN_DEBUG` | `false` | Debug-level logging, which includes each OIDC and OAuth sign-in's name, username, email, groups and avatar URL, and the values a RESTAction adds. Don't leave it on in production. |
| `AUTHN_PORT` | `8082` (chart sets = `service.port`) | Listen port. |
| `AUTHN_INTERNAL_PORT` | `8090` (chart sets = `internal.port`) | Internal listener port, for in-cluster callers only. authn refuses to start when it equals `AUTHN_PORT`. |
| `AUTHN_EDGE_PORT` | `8092` (chart sets = `edge.port`) | Edge listener port: the public routes, for the trusted edge proxy. authn refuses to start when it equals `AUTHN_PORT` or `AUTHN_INTERNAL_PORT`. |
| `AUTHN_CLIENT_ADDRESS_HEADER` | unset (chart sets it with `edge.clientAddress.enabled`); flag `--client-address-header` | The header the edge listener, and only it, reads the client's address from. Unset: none is read. authn refuses to start with `X-Forwarded-For` or a name that is not letters, digits and hyphens. |
| `AUTHN_TLS_CERT_FILE`, `AUTHN_TLS_KEY_FILE` | unset (chart sets both with `tls.issuerRef`) | The certificate and key of the public surface's TLS ports, reloaded when the files change. Neither: no TLS ports. authn refuses to start with only one, or with a pair that doesn't load. |
| `AUTHN_TLS_PORT`, `AUTHN_EDGE_TLS_PORT` | `8443`, `8444` (chart sets = `tls.port`, `tls.edgePort`) | The public routes and the edge listener over TLS, served only with the certificate. authn refuses to start when one equals another listener's port. |
| `AUTHN_INTERNAL_TLS_CERT_FILE`, `AUTHN_INTERNAL_TLS_KEY_FILE` | unset (chart sets both with `internal.tls.issuerRef`) | The internal listener's certificate and key (#145): set, it serves TLS 1.2+ only and reloads the pair when the files change; unset, plain HTTP. authn refuses to start with only one set, or a pair that doesn't load. |
| `AUTHN_LOGIN_TIMES_NAMESPACE` | unset | Namespace for each person's sign-in times (`loginTimes.namespace`); flag `--login-times-namespace`. Empty records none. |
| `AUTHN_PEOPLE_NAMESPACE` | unset | Namespace for the Person objects (`people.namespace`); flag `--people-namespace`. Empty writes none. |
| `AUTHN_PEOPLE_INCLUDE_GROUPS` | `false` | Write `status.issuedGroups` and `status.issuedGroupsIncomplete` (`people.includeGroups`); flag `--people-include-groups`. |
| `AUTHN_PEOPLE_INCLUDE_ACCOUNT` | `false` | Write `status.account` (`people.includeAccount`); flag `--people-include-account`. |
| `AUTHN_PEOPLE_KEEP_OWNER` | `false` | Keep whose a username is on the Person object, and use it when the sign-in Secret is missing (`people.keepOwner`; needs `AUTHN_PEOPLE_NAMESPACE`); flag `--people-keep-owner`. |
| `AUTHN_PEOPLE_BLOCKED_LIST` | `off` | `report` or `refuse`: write the names of the blocked people for the admission policy (`people.blockedPolicy.mode`; the chart sets it only when that is not `off`). |
| `AUTHN_SIGNIN_ACCOUNT_HASH` | `false` | Put `account_hash` into the token of an OIDC sign-in and of a step-up (`signIn.accountHash`; the chart sets it only when `true`); flag `--signin-account-hash`. |
| `AUTHN_NAMESPACE` | chart: release namespace | Where generated `AuthInfo` Secrets are stored. |
| `POD_NAMESPACE` | chart: release namespace | The operator namespace — **all config CRs are resolved here**. |
| `AUTHN_USERNAME` | `authn` | The service's own identity for calling snowplow RESTActions. |
| `AUTHN_SERVICEACCOUNT_AUDIENCE` | `authn` | Audience the projected SA token must carry for `/serviceaccount/login`. |
| `JWT_SIGN_KEY_FILE` | (mounted from the Secret) | Path to the PEM-encoded RSA private key; without a valid one authn exits at boot ([gotchas](./gotchas.md)). |
| `JWT_KID` | (from `jwt.kid`) | Key ID stamped into every token header and the JWKS; required, non-empty. |
| `JWT_PREVIOUS_KEYS` | (from `jwt.previousKeys`) | Verification-only keys: comma-separated `kid=path`, each a PEM RSA private or public key. An unusable entry makes authn exit at boot. |
| `SNOWPLOW_SERVICE_HOST` / `SNOWPLOW_SERVICE_PORT` | unset / `8081` | Preferred snowplow endpoint source; beware the resolution quirk ([gotchas](./gotchas.md)). |
| `URL_SNOWPLOW` | `http://snowplow.krateo-system.svc.cluster.local:8081` | Fallback snowplow URL when the SERVICE_HOST pair is unset. |
| `OTEL_ENABLED` | `false`; chart: `"true"` | Master OpenTelemetry gate; tracing, metrics and audit logs each default to it. |
| `OTEL_TRACING_ENABLED` / `OTEL_METRICS_ENABLED` | = `OTEL_ENABLED` | Per-signal overrides (`go/authn/internal/telemetry/telemetry.go:36-44`). |
| `OTEL_EXPORTER_OTLP_ENDPOINT` | (SDK standard); chart: `otel.endpoint`, `http://$(HOST_IP):4318` | OTLP/HTTP collector endpoint for every signal: the node-local collector agent, whose `logs/audit` pipeline writes `krateo_audit`. `HOST_IP` comes from `status.hostIP`. |
| `OTEL_LOGS_ENABLED` | = `OTEL_ENABLED` | Sends audit records over OTLP logs (AUDIT-4). Off: no record is written, and authn reads nothing extra. |
| `POD_SERVICE_ACCOUNT` | chart: authn's ServiceAccount | The actor of the audit records of authn's own background writes. Required when `OTEL_LOGS_ENABLED` is true; authn exits at boot without it. |

Flags mirror all of the above (`--port`, `--cert-expires`, `--jwt-sign-key-file`,
`--jwt-kid`, `--jwt-previous-keys`, `--serviceaccount-audience`, `--service-cert-expires`,
`--cert-renewal`, `--cert-renewal-threshold`, `--otel-tracing`, `--kubeconfig` for
out-of-cluster runs, …) — flags win over env ([architecture](./architecture.md)).

## Upgrade note: `kubeadm:` groups from an identity source (authn#258)

Groups under `kubeadm:` (`kubeadm:cluster-admins`, `kubeadm:nodes`) belong to Kubernetes' own tooling, and the exact
group name `authn` is the group of authn's own identity, which the chart lets read RESTActions
(`clusterrolebinding.yaml`). From this version an identity source (ldap, oauth, oidc, and a RESTAction's groups) that sends one is refused,
`403 GroupNameNotAllowed`, as it is for `system:` and `krateo:`. **An installation that maps people to a
`kubeadm:` group on purpose stops signing them in**: before upgrading, look for those names in the directory
or the IdP's claims and in the bindings (the one-liner in [rbac](./rbac.md#finding-the-names-to-reserve) lists
every group a binding names), and move the people to a group of your own, bound to the same role. The same holds
for a directory or IdP group that is literally named `authn`: it never was meant to carry that read access; rename it.
A basic `User`, a ServiceAccount mapping or an OAuth client may still carry a `kubeadm:` group unless
`groups.reserved` lists `kubeadm:`. The new chart keys (`groups.reserved`, `groups.requireFullPath`) default to
no list and off, and the ConfigMap gains two keys, so upgrading rolls the pod once.

### Rules the chart's schema states, and the CRD generated from it

Where authn is installed as a composition, its `values.schema.json` becomes a CRD, and a CRD generated from
a schema can't carry `if`/`then` (nor an `anyOf` over nested properties, for which the converter gives up
checking the whole block). The schema therefore states its two conditional rules twice: as `if`/`then`, which
helm reads, and as `x-kubernetes-validations`, which helm ignores and the CRD keeps:

- `edge.clientAddress.enabled: true` needs `edge.networkPolicy.from` with at least one peer, or
  `edge.networkPolicy.managedExternally: true`;
- `serviceAccount.create: false` needs a non-empty `serviceAccount.name`.

So the API refuses such an object at once, with a message that says what to set. A new conditional rule needs
both forms; `hack/chart-crd` tries them on a real apiserver.

## Turning on the second factor (authn#255)

`secondFactor.requiredGroups` (default empty, rendered as `AUTHN_SECOND_FACTOR_REQUIRED_GROUPS` only when set, so the default rolls nothing) lists the
groups whose holders must prove a second factor; see [behavior](./behavior.md#the-second-factor-secondfactorrequiredgroups-authn255). Entries are verbatim:
list the form your identity source sends (`/admins` from a full-path group mapper). The schema and authn both refuse an empty entry, whitespace at an end,
a control character, `/`, a trailing `/`, and a `system:` or `krateo:` start. An installation should fill it and the alert on administrator sign-ins
without a proven factor from one value.

**Order on an installation**, each step before the next:
1. authn with the field (this version), and the CRDs chart (`spec.secondFactor`);
2. the provider sends the values: its flow writes them into the tokens' claim (`amr`), for as long as its sessions live.
   Check it with a real step-up before going on. On a running installation the OIDCConfig's `spec.secondFactor` with `stepUp: Record` shows it
   without refusing anybody: `step-up granted` in authn's log then says `secondFactorProven: true`.
   Do it as somebody who **already has** a second factor and used it: whoever sets one up in that same round has proved only the password, so `false`
   is right for them and says nothing about the settings. `Require` refuses that one round, and the next one, with the factor, passes;
3. a portal that knows `SecondFactorRequired`, at sign-in and at step-up, and `extensions.secondFactorAuthCodeURL`;
4. each OIDCConfig's `spec.secondFactor` with `stepUp: Require`, the default. From here on **every** step-up through it needs a proving value, for everybody and
   not only for listed groups: without steps 2 and 3 nobody could complete one;
5. a real administrator's sign-in, whose audit record shows the method (`krateo.audit.authentication.methods`);
6. then `secondFactor.requiredGroups`.

To go back, undo it in the reverse order: the list, then the block, then the provider's values.

Switching it on stops **new** sign-ins. Tokens and certificates issued before live to their own end, also when the provider's sessions are ended
([certificate renewal](./certificate-renewal.md)), so it is fully effective one credential lifetime later. A factor given at the provider's session start
counts for every sign-in until that session ends; step-up always asks for its own confirmation. A sign-in made shortly before the provider's session
ends has a credential lifetime of its own: access can last the session's longest life plus `AUTHN_KUBECONFIG_CRT_EXPIRES_IN` after the factor was given.
Which groups and persons hold administrator rights through role bindings is outside authn: compare them with the list, once before switching on and then
regularly. authn warns at start when the list is set and no OIDCConfig can prove a factor.

## Issuing only the admitted groups (`spec.onlyAllowedGroups`)

An OIDCConfig with `spec.onlyAllowedGroups: true` and `spec.allowedGroups` gives the identity only those
of the person's groups that `allowedGroups` lists (exact match). The OIDCConfig is the only place to set
it; the chart has no value for it. See [behavior](./behavior.md) for where the filter runs and what it
does not touch.

**Order:** upgrade the CRDs chart (`authn-crds`) first, then authn, then set the field. An older CRDs
chart drops the unknown field silently when the object is applied, and the OIDCConfig then keeps issuing
every group. Credentials already issued keep their groups until they end; a person's next sign-in is the
first with the filter.

## The CRDs chart

`authn-crds` ([`helm/authn-crds/`](../helm/authn-crds/)) has no configuration: it
installs the six `*.authn.krateo.io` CRDs ([api](./api.md)). It is deliberately
**not** a dependency of the app chart, so CRD ownership stays with its own release.
The CRDs are chart **templates**, not files in the chart's `crds/` directory, so
`helm show crds` prints nothing and Helm upgrades them like any other resource. To
inspect a version's schema, render it:
`helm template x oci://ghcr.io/krateo-platformops/charts/authn-crds --version X.Y.Z`.

Upgrade it before the app chart. With an `authn-crds` older than the condition `ConnectionEncrypted`
([behavior](./behavior.md#is-the-connection-encrypted)) authn runs as before and only the condition is missing; a newer
`authn-crds` works with an older authn, and the condition's column stays empty. There is no setting for the condition: it
is information only and refuses nothing.

With an `authn-crds` older than `status.issuedGroupsIncomplete` ([behavior](./behavior.md#the-person-object)) Kubernetes
drops that field without an error: a list that was cut doesn't say so, and the leader writes those objects again at every
pass. An empty `issuedGroups` is kept.

The CRDs stay when the release is uninstalled (`helm.sh/resource-policy: keep`), because deleting a CRD deletes every
object of its kind: users, sign-in configurations, `ServiceAccount` mappings and `Person` objects. To remove them for
good, delete them by hand after the uninstall. To install the chart again over CRDs that were kept, use the same release
name and namespace, or Helm's `--take-ownership`.

## Turning on the client address (authn#252)

Before this, records do not establish the client's address: `krateo.request.source_ips` is whatever `X-Forwarded-For`
carried plus the TCP peer. After it, a record has `krateo.request.client_address` only when an edge proxy you trust
established it, and a record **without** it means "not established", never "no client". Upgrade authn first, then do
the other two steps in either order:

1. Upgrade the chart with the defaults. The only visible change is the new Service `<release>-edge` and port `8092` (the
   internal policy also lists that port open, so nothing is closed). Records are as before.
2. Move the proxy's route to authn from the public Service (`service.port`) to `<release>-edge:8092`. The proxy must **overwrite**
   the header (`X-Krateo-Client-Address` unless you set another) on every request with the address it established, and
   **remove** it from a request for which it has none. A proxy that appends, or lets the client's own value through,
   makes the record say what the client wrote.
3. Set `edge.clientAddress.enabled: true` and `edge.networkPolicy.from` to the proxy's pods (in a virtual cluster whose
   proxy is in the host cluster, `edge.networkPolicy.managedExternally: true` and make the rule in the host cluster).

4. **Check it, and don't rely on the address before it passes.** NetworkPolicies only ever add permissions. If any other
   policy already allows ingress to authn's pods on all ports, the edge rule restricts nothing and any pod that policy
   admits can write a false address. From an ordinary pod in authn's own namespace (not the proxy), a connection to
   `<release>-edge:8092` must FAIL while one to the public port succeeds (the second shows the test pod works):

   ```sh
   kubectl --context <ctx> -n <authn-namespace> run edge-check --rm -i --restart=Never \
     --image=docker.io/curlimages/curl:8.24.0 --command -- sh -c '
       curl -sS -m 5 -o /dev/null http://<release>:<service.port>/health && echo "public port: reachable (expected)";
       curl -sS -m 5 -o /dev/null http://<release>-edge:8092/health && echo "EDGE PORT REACHABLE: do not trust the address" || echo "edge port: refused (expected)"'
   ```

   If the edge port is reachable, find the policy that admits the pod (`kubectl -n <authn-namespace> get networkpolicy -o yaml`:
   a rule with no `ports` or no `from` that selects authn's pods) and narrow it. Repeat from a pod in another namespace.
   CI proves that this check detects an allow-all policy and passes once it is removed (`go/authn/hack/edge-proof`).

   When the switch is turned on, authn may start believing the header a moment before the cluster has applied the new
   policy, so don't rely on addresses recorded during the change.

It relies on the cluster enforcing NetworkPolicy, which `go/authn/hack/cluster-check/cluster-check.sh` checks (C5), and on
nobody but the proxy being able to create pods that match `from`.
