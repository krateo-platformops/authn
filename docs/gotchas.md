---
type: Runbook
title: authn — gotchas (internals)
description: Real runtime pitfalls, each grounded in the code/config at this tag — RBAC traps, routing, OIDC token handling, the snowplow URL quirk.
resource: ghcr.io/krateo-platformops/authn
tags: [internals, pitfalls, code-traced]
timestamp: 2026-08-07T00:00:00Z
---

# authn — gotchas

Real runtime pitfalls, each grounded in the code/config at this tag (paths relative
to `go/authn/`).

## Routing is exact-match — no trailing slash, no prefix
`routes.Serve` compares `req.URL.Path == route.Pattern()` exactly
(`internal/routes/routes.go:22`). `/basic/login/` (trailing slash) or any sub-path
returns `404`; hitting a registered path with the wrong verb returns `405` with an
`Allow` header (`routes.go:47-51`). There is no router middleware to normalize paths.

## `/list` is defined but not served
`internal/routes/list.go` implements a `/list` route, but it is **not** appended to
the route table in `main.go`. Don't document or rely on `/list` as a live endpoint at
this tag — only the eight routes wired in `main.go:169-233` are served.

## CSR RBAC is mandatory — and broad
Every login mints a client cert via the Kubernetes CSR API and **self-approves** it
(`config/gen.go:36-68`). Without the CSR ClusterRole (create/get/list/watch/approve/
delete/update on `certificatesigningrequests` + `approve` on signer
`kubernetes.io/kube-apiserver-client`) every login fails at cert generation. The
chart installs and binds it (`helm/authn/templates/clusterrole.yaml`); if you deploy
from the dev manifests instead, note `manifests/rbac.csr.yaml` binds namespace
`demo-system` — bind authn's real ServiceAccount/namespace, or approval silently 403s.

## Every issuance gets its own CSR, deleted once used
The CSR is created with `generateName: <username>-`, so the apiserver adds a random
suffix (`kube.NewCertificateSigningRequest`). authn deletes it as soon as the
certificate is read (`config/gen.go`). Concurrent logins for one user, such as a normal
login and a step-up, or two browser tabs, each get their own request. Before #49 the
CSR was named after the user and an existing one was deleted and recreated, so
concurrent logins raced. When you look for a user's CSR, match the `<username>-`
prefix, not the bare name; the apiserver keeps at most 58 bytes of a generateName, so
a long username is cut before the suffix. authn's log lines name a CSR by its UID only
(`csr.uid`), since its name carries the username. A CSR left behind (e.g. authn
crashed mid-login) is garbage-collected by the apiserver within an hour. authn's own
certificate renewal doesn't use this path: it goes through plumbing's `signup`, which
names the CSR `authn`, and its single writer is the Lease holder.

## A certificate's notBefore is 5 minutes before its issue
The Kubernetes CSR signer backdates `notBefore` by 5 minutes to absorb clock skew, so
`notAfter - notBefore` is the granted lifetime **plus 5m**: a 20m step-up certificate
reads as 25m. Measure a lifetime from issue time (the login JWT's `iat`) to `notAfter`,
not from `notBefore`.

## A step-up isn't tied to the session
`POST /oidc/stepup` reads no session: the identity comes only from the ID token. Anyone
with an account in the IdP can complete one, whatever they're signed in as, and the
credential belongs to that IdP identity, not to the session's user. That grants nothing
the IdP login didn't prove. A client that means to act as the session's user must compare
the response's `user.username` with the session's and discard a mismatch. To decide
whether to offer a step-up at all, use the login response's `strategy`.

## A step-up credential lives beside the session, never in it
`POST /oidc/stepup` writes `<user>-clientconfig-stepup`, never `<user>-clientconfig`.
The name ends in `-stepup`, so no username's session Secret can collide with
another username's step-up Secret, and listings by the `-clientconfig` suffix (like
the identity backfill) skip it. It is not renewed: when it expires, the user steps up
again. The replica holding the `authn-cert-renewal` Lease deletes expired step-up Secrets
every 5 minutes, once the certificate has been expired for 5 minutes
(`internal/stepupsweep`). Session Secrets are never swept (deleted); with
`expiredCredentials.strip` on, a person's expired one is stripped of its credential and kept
(`internal/credentialstrip`).

## A delegated credential carries no labels, and its name never ends in `-clientconfig`

`/delegate` writes `delegated-<64 hex>` (authn#167), one per person and actor. Two
constraints outside authn rely on its shape:

- **No labels.** The tenant policy (`tenant-namespace-on-login`) selects sign-ins by
  `authn.krateo.io/principal` and `authn.krateo.io/username-label`, and matches Secret
  names ending in `-clientconfig`. An actor's exchange isn't a sign-in. Add either label,
  or a name ending in `-clientconfig`, and every exchange runs tenant onboarding.
- **A name disjoint from session Secrets.** The sweep deletes expired delegated Secrets
  by `endpoints.IsDelegatedSecretName`: the exact shape `delegated-` plus 64 lowercase
  hex. That shape can never select a `<user>-clientconfig` Secret, which authn must never
  delete. snowplow's learned identities also skip it by the same suffix.

- **Reader and writer move together.** The name carries the token's groups since plumbing
  v1.109.0. A reader that computes it without them finds nothing, and answers `401
  DelegatedCredentialMissing`. Roll the reader first or with authn, before anything is
  mapped with `spec.delegation`.

`TestPutDelegated` (no labels) and plumbing's `TestDelegatedSecretName` (never a session
suffix) fail if either changes.

## An IdP can answer a step-up from SSO with an old `auth_time`
`acr_values` alone doesn't make the IdP re-authenticate. Keycloak's level-2 condition
has its own max age: when it is longer than `spec.stepUp.maxAge`, a step-up within it
completes silently from the SSO session and returns the earlier `auth_time`, and authn
refuses it as `StaleAuthentication`. Send `max_age=<maxAge in seconds>` on every step-up
request, not only after a refusal. `stepUpAuthCodeURL` in `/strategies` already carries it.
`spec.stepUp.sendMaxAge: false` removes it (so a realm whose step-up asks only for the
OTP is not forced to a password), but authn still refuses an `auth_time` older than
`maxAge`: with `false` the IdP's step-up must refresh `auth_time` itself.
On Keycloak, keep the level-2 condition's max age at 0 (or at most `maxAge`). Then an
SSO step-up asks only for the second factor and returns a fresh `auth_time`. Verified on
Keycloak 26.4: realm `acr.loa.map` `{"silver":1,"gold":2}`, a browser flow with
conditional "Level of Authentication" subflows (level 1 password, level 2 OTP), and
the default `acr` client scope.

## authn's own-identity work runs on the Lease holder only
Issuing and renewing `authn-clientconfig`, and the identity backfill, run only on the
replica holding the `authn-cert-renewal` Lease (`coordination.k8s.io`) in authn's
namespace (`go/authn/internal/leader`). Its CSR is named after the username (`authn`)
and an existing CSR is deleted and recreated (above), so two writers would delete each
other's in-flight requests. Every replica serves logins, so `replicaCount > 1` and
autoscaling are safe. To spread the copies over machines, see [Several copies](./configuration.md#several-copies).

The Lease needs `get/create/update` on `leases`, which the chart's Role grants. Without
it, no replica ever leads and authn's own certificate is never issued or renewed. Check
which replica leads with `kubectl -n <ns> get lease authn-cert-renewal`. A crashed leader
is replaced within 15s; a graceful shutdown releases the lease at once.

Set `AUTHN_CRT_RENEWAL_ENABLED=false` only if you accept that the certificate expires in
place until a restart ([certificate-renewal](./certificate-renewal.md)).

## The requested certificate lifetime is a wish
The signer grants `min(requested, --cluster-signing-duration, signer CA remaining
life)`. OpenShift caps it at 720h with a 30-day CA rotation, so a 24h login certificate
can come back shorter. The login JWT is clamped to the **granted** `NotAfter`, so on a
capped signer sessions end earlier than `AUTHN_KUBECONFIG_CRT_EXPIRES_IN` suggests.
That is intended. Look for the `warn` logged when the grant is under 90% of the request.

## Config CRs live in the operator namespace — everywhere
Every lookup (`User`, `ServiceAccount` mappings, `LDAPConfig`, `OAuthConfig`,
`OIDCConfig`) lists/gets **only the operator namespace**
(`util.GetOperatorNamespace()`, from `POD_NAMESPACE` —
`internal/helpers/kube/resolvers/*.go`). A CR created in any other namespace is
invisible: the strategy won't appear in `/strategies` and logins against it fail.
The Secrets these CRs refer to must be in the same namespace
([behavior](./behavior.md#secrets-the-objects-refer-to)).

## Intra-service auth needs `create tokenreviews` RBAC
`/serviceaccount/login` validates the caller's SA token by creating a `TokenReview`
(`serviceaccount/login.go:118-136`). authn's ServiceAccount must be granted `create`
on `tokenreviews.authentication.k8s.io` — this is **separate** from the CSR RBAC
above (the chart grants both). Without it every intra-service login fails at the
TokenReview call (returned to the caller as `403`).

## Intra-service SA tokens must be audience-bound
The strategy submits the TokenReview with the configured audience (default `authn`,
`--serviceaccount-audience` / `AUTHN_SERVICEACCOUNT_AUDIENCE`) and rejects the token
unless that audience is echoed back in `status.audiences`
(`serviceaccount/login.go:134-136`). A plain default-audience SA Secret or a token
minted for the kube-apiserver / another service will **not** authenticate — callers
must mount a **projected** token (`TokenRequest`) bound to authn's audience.

## Unmapped ServiceAccounts are rejected — and the mapping must live in the operator namespace
A TokenReview-authenticated SA still only exchanges if a
`serviceaccount.authn.krateo.io/ServiceAccount` CR's `spec.serviceAccountRef` matches
it; the CR's existence **is** the allowlist, and no match → `403`
(`resolvers.ServiceAccountForSA`, `resolvers/serviceaccount.go:24-62`). Two further
traps: (1) the mapping is looked up **only in the operator namespace** (see above),
so a mapping created elsewhere is invisible and the exchange is rejected; (2) if two
mappings reference the same SA, the lookup is **ambiguous and errors out** rather
than picking one. Note `metadata.name` is the issued *username* and need not equal
the SA name, so the mapping is matched by ref, not by name.

## The login response body carries a private key — never log it
With `signIn.returnKubeconfig: true` a successful login returns the minted kubeconfig in `data`. Its `client-key-data` is
the PEM private key of the issued client certificate (`kube/config/types.go:37`,
`config/build.go:153`). The `accessToken` is a bearer credential as well. Callers,
intra-service ones most of all because they log into shared pipelines, must never log
or wrap the `200` body in an error. Error (non-`200`) bodies carry no secrets, so
quoting them in an error is safe. Keep it that way when changing `encode.*`.

## LDAP TLS verifies the server, so a private CA must be configured
Since #160, `StartTLS` (`spec.tls: true`) and `ldaps://` verify the LDAP server's
certificate for the host in `spec.dialURL`. Before, StartTLS used `InsecureSkipVerify`.
A server whose certificate a private CA signed, or whose certificate names another host,
now fails every sign-in with `500 LDAPUnavailable` until `spec.tlsCA` names a Secret key
holding that CA, or the dialURL names a host the certificate covers. There is no option
to skip verification: a bind sends the user's password.

## OIDC ID token claims are validated, its signature is not
Since 0.29.0 (#50), `validateIDToken` (`oidc/idtoken.go`) checks `iss`, `aud`/`azp`
and `exp` before any claim is used. It does **not** verify the signature: trust in
the token's integrity rests on the TLS channel to the configured token endpoint and
the client-authenticated code exchange, which OIDC Core §3.1.3.7 allows. A
hand-configured OIDCConfig (no `discoveryURL`) must set `spec.issuer`, or every login
is refused with `IssuerUnknown`.

## A password-only sign-in is refused for a listed group, and so is every method that can't say otherwise

With `secondFactor.requiredGroups` set (authn#255), a person in a listed group is refused on basic, LDAP and OAuth (`SignInMethodNotAllowed`), and on an
OIDCConfig without `spec.secondFactor`: those can't prove a factor, so they don't. That includes a **basic `admin` user whose group is listed**: keep a
way in that doesn't depend on it before you list the group. A ServiceAccount mapping is not checked. Five more things:
- `amr` is read from the **validated token as a set**. A claim that is one string, or holds anything but strings, proves nothing, and after the methods'
  maximum age at the provider it is an empty list. A session without a second factor says `[pwd]` only and is refused `SecondFactorRequired`; a later sign-in with the code is admitted.
- An entry covers `/admins` and `/admins/x`, never `admins` or `/admins2`; list both forms if your sources send both.
- authn's own session token on `/delegate`, `/exchange` and the pam exchange is not re-checked: sessions issued before the list was set live to their end.
- An offline token from an identity provider doesn't pick up a proof given later: after `SecondFactorRequired` on `/delegate` the agent is connected again.
- The provider's values must stay in its tokens for as long as its session can live, or a long session turns into a refusal at the next sign-in.

## `krateo:loa:*` groups are dropped from every identity source
Groups prefixed `krateo:loa:` are reserved: they record a step-up login's assurance
level (#49), and admission policies trust them. If an IdP groups claim, a RESTAction, a
basic `User` or a `ServiceAccount` mapping asserts one, authn drops it from both the
certificate and the JWT, and logs `dropped reserved groups asserted by the identity
source` with how many (`dropped`), not which or whose. The guard is in
`userinfo.NewDefaultUser`/`SetGroups`. As a backstop, the generator refuses to mint any
identity that still carries one. Don't name a real group with this prefix: its members
will lose it.

## OIDC groups never come from UserInfo
Missing `name`/`email`/`picture`/`preferred_username` claims trigger a UserInfo call,
but `groups` are read **only** from the ID token (`oidc/support.go:149-156`). An IdP
that returns groups only on UserInfo will yield a user with no groups (and therefore
no RBAC), unless a `restActionRef` supplies them.

## `onlyAllowedGroups` filters at sign-in; an older CRDs chart ignores the field
`spec.onlyAllowedGroups: true` changes the identity a sign-in builds, not the ones already issued: a
session's credential keeps its groups to its end, and the person's next sign-in (or step-up) is the first
with the filter. The list is exact: `["/admins"]` keeps `/admins` and not `admins`, `/admins2` or
`/admins/x`. A group that isn't issued is not judged: a left-out group that `groups.reserved`,
`groups.requireFullPath` or `secondFactor.requiredGroups` would refuse does not refuse the person, and
RBAC bound to a left-out group grants nothing. If no group is admitted the person is refused
`GroupNotAllowed`. An `authn-crds` older than the field drops it when the OIDCConfig is applied (no error,
the object stored without it), so the OIDCConfig keeps issuing every group: upgrade the CRDs chart first,
and read the object back to see the field.

## Full-path groups ("/admins", "/team/dev") are exact names, and the reserved prefixes don't match them
Keycloak's group-membership mapper with `full.path` on sends `/admins` and `/team/dev` where it
sends `admins` and `dev` with it off. authn passes the groups claim through verbatim (it adds or
strips no slash): the session JWT's `groups`, the certificate's `O=` and `spec.allowedGroups` all
see the full path. Three consequences:
- `allowedGroups` is an exact match: `["/admins"]` admits a user whose claim holds `/admins` and
  refuses one whose claim holds `admins` (`403 GroupNotAllowed`), and the other way round. A
  parent path does not admit its children (`/team` does not admit `/team/dev`). Switching the
  mapper means rewriting every `allowedGroups` entry and every RoleBinding or ClusterRoleBinding
  that names a group, in the same change.
- Kubernetes RBAC compares group names exactly too: a binding to `/admins` grants the identity
  whose certificate has `O=/admins`, and a binding to `admins` does not.
- A person who is refused `UsernameUnavailable` on their first sign-in because rights are already bound to their name
  is admitted if the name was **reserved for them first**: `POST /usernames/reserve` on the internal listener
  ([behavior](./behavior.md#reserving-a-username-for-an-identity); the operator's order is the account, the
  reservation, the rights, the first sign-in), or by hand with a `<username>-clientconfig` that carries only the
  username and the claim ([behavior](./behavior.md#the-name-guard), "Nobody has signed in yet and rights are already
  bound": create, not apply; no labels; before the first sign-in; the id from the identity provider). A reservation
  of a name that is **already bound** is refused (`NameBound`): giving away a bound name stays a manual act.
  The claim is compared as three strings, so spacing and escaping don't matter, but the order does.
- `groups.reserved` entries are compared verbatim, case-sensitively and with no slash trimmed: `ops:` refuses
  `ops:x`, not `/ops:x` (list `/ops:` for that) and not `Ops:x` (Kubernetes' group names are exact too). The
  built-in `kubeadm:` guard trims one leading slash like `system:` and `krateo:`; the built-in name `authn`
  is verbatim. An LDAP directory's group `ops` becomes `/ldap/ops` with `spec.groupPrefix: /ldap/`, a
  name no binding of the bare `ops` matches.
- The reserved-prefix guards (`krateo:pam:`, every `delegation.reservedPrefixes` entry, the
  `krateo:` platform-group guard for identity sources, and the `system:` guard) match the group with
  **one leading slash trimmed**: `/krateo:pam:x` is refused `403 ReservedGroupNotAllowed`,
  `/krateo:services` `PlatformGroupNotAllowed` and `/system:masters` `SystemGroupNotAllowed`, as the
  bare forms are. Without it, a migration that rewrites every binding naming a group to its `/...` form
  and also catches a binding to `krateo:pam:<g>` would let an IdP group of that name match
  `/krateo:pam:<g>` with no guard in the way. Only one slash is trimmed: a nested path such as
  `/team/krateo:x` is a name no such rewrite produces for a platform group, and is issued.

Tested: `go/authn/internal/routes/auth/oidc` (unit), `go/authn/internal/routes/auth/oidc/integration`
(kind, workflow `oidc-groups-integration`) and, against a real Keycloak, `hack/e2e/keycloak/fullpath.sh`.

## RESTAction enrichment can only set six keys
The `status` map snowplow returns may set exactly `subject`, `name`, `email`,
`preferredUsername`, `groups`, `avatarURL` (`updateConfig`). Any other key is ignored,
not an error. On OAuth, `subject` is required since 0.41.0: GitHub's is
`"subject": (.userInfo.id|tostring)`, a string. A number, or no `subject`, fails
sign-in with `500` `RESTActionIdentityInvalid`. A RESTAction must read the user's token as `${ .token }`, in a stage
header (never a path). There is no copy-and-inject fallback any more.

## Basic-auth passwords are stored in plaintext
The User's `passwordRef` Secret holds the password itself, not a hash. The comparison
is constant-time: both sides are hashed to SHA-256 and compared with
`subtle.ConstantTimeCompare` (`comparePassword`, `basic/login.go`), so neither the
content nor the length leaks. An unknown user costs the same work as a known one: a
Secret read and a comparison, against the chart's `<fullname>-basic-decoy` Secret
(`AUTHN_BASIC_DECOY_SECRET`). That Secret holds no credential, and the login is refused
whatever it contains. If it can't be read, the caller still gets `403
InvalidCredentials`, the reason goes to the log, and the timing difference returns until
it's fixed. A very different Secret size could still differ slightly.

## snowplow URL resolution has a quirk
The snowplow URL is built eagerly from `SNOWPLOW_SERVICE_HOST`/`PORT` **before**
flags are parsed, so when those env vars are unset it produces the literal
`http://:8081`; only then does it fall back to `URL_SNOWPLOW` (`main.go:63-72`). If
`SNOWPLOW_SERVICE_HOST` is empty but `SNOWPLOW_SERVICE_PORT` is set to something
other than `8081`, the fallback check (`== "http://:8081"`) misses and authn calls a
hostless URL. Set `URL_SNOWPLOW` explicitly to be safe.

## No boot without a signing key
authn signs asymmetrically with RS256 ([jwt-jwks](./jwt-jwks.md)) and fails fast at
startup — not per-request — if `JWT_KID` is empty or `JWT_SIGN_KEY_FILE` is
missing/unparseable (`main.go`): `log.Fatal` before any route is registered. The
chart makes the dependency structural: the Deployment mounts the `authn-jwt-signing-key`
Secret's PEM private key as a file. Rotating the key without changing `kid` (or vice
versa) makes previously issued tokens unverifiable against the new JWKS.

## A pod that waits for its certificate: ignored and refused are not the same
With `tls.issuerRef` or `internal.tls.issuerRef` set, a new pod waits (`FailedMount`, the Secret isn't there) until cert-manager has issued the
certificate. The old pod keeps serving meanwhile. Where a policy such as approver-policy decides about certificate requests:
- **No policy covers the namespace:** the request waits, and is issued as soon as the policy is fixed.
- **A policy refuses it** (it covers the namespace, not the names): after you fix the policy nothing happens, because cert-manager waits an hour or
  longer before it asks again. Delete the `Denied` CertificateRequest, then run `cmctl renew <release>-tls` once: issued at once in one
  measurement. Without the deletion a second renewal was needed in an earlier one.

A policy has to allow the names `<release>` and `<release>-edge` (with `internal.tls`: `<release>-internal`), each alone and with `.<namespace>`,
`.<namespace>.svc` and `.<namespace>.svc.cluster.local`, the usages `server auth` and `digital signature`, and an ECDSA key. A renewed certificate
is served without a restart once the kubelet has updated the mounted Secret: 48 seconds in one measurement. Open connections stay.

## Health gates on a flag flipped after listen
`/health` returns `503` until the goroutine sets `healthy=1` (`main.go:302`), and
flips it back to `0` on shutdown (`main.go:315`). It reflects process lifecycle only
— it does **not** check apiserver/snowplow/LDAP reachability, so a "healthy" authn
can still fail every login if its dependencies are down.

## Audit records go to the agent on the pod's own node
The chart points every OpenTelemetry signal at `http://$(HOST_IP):4318`, the collector
agent's hostPort on the node authn's pod runs on, not a cluster Service. On a node whose
agent pod is missing or not ready, the exports fail: audit records wait in authn's memory
until the agent is back, and logins still succeed (export never blocks one).
`krateo.audit.queue.not_sent` counts the records given up on, but it is exported to the same
endpoint, so on that node the count waits too (authn's own log line, below, doesn't). Check that the agent DaemonSet is ready on every node that runs authn
(on a test installation and a demo installation, `otel-collector-daemonset` is ready on all nodes as of 2026-11-11).

## A refusal's record can't tell you who typed the name
A `bad_credentials` record names the account **as stored** (the `User` object, the LDAP entry's username), never the
name the caller typed, and an `unknown_account` record names nothing: people type passwords into the name field, so
authn writes neither the name nor a hash or a length of it. A person who mistyped their own name leaves an
`unknown_account` that no search by username will find; look for it by time and `source_ips`. Past five attempts of
a group in a minute the records stop and one summary follows (`krateo.audit.repeated.*`): count the summaries too,
and add the replicas'. The summary stands for attempts that made no record of their own, it carries no address, and
it does not stop a flood. A malformed request, an unknown config and authn's or a provider's failure are no refused
sign-in and leave none of these records.

## A record without `client_address` does not say who the client was
`krateo.request.client_address` is written only when the request arrived on the edge port, with
`edge.clientAddress.enabled`, and carried exactly one bare IP address in the configured header. Everything else
leaves it out: a request through the public port, a proxy that had no address, a malformed or repeated value. So an
absent field means "not established" and is not an error. `krateo.request.source_ips` is not a substitute: its first
entries are whatever the client and every hop wrote in `X-Forwarded-For`. And the edge port is only as trustworthy as
its NetworkPolicy: with it unenforced, or `from` naming pods anyone can create, any pod can forge the address. NetworkPolicies only add permissions: another policy that allows all ports to authn's pods defeats the edge rule (check from an ordinary pod, see [configuration](./configuration.md#turning-on-the-client-address-authn252)).

## Deleting a clientconfig Secret can delete a tenant
A policy may generate objects from `<username>-clientconfig` (one installation's Kyverno
`tenant-namespace-on-login` generates the user's tenant namespace, Role, RoleBinding,
LimitRange and ResourceQuota, with `synchronize: true`). Deleting the Secret then
deletes all of it. To move a name to a new identity, write the new identity's claim
onto the existing Secret instead ([behavior](./behavior.md), "Moving a name to a new
identity").

## Delegated credentials carry their own marker group
A delegated token and its credential carry `krateo:principal:delegated` once, where a person's
sign-in carries `krateo:principal:human`. They are two names for two kinds of credential, and no
credential has both: a policy that should cover both names both groups
(`request.userInfo.groups.exists(g, g == 'krateo:principal:human' || g == 'krateo:principal:delegated')`).
The credential's Secret name hashes the groups, the marker among them, so a credential issued
before the marker existed stays under the old name until it expires, and a token issued with it is
read against it; the first exchange after an upgrade writes a second Secret.

## A claim is not a sign-in
A name's claim says whose the name is, not that the person has signed in: a reservation
(`POST /usernames/reserve`, or an administrator's `kubectl create`) carries the claim of an account
that has never signed in. `POST /usernames/check` answers `name_claimed` + `claimedBy: you` for it,
and its `signedIn` is what says whether they have (`false` for a reservation, `true` once there is a
session, a stripped one included). A caller that took `claimedBy: you` for "has signed in" now has a
field for it.

## How to tell from authn's log whether telemetry leaves it
A failed OTLP export (audit records, metrics or traces) is a line of authn's own JSON log, not the
SDK's plain text, and so is the recovery. They carry the `signal` (`audit`, `traces`, `metrics`),
the `endpoint`'s host and port (never a path, a query or credentials), and the `errorClass`: one of
`dns`, `connect`, `network`, `timeout`, `tls`, `http_4xx`, `http_5xx`, `canceled`, `rejected`, `other`. Never an
error's text, a record or an identity.

| Line | Level | Fields |
|---|---|---|
| `OTLP export failed` | error | `signal`, `endpoint`, `errorClass`, `failures` (since the last line), and for `audit` `recordsLost`: the audit records authn has given up on since the last delivery that worked. For `audit` the first line comes with the first delivery that fails; for the other signals after the exporter's own retries, about a minute later. Repeats are at most one a minute per signal. For a partial success also `recordsRejected` |
| `OTLP export works again` | info | `signal`, `endpoint`, `downFor`, `failuresSinceLastLine`, and for `audit` `recordsLost` |
| `audit records dropped: the export queue was full` | warn | `recordsDropped`, `first`, `last`: how many records found the queue full, and when. Written once the queue is empty again, so after the outage |
| `audit queue: records could not be sent before shutdown` | warn | `count`, `reason`: records given up on that no `audit.gap` record has reported, one line per reason |

The start-up line `OpenTelemetry enabled` names `auditEndpoint`, `tracesEndpoint` and
`metricsEndpoint` (empty for a signal that is off; `localhost:4318 (default)` when no endpoint variable is
set, which is where the exporters then send), so a wrong endpoint is seen at once.

**A failed delivery of audit records is repeated.** The records wait in memory, up to 16 MiB of their content or 20,000,
and authn repeats the delivery until the collector takes them. A sign-in never waits for this. Lost are the records that
find the queue full, those a collector refuses, and those still waiting when authn stops: at shutdown it tries for
15 seconds. So correct a wrong endpoint before you restart authn. A restart of the collector can now show as a pair of
lines, failed and works again, with `recordsLost: 0`.

A collector can take a batch and reject some of its records (OTLP partial success). That is an
`OTLP export failed` line too, with `errorClass: rejected`, `recordsRejected` and, for audit records,
`recordsLost` equal to the number rejected, not the batch; the collector's own message is not in it.

No such line means that the collector took the records. Whether they are stored can only be seen where
they are stored: count them there. Counters are not exported with a count of their own: the SDK's own
meters for its exporters are experimental and off, and `krateo.audit.queue.not_sent` already counts audit
records.

## A missing Person means unknown
With `people.namespace` set, a name's `Person` object is written at sign-in, step-up, reserve and release, retried
in the background after a failure, and reconciled from the session Secrets by the leader at start and about every
5 minutes. So everybody who signed in before the value was set gets one within a pass of the leader starting. Until
then, and for as long as the leader is not running, a missing object does **not** mean the person has not signed in:
read `Active` or `Blocked` as a fact and a missing object as "unknown". A rule may act on the object, since only authn writes it, but it is no answer to whether somebody may do something now: it is a copy
of what authn knows, written after the credential was issued, and the token and the certificate are the answer. `issuedGroups`, when on, are the groups as issued at the last
sign-in, renewed only by a sign-in, valid at most until `credentialUntil`, not what the identity provider says today. `[]` means that
there was no group, and a missing `issuedGroups` means unknown, never "no group". Look at `issuedGroupsIncomplete` too: when it is `true`, a
group that isn't in the list may still have been issued.

The admission policy needs Kubernetes 1.30 or later and an installed Person CRD; with the CRD missing every write
fails and is logged. A removal process needs its own `delete` right on `people`: the policy leaves a delete by
anybody but authn to RBAC.
