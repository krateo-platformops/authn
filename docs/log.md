---
type: Log
title: authn — log
description: Curated chronological history — notable changes, decisions and incidents; release notes stay in GitHub Releases.
resource: oci://ghcr.io/krateo-platformops/charts/authn
tags: [history]
timestamp: 2026-08-07T00:00:00Z
---

# Log

Curated history, newest first. Durable decisions live in
[`docs/design/`](./design/); the code-traced internals corpus is
[architecture](./architecture.md) / [behavior](./behavior.md) /
[gotchas](./gotchas.md).

## 0.129.0 — every answer carries `X-Content-Type-Options: nosniff`
- **Added:** the header `X-Content-Type-Options: nosniff` on every answer of every listener, errors and preflights included: a browser takes an
  answer for the type it says it is ([Frontend](./behavior.md#frontend)).

## 0.128.0 — allowed origins as a chart value
- **Added:** `cors.allowedOrigins`, `["*"]` by default: the addresses whose pages may read authn's answers in a browser
  ([Frontend](./behavior.md#frontend)). Rendered as `AUTHN_CORS_ALLOWED_ORIGINS`, only for a list of addresses. authn doesn't start with an entry
  that isn't an origin, and the chart doesn't render one.
- **Changed:** `Access-Control-Allow-Credentials` is no longer sent: authn reads no cookie, and browsers ignore it beside `*`.

## 0.127.0 — several copies can be spread over machines
- **Added:** `topologySpreadConstraints`, an empty list by default: rendered into the pod as written; an item without a `labelSelector`
  counts the release's own pods. `podDisruptionBudget`, off by default: `maxUnavailable`, at least 1, and `unhealthyPodEvictionPolicy: AlwaysAllow`,
  so no value keeps a machine from being emptied. There is no `minAvailable`: with as many as there are copies it would.
  How to keep two copies on two machines: [Several copies](./configuration.md#several-copies).

## 0.126.0 — the token can say which account signed in, as a hash
- **Added:** `signIn.accountHash`, `false` by default: the token of an OIDC sign-in and of a step-up carries `account_hash`, a hash of the
  verified ID token's issuer and account id ([jwt-jwks](./jwt-jwks.md#what-a-token-looks-like)). Rendered as `AUTHN_SIGNIN_ACCOUNT_HASH`, only when `true`.
- Anyone who knows an issuer and an id can compute it. No other token carries it, delegated and exchanged ones included, and authn decides nothing by it.
- With the default values the tokens and the rendered chart are unchanged.

## 0.126.0 — sign-ins by the state of the previous session credential
- **Added:** the counter `authn.signin.previous_credential`: each successful sign-in of a person, by what had become of the session credential
  they had before. Attribute `state`: `none`, `ended`, `changed`, `valid` or `unknown`; with `valid` also `remaining`, how long it had left:
  `under_15m`, `15m_to_1h`, `1h_to_12h` or `12h_or_more` ([behavior](./behavior.md#request-metrics-and-traces)).
- No attribute names a person, a group or an account. Nothing about a sign-in changes, and it sends no other request to the API server.

## 0.126.0 — plumbing v1.162.0, Kubernetes libraries 0.37
- **Changed:** plumbing v1.148.0 → v1.162.0, `k8s.io` 0.35.3 → 0.37.1, controller-runtime 0.22.3 → 0.25.2 and golang-jwt 5.2.2 → 5.3.1.
  No setting, CRD or chart changes.

## 0.125.0 — accounts that may read single credential Secrets by name
- **Added:** `credentialReaders`, `[]` by default: accounts that may read single credential Secrets by name. Each ServiceAccount listed gets `get`, no
  `list` and no `watch`, on exactly the credential Secrets of persons (sign-in, step-up and delegated). authn keeps the names up to date in 16
  Roles of its namespace: a new one is in before the sign-in is answered, one whose Secret is gone goes within about 10 minutes
  ([behavior](./behavior.md#accounts-that-may-read-credential-secrets-credentialreaders), [RBAC](./rbac.md#accounts-that-may-read-credential-secrets)).
- **Added:** `credentialReaders[].serviceIdentities`: service identities whose credential Secret that account may read too. The chart grants it.
- **Added:** the counter `authn.credential_readers.writes` (attribute `result`: `written`, `failed`, `full`).
- **With it on,** authn may `get` and `update` exactly these 16 Roles, and a sign-in can take up to 2 seconds longer when the API server is slow.
- A listed account can act as any person who is signed in: a credential Secret holds the certificate and its key.
- Empty, nothing is rendered, read or written.

## 0.125.0 — the Person object keeps whose the username is
- **Added:** `people.keepOwner`, `false` by default, needs `people.namespace`: authn keeps on the Person object whose username it is
  (`status.ownerHash`, a SHA-256 over the username and the identity), and uses it when the sign-in Secret is missing: at sign-ins, step-ups,
  exchanges, `/usernames/check`, `lookup`, `reserve`, `release`, `move` and `retire`, `/sessions/end` and `unblock`
  ([behavior](./behavior.md#whose-the-username-is-peoplekeepowner)). A Secret that is there decides, as before.
- **Added:** the optional field `status.ownerHash` in the `Person` CRD (pattern `^[0-9a-f]{64}$`). Install `authn-crds` of this version first.
- **With it on,** a name without a Secret needs a readable Person object (`503` otherwise), and a release whose object can't be deleted is `503`: repeat it.
- Off, nothing is written or used.
- With `people.keepOwner` on and an older `authn-crds` chart, authn logs a warning at every pass of the leader: the field isn't kept.

## 0.125.0 — an existing namespace for the Person objects
- **Added:** `people.createNamespace`, `true` by default. With `false` the chart doesn't create `people.namespace`, for a namespace that is there
  already, with its own labels or quotas. It must exist before the installation. authn's Role in it, the Role for readers and the admission policy are
  rendered as before (#374).
- Changed to `false` on an installed release, the namespace and its objects stay.

## 0.125.0 — an audit record says when no certificate came in time
- **Added:** the `failure` record of an issuance that got no certificate in time (the answer `SignerTimeout`) has `error.type` `signer_timeout`:
  `authn.login.*`, `authn.stepup.oidc`, `authn.delegate.credential` and `grant.exchange`
  ([behavior](./behavior.md#audit-records)). Nothing else of the record changes.
- An audit library older than v0.38.0 doesn't know the value for authn: its schema check reports the key on such a record.

## 0.124.0 — the Person object tells "no group" from "not known"
- **Changed:** with `people.includeGroups`, `status.issuedGroups: []` is written when the last sign-in had no group. Missing means unknown
  ([behavior](./behavior.md#the-person-object)).
- **Added:** `status.issuedGroupsIncomplete: true` beside the list when a group was too long or one too many. Never `false`. Needs the
  `authn-crds` chart of the same version first.
- **Fixed:** a session Secret that doesn't say when its credential ends, and whose certificate can't be read, no longer changes `issuedGroups`.
- **Fixed:** the length of a group is counted in characters, as the CRD does, and no longer in bytes.

## 0.124.0 — moving a username is one audit record
- **Added:** each call of `POST /usernames/move` is one audit record, `authn.username.move` (audit library 0.38.0), so `usernames.move.enabled` can be
  switched on. Off by default, and nobody has the right at first ([behavior](./behavior.md#moving-a-name-to-a-new-identity), authn#330).

## 0.123.0 — authn can retire a username
- **Added:** `POST /usernames/retire` on the internal listener, for a mapping with `spec.usernameRetire.allowed`: only the name of a blocked
  person is kept (`status.retiredAt` on the Person object), and nobody gets it ([behavior](./behavior.md#retiring-a-username)). Each call is
  one audit record, `authn.username.retire` (audit library 0.38.0). Needs the `authn-crds` chart of the same version first.
- **Added:** `POST /sessions/end` with `block: true` answers `alreadyBlocked`: whether the person was blocked before the call.
- **Changed:** a blocked name is taken: when no Secret says whose it is, `/usernames/check` and `/usernames/reserve` answer as for a name another
  identity holds.

## 0.122.0 — the Person object can name the account of the last sign-in
- **Added:** `status.signInEnded` on every Person: whether the last sign-in was ended by a sign-out or `POST /sessions/end`. Missing means unknown.
- **Added:** `people.includeAccount`, `false` by default: `status.account` (`issuer`, `id`) on the Person object, for oidc sign-ins
  ([behavior](./behavior.md#the-person-object)).
- **Changed:** a `Blocked` Person holds neither `issuedGroups` nor `account`; an unblock and the next sign-in, or reconcile, bring them back.

## 0.121.0 — the owner of a User or mapping may take away what it may not give
- **Added:** `groups.writers.allowed[].mayTakeAway`, `false` by default: for a writer with it, only what the object has after the write is checked
  ([RBAC](./rbac.md#who-may-write-users-and-serviceaccount-mappings)).

## 0.121.0 — an auditor opens a recorded session from the command line
- **Added:** `kubectl krateo-pam replay <day>/<session id>`, and `replay --list <day>` for the names. It signs the person in with the second factor,
  gets a token for `krateo-pam-replay` from `POST /exchange` and the recording from the gateway's replay route. Control sequences that could act
  on the auditor's terminal are taken out unless `--raw` is given, and an incomplete or failed check has its own exit code
  ([README](../go/kubectl-krateo-pam/README.md#replay-a-recorded-session)). authn itself does not change: the audience has to be in
  `audienceExchange.audiences`.

## 0.120.0 — Kubernetes refuses the changes of blocked people
- **Added:** `people.blockedPolicy.mode` (authn#260), `off` by default, `report` or `refuse`: authn keeps the usernames of the blocked people in one object
  (`BlockedPeople`, named `blocked`, in `people.namespace`), and a ValidatingAdmissionPolicy compares every change and connection by a certificate authn issued
  for a person with it. ServiceAccounts, nodes and the cluster's own administrator certificate are never compared
  ([RBAC](./rbac.md#refusing-the-changes-of-blocked-people), [behavior](./behavior.md#ending-a-sign-in-and-blocking-a-person-authn260)).
- **Added:** a new kind in the `authn-crds` chart, and the metrics `authn.people.blocked.entries` and `authn.people.blocked.compared`.

## 0.120.0 — a delegated token can end with the stored credential
- **Added:** `delegation.reuseMinRemaining` (authn#364), off by default: `POST /delegate` uses a stored credential that has at least this long left, and the token
  ends with it, so fewer certificates are requested. Tokens can then be shorter than 15 minutes: callers go by `expires_in`
  ([behavior](./behavior.md), [configuration](./configuration.md)).

## 0.120.0 — which account wrote a User or mapping last without being on the list
- **Added:** `groups.writers.recordLastRefused` (Kubernetes 1.36), off by default: two annotations on a User or a ServiceAccount mapping show the account of the
  last write that `groups.writers` doesn't allow, and the generation it made. No writer can set, change or remove them
  ([RBAC](./rbac.md#which-account-wrote-last-without-being-on-the-list)).

## 0.120.0 — a username check is recorded without the name
- **Changed:** the audit record of `/usernames/check` says when, who asked and the result, not which name was checked; a name is recorded when it is reserved
  ([behavior](./behavior.md#audit-records)). A server span doesn't take the caller's address from `X-Forwarded-For`.

## 0.119.0 — a username moves to a new account of the same person
- **Added:** `POST /usernames/move` (authn#330): an administrator with a fresh step-up and the right to it moves a username to the person's new identity, after a
  dry run that says what comes with the name. It ends every sign-in of the old identity. Off by default (`usernames.move.enabled`), and the chart gives nobody
  the right ([behavior](./behavior.md#moving-a-name-to-a-new-identity), [RBAC](./rbac.md#who-may-move-a-username)).
- This version can't record a move yet, so authn refuses to start with the setting on.
- **Fixed:** the first sign-in that writes a person's Secret under the exact name, and a step-up, store nothing when the person's other session Secret belongs to
  another identity by then.
- **Fixed:** a stored sign-in without a strategy whose credential was taken out counts as a sign-in, not as a reservation, when a sign-in is ended or a block lifted.

## 0.119.0 — a sign-in that was ended while it was running gets no token
- **Fixed:** a sign-in or step-up that was ended while it was running gets no token, also when its credential was stored already. It is answered
  `401 SessionEnded`, or `403 AccountBlocked` for a block, as one ended earlier is ([behavior](./behavior.md#ending-a-sign-in-and-blocking-a-person-authn260)).
- **Changed:** the audit record of a sign-in, the sign-in times and the `Person` object are written once the token is signed, before the answer.

## 0.119.0 — the cluster check runs its clusters side by side
- **Changed:** `kind-proof.sh` is in parts (`list` prints them, one can be run by name), and CI runs them as three jobs side by
  side. `cluster-check (kind)` stays the one result: it fails unless all passed and every part ran. No check changed.

## 0.119.0 — one authn per cluster
- **Added:** `oneInstallation.mode` (chart, `off` by default): with `report`, a second authn installation on a cluster reports it; with `refuse`, it
  doesn't start and so doesn't issue. One that already runs is never stopped. `oneInstallation.takeOverFrom` hands over from one installation to
  another. No new rights ([behavior](./behavior.md#one-authn-per-cluster)).
- **Added:** the metric `authn.installation.state`, by `state` (`only`, `first`, `second`, `unknown`).

## 0.119.0 — a certificate for a delegated token only when the stored one doesn't cover it
- **Changed:** `POST /delegate` and `POST /delegate/token` look at the stored delegated credential first. When it is exactly this credential, was issued
  after the person's sign-in was last ended, and lasts at least as long as the token, no certificate is requested and no Secret is written. The token
  is the same as before ([behavior](./behavior.md#serviceaccount-serviceaccountauthnkrateoio--apisauthnserviceaccountv1alpha1typesgo)).
- **Changed:** an admission policy on certificate requests is met only when a certificate is requested, so not by every exchange. authn's own checks are.
- **Audit:** `authn.delegate.credential` is written per issuance, so an exchange that uses the stored credential has only its `authn.delegate` record.
- **Changed:** a stored delegated credential issued before the person's sign-in was ended, or one that can't be used, is replaced by the new one also
  when it would last longer.

## 0.118.0 — an identity provider's token counts from the sign-in
- **Changed:** when a person's sign-in was ended, `POST /delegate` compares the `auth_time` of an identity provider's token with that moment, not only its `iat`
  ([behavior](./behavior.md#ending-a-sign-in-and-blocking-a-person-authn260)). The provider must include `auth_time` in its access tokens.

## 0.118.0 — delegated tokens without a credential, by audience
- **Added:** `spec.delegation.tokenOnlyAudiences` on a `ServiceAccount` mapping: a delegated token for one of these audiences is issued without a client
  certificate and without a Secret, for a target that makes no Kubernetes call for the person. Every check of the exchange stays. Empty by default
  ([behavior](./behavior.md#serviceaccount-serviceaccountauthnkrateoio--apisauthnserviceaccountv1alpha1typesgo)). It needs the `authn-crds` of the same release.

## 0.118.0 — no warning about a step-up that was ended
- **Fixed:** the step-up sweep logged `certificate unreadable, left in place` every 5 minutes for a step-up Secret whose credential `POST /logout` or
  `POST /sessions/end` had taken out. It leaves such a Secret alone and says nothing.

## 0.118.0 — the answer to a sign-in without the kubeconfig
- **Changed:** the answer to a sign-in no longer contains the kubeconfig. `signIn.returnKubeconfig: true` brings it back. The
  download for local accounts, `GET /basic/login?d`, stays ([configuration](./configuration.md)).

## 0.117.0 — parameters for a translated sign-in button
- **Added:** `graphics.displayNameParams` on OIDCConfig, LDAPConfig and OAuthConfig: texts for the placeholders in the message of `displayNameKey`, such as
  `{name: Keycloak}`. `GET /strategies` passes them through ([behavior](./behavior.md)). It needs the `authn-crds` of the same release.

## 0.117.0 — a block carried over to the Secret has a valid-after
- **Changed:** when the reconcile gives a session Secret the block its `Person` object has, it writes `authn.krateo.io/valid-after` in the same
  update ([behavior](./behavior.md)).

## 0.117.0 — text fields of the chart are checked and quoted
- **Changed:** text fields of the chart are checked and quoted. A name, a host, a Secret key, an image reference or `jwt.mountPath` without the right
  form is refused by the schema: names are lower case, and a digest in `image.tag` is `sha256`. A text that looks like a number or a boolean stays a text.

## 0.116.0 — who may write Users and ServiceAccount mappings
- **Added:** `groups.writers` (chart, off by default): the installation lists who may write a basic User or a ServiceAccount mapping in
  authn's namespace, which ones, and which groups each may give. It can only report at first ([rbac](./rbac.md#who-may-write-users-and-serviceaccount-mappings)).

## 0.115.0 — the sign-in page doesn't wait for a provider that is away
- **Fixed:** while an identity provider doesn't answer, `GET /strategies` waits for it up to 10 seconds once, and then 1 second at most, while authn asks it
  in the background. It waited up to 10 seconds again each time, also for people who sign in another way.

## 0.114.0 — how many audit records wait, and more time to stop
- **Added:** the metrics `krateo.audit.queue.waiting` and `krateo.audit.queue.waiting.oldest_age` (audit library 0.36.0): how many audit records wait
  for the collector, and for how long the oldest has ([behavior](./behavior.md#audit-records)).
- **Changed:** a pod that stops tries to deliver what waits for up to 15 seconds, before 7. The chart gives it 60 seconds to stop
  (`terminationGracePeriodSeconds`), before Kubernetes' default of 30.

## 0.113.0 — a limit for the sign-ins worked on at a time
- **Added:** `signInLimit.people` and `signInLimit.services`, how many sign-ins one pod works on at a time. One more is answered `503` with the cause
  `SignInLimitReached` and `Retry-After` at once. Both are 0, no limit, by default ([behavior](./behavior.md#too-many-sign-ins-at-a-time)).
- **Added:** the metric `authn.signin.limit.refused`, by `kind`, and the log line `sign-ins refused: the limit at a time is reached`.

## 0.112.0 — a service's mapping is found without listing them all
- **Changed:** `/serviceaccount/login`, `/delegate` and the routes under `/usernames` and `/sessions` find the caller's mapping through an index in memory, kept up to date by a watch, and reads that one mapping.
  They listed all mappings at each call. The mapping read is the current one, so a deleted or changed mapping still counts at once, and a list decides
  whenever the index can't tell ([behavior](./behavior.md#serviceaccount-serviceaccountauthnkrateoio--apisauthnserviceaccountv1alpha1typesgo)).

## Unreleased — many sign-ins of one identity at once
- **Fixed:** sign-ins of one identity that write its Secret at the same moment are repeated for up to 5 seconds, with a random pause, instead of 4 times
  in a row (5 times for a delegated credential). When enough of them met, some were answered `500 IssuanceFailed`
  ([behavior](./behavior.md#many-sign-ins-of-one-identity-at-once)).

## 2026-12-27 — 0.110.0: the request metrics and traces name authn's own addresses
- **Changed:** `http.route` in `http.server.request.count`, `http.server.error.count` and `http.server.request.duration` is one of authn's own
  addresses, and is absent for any other path. A method that HTTP doesn't define is `_OTHER`. A request whose caller closed the connection before
  a `5xx` answer has the status code `499`, and isn't in `http.server.error.count` ([behavior](./behavior.md#request-metrics-and-traces)).
- **Changed:** a request's server span has `http.route` too, and its name is that address, or the method for any other path. Its status code follows
  the same rule, and `499` is no error. `url.path` stays as it was.

## 2026-12-27 — 0.109.0: a sign-in configuration says whether its connection is encrypted
- **Added:** the condition `ConnectionEncrypted` on `OIDCConfig`, `OAuthConfig` and `LDAPConfig`, with a column in `kubectl get`. `False` means that authn
  calls an address of the object over `http://`, or over `ldap://` without `spec.tls: true`. It is information only: nothing is refused, and no sign-in
  changes ([behavior](./behavior.md#is-the-connection-encrypted)).
- **Changed:** authn's Role gets `update` on the `/status` of the three kinds in its own namespace, and the kinds have a status subresource: the
  `authn-crds` of the same release first. With an older one the condition is missing and nothing else changes.

## 2026-12-27 — 0.108.0: an answer that says when to try again
- **Changed:** when the cluster's signer issues no certificate in time, the answer is `503` with the cause `SignerTimeout` and `Retry-After`, on
  every route that issues one ([behavior](./behavior.md#no-certificate-in-time)). It was `500 IssuanceFailed`, or `500 exchange_failed` on
  `/pam/exchange`. `/token` answers `503 temporarily_unavailable` instead of `500 server_error`. A denied or failed certificate request and an
  error of the apiserver stay `500`.
- **Added:** the metrics `authn.certificate.issued` and `authn.certificate.wait.timed_out`, by `listener`, and the log line `certificate not issued
  in time`, at most one in 10 seconds.

## 2026-12-26 — 0.107.0: usernames given to nobody new, and Secrets only from authn's own namespace
- **Added:** `usernames.refusedPrefixes` and `usernames.refusedParts`, two lists of beginnings and parts of usernames that no person is given
  ([behavior](./behavior.md#usernames-given-to-nobody-new)). Both are empty by default, and then nothing changes. The lists apply to names nobody
  holds. Finish or withdraw open invitations with such names before you set them. Set the same lists on every component that hands out names.
- **Added:** the reason `Reserved` of a basic `User`'s condition `NameAvailable`, for a name on one of the lists.
- **Changed:** a Secret reference in a `User`, `LDAPConfig`, `OAuthConfig` or `OIDCConfig` must name authn's own namespace. With another one, or an
  empty one, the sign-in is refused before the Secret is read, and the log says which field to correct
  ([behavior](./behavior.md#secrets-the-objects-refer-to)). The chart gives authn no right to read Secrets elsewhere, so nothing changes for an
  installation with the chart's own rights.

**Upgrading.** If authn was given rights to Secrets in another namespace, move the Secrets that its sign-in objects refer to into authn's
namespace first, and correct the references. This lists the references to change. It reads the objects, not the Secrets; `krateo-system`
stands for authn's namespace:

```sh
kubectl get -n krateo-system -o json users.basic.authn.krateo.io,ldapconfigs.ldap.authn.krateo.io,oauthconfigs.oauth.authn.krateo.io,oidcconfigs.oidc.authn.krateo.io \
  | jq -r '.items[] | .metadata.namespace as $own | "\(.kind) \(.metadata.name)" as $object | .spec | to_entries[]
    | select(.key | IN("passwordRef", "bindSecret", "tlsCA", "clientSecretRef", "clientSecret"))
    | select(.value.namespace != $own) | "\($object): spec.\(.key) names \(.value.namespace)"'
```

An empty output means nothing to change.

## 2026-12-26 — 0.106.0: an upgrade refuses no request
- **Fixed:** a pod that is told to stop serves for 5 seconds more, and only then stops accepting. Kubernetes still sends it requests for a moment
  after the signal, and those were refused ([behavior](./behavior.md#how-a-pod-stops)).

## 2026-12-26 — 0.105.0: a line that says authn is running
- **Added:** every authn pod logs `authn is running` when it is ready and then once an hour, with its version, the token-signing key's ID and
  thumbprint, and its uptime ([behavior](./behavior.md#the-running-line)). A quiet authn can be told from one whose log no longer arrives, and a
  changed signing key shows even if its ID stays the same.

## 2026-12-26 — 0.104.0: LDAP sign-in with an anonymous search, and an answer every time
- **Added:** `GET /openapi-internal.json` on the internal listener describes the routes that only services inside the cluster call. The public listener
  doesn't serve it, and the public document stays without them.
- **Fixed:** `GET /openapi.json` lacked `previousLogin` in the login answer, the 300 and 404 of `/ldap/login`, the 404 of the OAuth and OIDC routes
  and the 429 of `/delegate`.
- **Fixed:** an `LDAPConfig` without `bindDN` and `bindSecret` signs people in with an anonymous search, as documented. Until now every sign-in with
  one answered `500 LDAPBindFailed`.
- **Fixed:** a sign-in at an LDAP server that can't be reached or stops answering ends with `500 LDAPUnavailable`: after 10 seconds without a
  connection, or 20 seconds in all. A connection that drops during a bind or a search has this cause too.

## 2026-12-26 — 0.103.0: the CRDs stay when their chart is uninstalled
- **Changed:** the six CRDs of `authn-crds` carry `helm.sh/resource-policy: keep`. Uninstalling the chart leaves them, and with them every user and
  sign-in configuration. Removing them is now a step by hand ([how](./configuration.md#the-crds-chart)). Nothing changes in the schemas.

## 2026-12-25 — 0.102.0: the sign-in page can tell an outage from an empty list
- **Added:** `GET /strategies` answers with `X-Strategies-Incomplete: true` and `Retry-After` when a listed identity provider doesn't answer or the
  configurations couldn't be read. The status stays 200 and the list stays as it was, so nothing changes for a page that doesn't read the header.
- **Changed:** while an identity provider doesn't answer, `/strategies` asks it again after 5 seconds, not 30. Its button is back sooner after an outage.

## 2026-12-25 — 0.101.0: audit records wait for a collector that is away
- **Changed:** authn sends its audit records through the export queue of audit library 0.34.0. While the collector is away they wait in memory,
  up to 16 MiB, and the delivery is repeated until it works; before, it was given up after about a minute. What still couldn't be delivered is
  counted, and an `audit.gap` record says how many are missing ([details](./gotchas.md#how-to-tell-from-authns-log-whether-telemetry-leaves-it)).
- **Changed:** `krateo.audit.queue.not_sent` replaces the metric `authn.audit.export.failed`. It counts records that are lost, by reason.
- **Changed:** the first `OTLP export failed` line for audit records comes at once, no longer after about a minute.
- **Fixed:** `/usernames/check`: a caller that names an identity gets `name_claimed` for a name this identity already holds, also when authn wouldn't issue
  the name today. It was `invalid` or `reserved`. Nothing changes for a caller that names no identity.

## 2026-12-24 — 0.100.0: a sign-in takes a ninth of the CPU
- **Changed:** the key of every client certificate that authn requests is ECDSA P-256, not RSA with 2048 bits. A sign-in costs authn about 10 ms of
  CPU, not 80 ([numbers](./configuration.md#memory-and-cpu)). The key that signs tokens stays RSA. Existing credentials keep working until they expire.

## 2026-12-24 — 0.99.0: a sign-in says when the person signed in before
- **Added:** `previousLogin` in the answer of a basic, LDAP, OAuth or OIDC sign-in. It comes from the credential that the sign-in replaces, so it
  needs no object and no right of the person's.
- **Going away:** `loginTimes.namespace`, which gives every person a RoleBinding of their own. Unsetting it now removes its namespace with everything in it;
  before, the namespace was kept. Two steps: upgrade with the value still set, then unset it.

## 2026-12-24 — 0.98.0: signing in on a full node, and a record says what was shortened
- **Changed:** the chart's default CPU request is `100m`, not `50m`: on a node whose CPUs are all in use, sign-ins take half as long
  ([numbers](./configuration.md#memory-and-cpu)). Your own `resources` win.
- **Audit** (v0.33.0): the limits for the length of logged request fields now come from the audit library, and a record says when a value was
  shortened ([which marks are gaps](./behavior.md#audit-records)).

## 2026-12-24 — 0.97.0: which usernames an identity has, and which provider session a sign-in came from
- **Added:** `POST /usernames/lookup` on the internal listener, for a service with `spec.usernameLookup.allowed`: the usernames that belong to an
  identity, and whether the answer is complete (authn#279).
- **Audit** (v0.32.0): a sign-in through an identity provider names the client (`krateo.audit.identity_provider.client_id`), and an OIDC one the hash
  of the provider's session (`krateo.audit.identity_provider.session_sha256`), so its record can be matched with the provider's own (authn#292). A
  lookup by a caller that may not make one is refused as `username_lookup_not_allowed`. Every value of a record has a size limit
  ([which](./behavior.md#audit-records)).

## 2026-12-24 — 0.96.0: many people can sign in at the same moment
- **Fixed:** with `people.namespace` set, most of 20 sign-ins at the same moment were refused with `503`. They shared one Kubernetes client with
  client-go's own limit of 5 requests a second, and waited longer than the block check allows. Clients that serve requests have no limit of
  their own now; background work keeps it. Measured before and after: 829 of 1,000 refused, then none.
- **Changed:** the chart sets default requests, `cpu: 50m` and `memory: 64Mi`, and no limits ([numbers](./configuration.md#memory-and-cpu)). Your own
  `resources` are added to them and win; a memory limit below `64Mi` needs a lower request with it. With autoscaling on, the CPU target now has something to refer to.
- **Docs:** when an audit record is complete; how to recover from a refused certificate request.

## 2026-12-24 — 0.95.0: TLS as an option on the public surface
- **Added:** `tls.issuerRef`, `tls.port` and `tls.edgePort`. authn serves the public routes and the edge listener over TLS too, on ports of their own
  inside the cluster, with a certificate from cert-manager. Off by default. The plain ports stay, so callers move one at a time.

## 2026-12-24 — a basic User says whether its name is its own
- **Added:** the condition `NameAvailable` on a basic `User`, with a column in `kubectl get`. `False` means that the name belongs to somebody else and
  this `User` can't sign in; it never says to whom. authn asks the guard that decides a sign-in, once a minute, on one replica (authn#275).
- **Changed:** authn's Role gets `update` on `users/status` in its own namespace. `User` has a status subresource: the `authn-crds` of the same
  release first. With an older one the condition is missing and nothing else changes.

## 2026-12-24 (unreleased) — built with the current Go
- **Security:** the `kubectl-krateo-pam` archives were built with Go 1.26.0, whatever was current; they now take the newest 1.26 release, as the server
  image always has. Install the plugin again to get it.
- **Changed:** `golang.org/x/net` v0.64.0 (GO-2026-7051, GO-2026-7052). Tests and scans run on Go 1.26.12.
- **Fixed:** two requests at the end of a discovery fetch could fetch the document a second time. Only the extra request; the answer was right.

## 2026-12-24 (unreleased) — an identity provider with a private CA
- **Added:** `OIDCConfig.spec.tlsCA`, a Secret key with the CA that signs the provider's certificate, as `LDAPConfig` has it. It is trusted instead of
  the system roots for every call to that provider: discovery, token, UserInfo and signing keys. Omitted, nothing changes. Verification can't be
  turned off (authn#296). Needs the `authn-crds` of the same release.

## 2026-12-24 (unreleased) — the list of sign-in methods asks a provider once
- **Fixed:** `GET /strategies`, which needs no sign-in, fetched every OIDCConfig's discovery document on every call, unlisted ones included. The document
  is now kept for 5 minutes and a failed fetch for 30 seconds, and an unlisted OIDCConfig's isn't fetched (authn#194).
- **Fixed:** one identity provider that couldn't be reached could take every OIDC entry off the list, depending on the order. Only its own is left out now.

## 2026-12-23 (unreleased) — the token states how and when the person signed in
- **Added:** the token of an OIDC sign-in and of a step-up carries `authentication_methods`, the methods the ID token proved (`spec.secondFactor`),
  and an ordinary OIDC sign-in now carries the provider's `auth_time` too. No claim means the token doesn't say. A provider's clock more than 5
  seconds ahead costs the claim, not the sign-in. Delegated tokens carry neither. Needs plumbing v1.148.0.

## 2026-12-23 (unreleased) — authn installs without the break-glass namespace
- **Added:** `pam.createRole` (default `true`, as before). With `false` the chart creates nothing in `pam.credentialsNamespace`, and the namespace's
  owner grants authn's ServiceAccount its two rights there. A missing namespace then no longer keeps authn from being installed (authn#277).

## 2026-12-23 (unreleased) — how many stripped credentials don't say whose they are
- **Added:** the start line `identity annotation backfill done` carries `stripped` and `strippedUnnamed`, numbers only. `strippedUnnamed` must be 0
  before `exactUsernames` is switched on.

## 2026-12-23 (unreleased) — an issuance answers before its listener's limit
- **Fixed:** an issuance waited up to 5 minutes for the cluster's signer, while the public listener closes a response after 50 seconds and the internal
  one after 20. With a slow signer the credential was stored and the caller got a connection that ended without a status. The wait now ends 10 seconds
  before the listener's limit: the caller gets `500 IssuanceFailed`, and nothing is stored (authn#287).

## 2026-12-23 (unreleased) — a sign-out ends the provider's session too (authn#284)
- **Added:** OIDCConfig `spec.providerSignOut` and `POST /oidc/logout`: after `POST /logout` the portal ends this browser's session at the identity
  provider without a question, and is told whether the provider confirmed it. Off by default; needs a provider that ends a session by refresh token, as
  Keycloak does. `/strategies` carries `signOutAuthCodeURL` and `signOutPath` where it is on.

## 2026-12-23 (unreleased) — sign out everywhere (authn#192)
- **Added:** `POST /logout` on the public listener: a person ends all of their own sign-ins, on every device, with their own token. No block. It answers
  once a new sign-in is accepted again.
- **Added:** a sign-in refused `401 SessionEnded` because it began just before the limit carries `Retry-After`, and so does every refused sign-in that
  names a waiting time; browsers can read the header across origins.
- **Audit** (v0.31.0): every logout with a verified token is one record, `authn.logout`: the person is the actor, with the number of credentials removed.

## 2026-12-23 (unreleased) — a delegated token ends with the token it came from
- **Fixed:** the rest of the subject token's life was worked out before the wait for the delegated credential's certificate, so a delegated token could
  end later than the token it was exchanged from by that wait, normally a second or two. It is worked out again afterwards; a subject token that ended
  meanwhile is refused `401`.

## 2026-12-23 (unreleased) — a stripped credential still says whose it was
- **Fixed:** with `exactUsernames` off, a stripped session Secret (`expiredCredentials.strip`, `POST /sessions/end`) no longer said whose it was. After
  `exactUsernames` was switched on, the person was refused their own name. The strip now records the username first.

## 2026-12-23 (unreleased) — a block ends everything
- **Fixed:** `POST /sessions/end` with `block: true` and `before` kept a credential issued after `before` and wrote `before` as valid-after. A block now
  ends everything issued until now; `before` works only with `block: false` (authn#260).
- **Fixed:** a token being signed in the very moment of an end could get past valid-after. The limit is now one second from the write, rounded up, and
  taken anew at each write; a person who signs in again within two seconds is refused once and tries again (authn#260).

## 2026-12-23 (unreleased) — see the second factor before requiring it at step-up
- **Added:** OIDCConfig `spec.secondFactor.stepUp`, `Require` (default, as before) or `Record`: a step-up whose token proves no second factor is
  granted, and the log and the audit record say which methods the provider sent. For checking on a running installation that the provider sends
  the values before every step-up depends on them. `secondFactor.requiredGroups` is not affected.
- **Added:** where an OIDCConfig has `spec.secondFactor`, the log line `step-up granted` carries `secondFactorProven` and `methods`.

## 2026-12-23 (unreleased) — end a sign-in, block a person (authn#260, step 2)
- **Added:** the internal routes `POST /sessions/end` (`block` required) and `POST /sessions/unblock`, for a service
  whose mapping sets the new `spec.sessionEnd.allowed` (both CRD copies). End writes `authn.krateo.io/valid-after` and
  takes the credential out of the person's session, step-up and delegated Secrets (one strip, shared with the expiry
  job); with `block` it also records the block on the `Person` object and as `authn.krateo.io/blocked` on every Secret.
- **Changed:** a token or sign-in issued before valid-after is refused `401 SessionEnded` at `/delegate`,
  `/exchange`, `/pam/exchange` and by a sign-in that was under way; a blocked person is refused `403 AccountBlocked`
  at sign-in, step-up and an identity provider's token exchange. Every write of a session Secret keeps valid-after and
  the block annotation, and the update carries the resourceVersion it read (legacy naming included, which sent none).
- **Chart:** the admission policy of the people namespace refuses the delete of a `Blocked` object for everybody but
  the namespace controller.
- **Reconcile:** a blocked Secret makes its object `Blocked`; a `Blocked` object gives its Secrets the annotation;
  never the other way round.
- **Fixed:** two sign-ins of one person at the same moment could answer `500` for one of them with
  `exactUsernames.enabled` (authn#276): the write that loses the race is read and sent again.
- **Audit** (v0.29.0): every call is one record, `authn.session.end` or `authn.session.unblock`: the service as the
  actor, the person as `krateo.audit.affected_user.name`, how many credentials went and whether the person was blocked.
  The refusals at authn's endpoints have reasons of their own, `session_ended` and `account_blocked`.

## 2026-12-23 (unreleased) — the Person object (authn#260, step 1)
- **Added:** the `Person` kind (`person.authn.krateo.io/v1alpha1`, namespaced) and the chart value
  `people.namespace` (default empty: nothing is rendered or written). With it set, authn writes one object per
  username at every successful sign-in of a person, at step-up, at reserve and, for a `Reserved` object, deletes it at
  release. `spec.username` is immutable; no status subresource, so label and status are one write; a failed write
  never fails a sign-in (two-second deadline, logged at most once a minute).
- **Added:** the annotation `authn.krateo.io/issued-at` on every credential Secret authn writes for a session, a
  step-up or a delegated token.
- **Chart:** the namespace, authn's Role and RoleBinding, a reader Role bound to nobody, and a
  ValidatingAdmissionPolicy that lets only authn's ServiceAccount write a Person (Kubernetes 1.30 or later).
- **Added:** `people.includeGroups` (default false): `status.issuedGroups`, the groups issued with the last session
  credential without authn's marks, at most 256 of 256 characters; as issued at the last sign-in, valid at most until
  `credentialUntil`. Off, an existing list is removed at the next write.
- **Reliable:** a failed write is retried in the process after about 5, 15 and 45 seconds with the newest state of
  that person, and the leader reconciles the objects from the session Secrets at start and every 5 minutes (writes
  only a difference, never touches `Blocked` or `validAfter`, deletes only a `Reserved` object whose reservation is
  gone). Every sign-in changes the object: `credentialUntil` is new.
- **Upgrade:** the `authn-crds` chart (a sixth CRD) first, then authn with `people.namespace`. The leader creates the
  objects of people who signed in before, within one pass.
- **Not here:** blocking, ending a person's credentials and the removal process come later.

## 2026-12-22 (unreleased) — `authn.audit.export.failed` counts only what is lost

When a collector takes a delivery of audit records and rejects some of them, the counter now adds the number
rejected, as the log line does. It added the whole delivery.

## 2026-12-22 (unreleased) — a failed OTLP export is a line of authn's log

A failed export of audit records, metrics or traces used to be the OpenTelemetry SDK's plain text on
stderr, and records dropped from a full queue left nothing. Now each is a JSON line of authn's own logger:
`OTLP export failed` (the signal, the endpoint's host and port, the error's class, the failures it stands
for, and for audit records the number lost), one line when it works again with how long it was down, and
`audit records dropped: the export queue was full` with the number. A signal that keeps failing is
at most one line a minute. No record's content, no error text and no credentials are in any line, and
a failing export never blocks or fails a sign-in. A collector that rejects some records of a batch (OTLP partial success) is a line with class `rejected` and the number rejected. The start-up line names each enabled signal's endpoint (`localhost:4318 (default)` when none is set).

## 2026-12-22 (unreleased) — the chart's conditional rules reach the generated CRD, and one start line for the group rules

`edge.clientAddress.enabled` needing peers (or `managedExternally`) and `serviceAccount.create: false`
needing a name are `if`/`then` in `values.schema.json`, which a CRD generated from the chart drops: the API
accepted a value the chart then refused. Both are now also stated as `x-kubernetes-validations`, which the
CRD keeps. An `anyOf` was tried first: over nested properties the converter degrades the whole block to
"preserve unknown fields", which checks less than before; `hack/chart-crd` showed it. authn also writes one
line at start, `group name rules`: the number of `groups.reserved` entries, whether `requireFullPath` is on,
the number of `secondFactor.requiredGroups` entries; never a name.

## 2026-12-22 (unreleased) — `OIDCConfig.spec.onlyAllowedGroups` issues only the admitted groups

A new optional boolean (default `false`). `true` gives the identity only those of the person's final
groups (after a RESTAction) that are in `spec.allowedGroups`, exact match, before every other check
(system groups, `groups.reserved`, `requireFullPath`, the second factor), so what isn't issued isn't
judged. Nothing admitted left: `403 GroupNotAllowed`. One function (`config.KeepAllowedGroups`) serves
`/oidc/login`, `/oidc/stepup` and `/delegate` with the provider's access token; the Secret's annotation, the
certificate's `O=`, the token, the answer and the audit record show the filtered list, authn's marks are
added after it, and the log carries only how many were left out. The CRD refuses `true` without an
`allowedGroups` entry (CEL), and the code refuses it with `OIDCConfigInvalid` for an object that bypassed the
schema. Not affected: `/delegate` with authn's own token, basic, LDAP, OAuth. Upgrade `authn-crds` first:
an older chart drops the field.

## 2026-12-22 (unreleased) — `krateo:principal:delegated` marks every delegated credential

Admission policies can select delegated credentials, as they select a person's by
`krateo:principal:human`. Every credential `POST /delegate` and `POST /delegate/token` issue now
carries the reserved group `krateo:principal:delegated` (`userinfo.DelegatedGroup`), once, in the
token's `groups` and in the certificate's `O=` alike (so the `authn.krateo.io/groups` annotation,
and the reader's group check, see the same list): whether the subject is authn's own token, an
identity provider's access token, a client-assertion caller's or a delegated token being
delegated again, and a namespace-scoped delegated identity (its one policy group, and the marker).

It is hard-coded and authn's: no identity source can assert it (every `userinfo` constructor
drops it, as it drops `krateo:principal:human`), `groups.reserved`, `groups.requireFullPath` and an
OIDCConfig's `allowedGroups` never count it, a delegation policy's `groupPrefix` may not overlap
it, and no sign-in, step-up, `/exchange`, pam or ServiceAccount login carries it. The delegated
credential's Secret is named by the person, the actor and the groups, so a credential
issued before this version stays under its own name, for its own tokens, and the first exchange
after the upgrade writes the new one beside it.

## 2026-12-22 (unreleased) — a second factor for the groups that need one (authn#255)

New chart value `secondFactor.requiredGroups` (default empty: nothing changes) and OIDCConfig `spec.secondFactor` (`claim`, default `amr`, and `methods`,
both CRD copies). A person in a listed group (or one below it) gets a credential only when the validated token's claim, read as a set, holds a value mapped
to `otp`, `security_key` or `external_second_factor`: `403 SecondFactorRequired` on an OIDC sign-in whose provider could prove it, `403
SignInMethodNotAllowed` on basic, LDAP, OAuth and an OIDCConfig without the block. `POST /oidc/stepup` also needs a proving value where the OIDCConfig has
the block, for everybody. `POST /delegate` with an identity provider's access token is checked; authn's own token is not. `GET /strategies` offers
`extensions.secondFactorAuthCodeURL` where both `spec.secondFactor` and `spec.stepUp` are set. Records carry `authentication.methods` from the mapping and the
reasons `insufficient_assurance` and `sign_in_method_not_allowed`. authn warns at start when the list is set and no OIDCConfig can prove a factor. Order on an
installation and what it does not do: [configuration](./configuration.md#turning-on-the-second-factor-authn255). audit v0.26.0.

## 2026-12-22 (unreleased) — a name held for one identity before its first sign-in (authn#261)

An operator who binds rights to a person who has never signed in had to write the person's session Secret by
hand, and a claim spaced differently from authn's refused the right person. Now `POST /usernames/reserve` and
`POST /usernames/release`, on the internal listener beside `/usernames/check`, do it, for a service whose
`ServiceAccount` mapping sets the new `spec.usernameReserve.allowed` (default absent: no). Reserve runs the one
name guard (reserved, not issuable, provisioned, held by another claim, a legacy Secret of somebody else, and a
name already bound by a RoleBinding or ClusterRoleBinding; no override for the last) and creates the shell,
create only: Opaque, no data, no labels, the username and claim annotations and `authn.krateo.io/reserved-at`,
which the first sign-in's write removes. The same identity again is `changed: false`; two callers racing are
decided by the Secret that appears first. Release deletes the shell only for the claimant it carries and only
while it was never used (the answers are a contract with the caller: docs/api.md), with the Secret's uid and resourceVersion as preconditions, and never a session.
A claim is now compared as the three strings it holds (`storage.SameClaim`: a JSON array of exactly three
strings, spacing and escaping free, order and anything else strict) by the guard, `Put`, `/usernames/check`
and `/delegate`; authn still writes its own compact form. A reservation is no sign-in: the identity backfill
skips it, the strip, the sweep and the renewal never scan it, and an exchange of the person's token is
`SubjectNotSignedIn` until they sign in. Audit: `authn.username.reserve` (create) and
`authn.username.release` (delete), with the nearest existing denial reasons (the library lacks
`username_reserve_not_allowed` and a release reason, listed in [behavior](./behavior.md#audit-records)). RBAC needed
no change (authn's Role already has `delete` on Secrets in its namespace). The CRD gains one optional field
(`spec.usernameReserve`, `allowed` required inside it), in both CRD copies.

## 2026-12-22 (unreleased) — `POST /usernames/check` says whether the claimant has signed in

A name reserved for an account carries its claim before it signs in, so `name_claimed` +
`claimedBy: you` no longer meant "has signed in". The answer now adds `signedIn` with `claimedBy: you`
(`true`: a session of the claimant's, a stripped one included; `false`: only a reservation, from the
endpoint or by hand), written even when false, and absent otherwise. With exact naming every name the
session may have is read. Nothing else in the answer or the audit record changes.

## 2026-12-22 (unreleased) — the audit records of reserved names follow audit v0.27.0

The records of `POST /usernames/reserve` and `/release` use the library's own actions and reasons
(`username_reserve_not_allowed`, `name_in_use` for a release after the first sign-in), name the
account the request was for (`krateo.audit.reserved_for.claim`: the requested account's, never the holder's)
and say `krateo.audit.no_change` when nothing was written (no status code, no uid).

## 2026-12-22 (unreleased) — refused sign-ins leave a record (authn#254)

A sign-in authn refuses now leaves an audit record, also when nobody is identified: no such account, a wrong password
(naming the account as stored, never as typed), more than one LDAP entry, a code or an ID token the provider side
refuses, a token that does not verify on the two exchanges; and, for a known caller, a disabled account and an
admission policy's refusal with the code it declared (`policy_refused`). Basic and LDAP records of a known caller
carry `authentication.methods` `[password]`. Repeated refusals are limited per process: the first five of a group in
a minute are written, the rest summarized in one record. What was typed is never written, and the answer does not
change; LDAP now makes equal work for known and unknown users. Details and the limits:
[behavior](./behavior.md#audit-records). audit v0.26.0.

## 2026-12-22 (unreleased) — group names the cluster binds for itself (authn#258)

A group name goes into the certificate and the token as it is, and a cluster grants whatever its bindings name:
an identity source that sends a name the cluster binds for itself would give its people those rights by
coincidence. `groups.reserved` (a list; an entry ending in `:` is a prefix, any other an exact name; empty by
default, the names come from whoever runs the cluster) refuses an identity carrying one, in every sign-in method,
on step-up and on `/delegate`, `403 GroupNameNotAllowed`, with a `denied` record (reason `reserved_group`). `kubeadm:` and the exact name `authn` (the group of authn's own identity, bound by the chart) are now reserved built in
for identity sources, beside `system:` and `krateo:`; this
breaks an installation that maps people to one on purpose (upgrade note in
[configuration](./configuration.md#upgrade-note-kubeadm-groups-from-an-identity-source-authn258)).
`groups.requireFullPath` (off by default) makes every group an identity source sends start with `/`, and an
LDAPConfig's `spec.groupPrefix` (`/ldap/`) gives LDAP groups the path they lack, before any check. One place decides
(`GroupNames.check`, beside the `system:` and `krateo:` checks); `groups.reserved` entries are compared verbatim with the group (no slash trimmed: Kubernetes
compares names exactly, so `/viewers` never matches a binding for `viewers`), the built-in `kubeadm:` trims one
slash as `system:` does, and the comparison is exact. A cause of its own, `GroupNameNotAllowed`, because `ReservedGroupNotAllowed` means a delegation policy's
prefix and the answer to an administrator differs: look at `groups`, not at `delegation`. The answer and the logs
name no group (the person's data); the audit record's groups already list them. An invalid entry stops authn at
start, naming its position only.

## 2026-12-22 (unreleased) — the client's address, only from a trusted edge (authn#252)

audit v0.24.0 adds `krateo.request.client_address`: the address of the client, set only when a trusted edge vouches for
it and left out otherwise. authn now writes it on the records of a received request, from a third listener: the **edge**
port (`edge.port`, `8092`, Service `<release>-edge`), always on, serving the public routes with the public CORS. Only
there, and only with `edge.clientAddress.enabled` (off by default), authn reads one header
(`edge.clientAddress.header`, default `X-Krateo-Client-Address`); the value counts only as exactly one bare IP address
(`audit.NormalizeClientAddress`), else the field is left out without an error. On the public and internal ports the
header is ignored. `X-Forwarded-For` never sets it and `krateo.request.source_ips` is unchanged. A NetworkPolicy admits
only `edge.networkPolicy.from` to the edge port (required with the switch on; empty fails the render;
`managedExternally` renders no rule, for a virtual cluster whose proxy is in the host cluster). Why a listener and not a
list of trusted addresses: proxy pods change address, so the list would be the whole pod network and any pod could forge
it. Upgrade order: authn first, then, in either order, the proxy's route to `<release>-edge:8092` (the proxy overwrites
the header and removes it when it has no address) and the switch; before that, records do not establish the client's
address, and a missing `client_address` means "not established". Dependencies: audit v0.20.0 to v0.24.0, plumbing
v1.145.0 to v1.146.4. CI proves on kind that the policy is enforced (`go/authn/hack/edge-proof`).

## 2026-12-22 (unreleased) — how long access lasts after a person is disabled, measured (authn#250)

A Keycloak e2e (`go/authn/hack/e2e/keycloak/leaver.sh`, its own job in `keycloak-e2e.yaml`) disables a person who is signed in, with
`AUTHN_KUBECONFIG_CRT_EXPIRES_IN=10m`, and measures: a new sign-in is refused at once; the kubeconfig and the token issued before
keep working and are refused at their recorded end (apiserver `401 Unauthorized`, `/exchange` `401 token_invalid`); a `kubectl exec`
and a `kubectl logs -f` opened before the end were still receiving new data 160 s after it, and a new `kubectl exec` was refused.
[certificate-renewal](./certificate-renewal.md) states the result. Tests, scripts and docs only: no change to the server or the chart.

## 2026-12-19 (unreleased) — the break-glass exchange's audit reasons and approver (authn#226)

audit v0.20.0 declares the Grant causes on the request writer, so `grant.exchange` denials stop falling back to
`invalid_request`: `grant_not_found`, `grant_expired`, `grant_revoked`, `grant_not_active`, `grant_not_approved`,
`requester_mismatch` and `credential_grant_mismatch` are each their own `krateo.audit.denial_reason`
(`step_up_required`, `stale_authentication` and `invalid_request` as before). The record carries the approver
(`krateo.audit.approver.user.name`, the Grant's `status.approvedBy`) on a success, and on a `grant_not_approved`
refusal only when the requester approved their own Grant. A verified requester's malformed request is now recorded
(denied, `invalid_request`, the endpoint's `url.path`, no object). The body keeps the cause. No behavior of the
endpoint itself changes.

## 2026-12-19 (unreleased) — the audience exchange, `POST /exchange` (authn#228)

A person's fresh step-up token is exchanged for a short token addressed to ONE configured audience: the same
username (byte for byte) and the same groups (unchanged, same order), `principal` `human`, the input's `auth_time`,
`aud` exactly the audience, never `act` and never `pam_grant`. Served only with `audienceExchange.audiences`; each
entry sets its `ttl` and `stepUpMaxAge` (default 5m, at most 15m). The input must carry no `aud` at all, so a
break-glass or already-exchanged token cannot be exchanged. `krateo-pam` is reserved: refused at startup in the
allow-list and per request (`audience_not_allowed`). Causes: `token_missing`, `token_invalid`, `invalid_request`,
`stepup_missing`, `audience_not_allowed`, `stepup_stale`, `exchange_failed`. Audit: one `token.exchange` record per
exchange of a verified requester, target `url.path`, no object. Added: values `audienceExchange.audiences`, env
`AUTHN_AUDIENCE_EXCHANGE_FILE`, flag `--audience-exchange-file`. Choices a reviewer should check: the audience is
checked after the step-up checks and before freshness (the age is the entry's own); the consumer's own maximum age
applies to `auth_time`, so a token issued 4 minutes after the step-up is usable about 1 minute at a 5-minute
consumer.

## 2026-12-19 (unreleased) — the break-glass exchange, `POST /pam/exchange`

authn serves the issuing side of break-glass (privileged access): a person holding a fresh step-up token
(`krateo:loa:2`, `auth_time` within `pam.stepUpMaxAge`) exchanges it for one approved Grant's credential. authn
re-checks the Grant from a live read, whatever its phase says (requester, revoked, expired, active, approved by
someone other than the requester), makes sure the Secret `pam-<grant>` holds a certificate for the Grant, and
answers a short token for audience `krateo-pam` (`sub` `krateo:pam:user:<username>`, `pam_grant`, no groups). Each
refusal is a distinct lowercase cause (`grant_not_found`, `grant_not_active`, `grant_expired`, `grant_revoked`,
`requester_mismatch`, `grant_not_approved`, `stepup_missing`, `stepup_stale`, `credential_grant_mismatch`) with a
log line and an audit record, never a bare 500. The Secret is created and never updated: a repeat exchange reuses
it only when its `grant-uid` annotation is the live Grant's UID. Off unless `pam.credentialsNamespace` is set; the
chart then grants `get` on Grants and `get`/`create` on Secrets in that namespace only. Added: values
`pam.credentialsNamespace`, `pam.certSubjectPrefix`, `pam.certGroupPrefix`, `pam.stepUpMaxAge`, `pam.tokenTTL`.
Choices a reviewer should check: the Secret's annotations are read before the create, so a
repeat exchange issues no certificate; the certificate is requested 30s short of the Grant's expiry and a Grant with
under 10m30s left is `grant_expired`; no `delete` verb is granted, since nothing is deleted; audit has no denial
reason or approver field for these causes yet (see [behavior](./behavior.md#the-break-glass-exchange-pamexchange)).

## 2026-12-18 (unreleased) — the step-up token carries `auth_time`; plumbing v1.145.0

A step-up token now carries the OIDC `auth_time` claim, taken from the verified ID token's `auth_time` (never
`iat` or the request time), so a consumer can tell how recently the person authenticated at the identity provider.
Session tokens and every other issuer carry none. A step-up whose ID token has no `auth_time` was already refused
(`403 StaleAuthentication`); an `auth_time` more than 5 seconds ahead of authn's clock is now refused the same way
before any credential is issued, because plumbing v1.145.0's `CreateToken` refuses an `auth_time` more than its 5s
leeway after the token's `iat`; should that refusal ever reach `Success`, it answers `500 IssuanceFailed` with a
body and the route logs it. Bumps plumbing v1.144.0 to v1.145.0. Tests: the route (present and absent, skew
accepted and refused, a login token without it), `Success` (signed as given, refused ahead), each with its removal
control.

## 2026-12-18 (unreleased) — plumbing v1.144.0; no credential for a token with no life left (#215)

plumbing v1.143.0/v1.144.0 tightened `jwtutil`: validation requires `exp` and accepts RS256 only, and `CreateToken`
refuses a duration that is not positive. Nothing changes on the wire for authn: every token it issues is RS256 and
carries `exp`, so every token it validates already does. Tests that minted an expired token with `CreateToken(-d)`
now sign it directly with an `exp` in the past.

The #215 guard: a subject token accepted within the 5 s validation leeway but already past `exp` gives a delegated
ttl of zero or less. `POST /delegate` now refuses it (401 `SubjectTokenInvalid`, audited as denied
`subject_token_expired`) before any credential is issued; the subject checks already refused it first, so this holds
the invariant where the duration is derived. After issuing, a signer that granted a credential no life left (ttl of
zero or less once clamped to `NotAfter`) is `IssuanceFailed` (500, audited as a failure; the credential was issued
and its write is recorded) in `delegate.go` and `scoped.go`, and `encode.Success` fails `IssuanceFailed` for an
expired certificate by its own check, not by `CreateToken`'s error. Nothing calls `CreateToken` with a non-positive
duration.

## 2026-12-17 (unreleased) — full-path OIDC groups are covered end to end (#208)

A Keycloak groups mapper with full path on sends `/admins` and `/team/dev`. authn needed no change (the claim is
passed through, `allowedGroups` is an exact match), but nothing proved it. Now: unit tests on the login route
(groups verbatim in the token and the certificate; `["/admins"]` admits and `["admins"]` refuses, and the reverse),
a kind suite with the real route, generator, CSR signing and RBAC (`internal/routes/auth/oidc/integration`,
workflow `oidc-groups-integration`), and a Keycloak scenario (`hack/e2e/keycloak/fullpath.sh`; `realm.sh` takes
`FULL_PATH` and nested groups; a `keycloak-e2e` workflow runs the Keycloak scripts on kind when they change). The
reserved-prefix guards (`krateo:` for identity sources, `system:`, every reserved delegation prefix, `krateo:pam:`
built in) now match a group with one leading slash trimmed, so `/krateo:pam:x`, `/krateo:services` and
`/system:masters` are refused as their bare forms are: a migration that rewrites every binding naming a group to
its `/...` form and also catches a binding to a platform group would otherwise let an IdP group of that name
match it with no guard in the way. A nested path (`/team/krateo:x`) is untouched. Documented in the gotchas, with
a unit case per guard, a kind case and a Keycloak scenario, each with a full-path control. The startup check
of ServiceAccount mappings trims the slash too, so a mapping holding `/krateo:pam:x` is reported.

## 2026-12-17 (unreleased) — reserved prefixes are checked against ServiceAccount mappings at start

A reserved prefix only has to look like `krateo:<dns-label>:`, so it can name a platform family
(`krateo:cdc:`, `krateo:services:`) whose groups mapped identities already hold; they would then be refused at
every login. authn now lists the ServiceAccount mappings at start and logs an Error for each mapping whose group falls
under a built-in or configured reserved prefix, or its name (the username) under a reserved username prefix,
naming both, and starts anyway (mappings are cluster data: one bad object must not crash-loop every pod; the
login-time refusal already stops it, unlike OAuth clients, which installer controls). Mappings are otherwise read per login, so only those that exist at
start are checked; a failed list is a warning and skips the check. Tests run the real binary against a fake
apiserver (Error lines, still serving /health), so losing the call in `main` fails them.

## 2026-12-17 (unreleased) — namespace-scoped delegation: review follow-ups (#211)

A delegation `groupPrefix` (and every `delegation.reservedPrefixes` entry) must now have the form
`krateo:<name>:`, `<name>` a lowercase DNS-1123 label, checked at start and by the chart schema: a prefix such as
`cluster-` with the namespace `admins` made `cluster-admins`, an existing group's name. Upgrade note: a prefix
of another shape now stops authn at start with a message naming the rule. The chart schema also refuses a policy
`ttl` of zero (authn already refused it at start). A test now fails if main's wiring of the reserved prefixes
into the login generator is lost. Docs say what authn doesn't enforce: namespace scoping depends on RoleBindings
(a ClusterRoleBinding or another namespace's RoleBinding naming the group widens it), the credential outlives a
short-ttl token and a policy edit shortens no live certificate, the rate limit is per pod and per route, a
re-created namespace inherits live tokens for at most their ttl, and `TTLExceedsPolicy` versus
`NamespaceNotAllowed` tells a policy's caller whether a namespace matches a pattern. Before rolling a release with
namespace-scoped delegation, count identities already holding `krateo:pam:` on each cluster: it is now refused
everywhere. The audit reasons (denial reason finer than `invalid_request`) still await the audit schema.

## 2026-12-17 (unreleased) — namespace-scoped delegation, with a reserved group prefix

A trusted caller (a ServiceAccount mapping, such as a controller) can ask `POST /delegate` for the
identity of one namespace: `policy` and `namespace` instead of a subject token. authn answers a
short-lived token whose username is `krateo:delegated:<policy>:<namespace>`, whose only group is
`<groupPrefix><namespace>`, and whose `act` is the caller; its client certificate is minted as for any
delegated token. Only a request that sends `policy` is scoped; an ordinary exchange that also sends a
`ttl` or `namespace` is unchanged. Policies are declared in the chart (`delegation.policies`, empty by
default: nothing changes); callers match by mapping name only, and each policy has a required `audience`
that becomes the token's `aud` (the consuming hop must check it). Refusals are 403 (`PolicyNotAllowed`,
`NamespaceNotAllowed`, `TTLExceedsPolicy`) or 429 (`RateLimited`, per caller, `delegation.rateLimit`);
a namespace a policy doesn't allow and one that doesn't exist get the same answer, so a caller can't probe
which exist. Every grant and refusal is audited. Group prefixes are reserved in the sticky
`delegation.reservedPrefixes` (every policy's `groupPrefix` must be in it; removing a policy never
un-reserves it): the generator, which every path issues through, refuses any identity with a group
under one (`ReservedGroupNotAllowed`), so only this endpoint can mint one. A namespace pattern must compile
on its own, so a stray `)` can't widen the allowlist. `krateo:pam:` is reserved now, as a group prefix and a
username prefix, on every path and with no configuration (a built-in, next to `krateo:delegated:`), so the
exchange that will grant it finds it unclaimed; an OAuth client under any reserved username or group prefix
refuses start. Upgrade note: if an existing login already carries a group you now
choose as a prefix, that login is refused: pick an unused prefix.

## 2026-12-17 (unreleased) — `POST /token` review findings fixed (#210)

The post-merge review of `POST /token` found six defects and some nits; none was released.
(1) A client assertion is accepted only with `aud` = `<publicURL>/token`: the constant issuer
`krateo.io` was also accepted, so an assertion replayed across installations. (2) Every way client
authentication fails is now one 401 `invalid_client` (a missing or unreadable Secret was a 500, an
unknown client cost no Secret read); an unknown client reads the basic decoy Secret; and each request
is counted against its `client_id` before anything is read or minted, with the delegation token bucket
(429 `temporarily_unavailable`). (3) A client's claim has the issuer `krateo:oauth-client`, which no
namespace name can be, so it can't equal a ServiceAccount's. (4) `system:` groups are refused when the
clients file loads, so the pod fails at start; `krateo:` platform groups stay allowed. (5) The audit
record of an issuance is under test. (6) The discovery document is now RFC 8414 metadata at
`/.well-known/oauth-authorization-server`; `/.well-known/openid-configuration` is gone, since authn
issues no ID token. Also: the token error for a refused credential is `unauthorized_client`
(`access_denied` is not a token-endpoint error), `publicURL` must be https, a log line has one `error`
key, and a client's `<username>-clientconfig` stays after the client is removed (documented).
Upgrade note: a client recorded under the old claim issuer (`oauth-client`) would be refused its name;
the route was never released, so none exists.

## 2026-12-17 (unreleased) — `POST /token`, discovery and an OpenAPI document for non-browser clients

A script or CI job outside the cluster can now get a platform token the standard OAuth 2.0 way
and find the endpoints the standard way. New routes: `POST /token` (RFC 6749 section 4.4, client
credentials; `client_secret_basic`, `client_secret_post` and `private_key_jwt`, the last through
the assertion verification `/delegate/token` uses, now shared as `delegate.VerifyAssertion`),
`GET /.well-known/oauth-authorization-server` (RFC 8414: issuer the public URL, `jwks_uri`, the token endpoint when
clients are declared, the browser login routes in `x-krateo-login-endpoints`) and `GET /openapi.json`
(OpenAPI 3.1 for every public route; a test fails when the route table and the document differ).

Clients are declared in the chart (`oauthClients.clients`, off by default) like a ServiceAccount
mapping declares an identity: `clientId`, `username`, `groups`, `principal`, `maxTokenTTL`, and the
location of the client's credential as a Secret reference (`secretRef`: the SHA-256 digest of the
secret, never the secret; `certificateRef`: the assertion key's certificate). The chart grants authn
`get` on exactly those Secrets. A token is issued like a ServiceAccount login's: the identity's
`<username>-clientconfig` is minted and the JWT is signed with the same key, `kid` and claims, so
snowplow accepts it unchanged. `publicURL` sets the base of the discovery document's endpoints.
There is no rate limit: authn has no such mechanism, and the gateway in front is the place for one.
Upgrade note: nothing changes with no client declared, except that the three routes exist.

## 2026-12-12 — `krateo:principal:human` marks every person's sign-in credential

Cluster admission policies gate dangerous actions behind step-up (`krateo:loa:2`) and need
a positive way to tell a person's credential from a service's. authn now adds the reserved
group `krateo:principal:human` (`userinfo.HumanGroup`) to every credential issued for a
person's interactive sign-in: the session credential of the basic, ldap, oauth and oidc
strategies (the certificate's `O=` and the JWT's `groups`, identical, and so the
`authn.krateo.io/groups` annotation) and the step-up credential (`<user>-clientconfig-stepup`,
which carries both the marker and `krateo:loa:2`). A policy matches it with
`request.userInfo.groups.exists(g, g == 'krateo:principal:human')`.

Because the match is positive, the marker is unforgeable and never on a service. It is
hard-coded, not configurable, and authn-only for every strategy: every `userinfo`
constructor drops it, as it drops `krateo:loa:`, from an IdP claim, an LDAP group, a
RESTAction's answer, a basic User's `spec.groups`, a ServiceAccount mapping's
`spec.groups` and the groups of a delegated request's subject token; only
`userinfo.NewHumanUser` and `NewStepUpUser`, called by the four person strategies, add it.
A serviceaccount login never carries it. `/delegate` strips it, with `krateo:loa:`, from a
person's token: a delegated token and its delegated credential carry neither, and the
delegation of an ordinary person works as before. The generator refuses loudly a
serviceaccount, self or delegated identity that still carries it.

**Upgrade note:** credentials issued before this version lack the marker until the person
signs in again, so a policy matching the marker does not gate them until they expire.

## 2026-12-11 — `basic.listed` hides the basic form, and `graphics.displayNameKey`

The project owner decided: a tenant child with parent SSO shows only the SSO button on its
login page. Children keep a break-glass basic `admin` User, so `GET /strategies` listing
`basic` whenever a `User` exists put a form on the page nobody should use. New chart value
`basic.listed` (boolean, default `true`, rendered as `AUTHN_BASIC_LISTED`): `false` leaves
`basic` out of `/strategies` even when Users exist. `/basic/login` is unchanged. Not a
security control, like OIDCConfig `spec.listed: false`. The ConfigMap key is new, so
upgrading rolls the pod once.

Also: `graphics.displayNameKey` (optional string) on OIDCConfig, LDAPConfig and OAuthConfig,
a key the portal resolves from its message catalog so the button text can be localized;
`displayName` stays the literal fallback and authn doesn't interpret the key. `/strategies`
passes it through unchanged, only when set.

## 2026-12-10 — A person's expired credential is stripped, never deleted

Diego decided: once a person's session Secret holds an expired certificate, authn removes
the credential from it and keeps the Secret. The Secret is where the name claim lives;
deleting it releases the claim, and the person's next sign-in becomes a first claim that
the name guard refuses as `name_bound`, because their tenant RoleBindings name them. New
opt-in `expiredCredentials.strip` (`AUTHN_STRIP_EXPIRED_CREDENTIALS`, **off by default**):
the leader's pass (`internal/credentialstrip`, every 5 minutes, 5 minutes of grace) removes
the certificate, the key and any other credential data from a basic, ldap, oauth or oidc
`<user>-clientconfig` that carries a claim (and, with exact names, the username
annotation), conditionally on the resourceVersion it read, and keeps annotations, labels and
owners. It adds `authn.krateo.io/credential-stripped-at` (RFC3339 UTC), so a consumer can
tell an intentional strip from format drift; the next sign-in removes it. A Secret that
stays kept or refused warns once per process, not every pass. Every write is an `authn.credential.stripped` audit record; the log carries one
summary line per pass and `secret.uid`-only warn lines. The name guard, `/usernames/check`
and the login's update path already decide from the claim, so a stripped Secret still admits
its own identity and refuses another's; the startup backfill counts it `stripped`, not
`skipped`. See [behavior](./behavior.md#expired-credentials-are-stripped-never-deleted).

## 2026-12-10 — A policy's refusal of the credential is `403 CredentialRefused`, with its declared code

When a cluster admission policy refused authn's write of a person's session Secret or
step-up Secret (Kyverno answered `400`, a ValidatingAdmissionPolicy usually `403` or
`422`), authn answered `500 IssuanceFailed` ("retry later"), which was wrong: retrying
never helps. An apiserver answer of `400`, `403` or `422` to the Secret's create or update
is now `403` with cause `CredentialRefused`, for every strategy, `/oidc/stepup` and
`/delegate`, classified once in `internal/helpers/kube/config/policy.go`. A policy author
declares a user-facing meaning by putting `[krateo:<code>]` (a DNS label) in the policy's
message: the first well-formed marker is answered as `details.causes[0].policyCode` and logged
as `policyCode` (not `field`, which in a Kubernetes `StatusCause` is a path to an invalid field). No other text of the policy's, and no identity, reaches the response, the
logs or the audit. An RBAC gap in authn's own permissions lands here too; the log keeps the
apiserver's class to tell them apart. The audit record stays `failure` with the apiserver's
status code: the audit module has no fitting denial reason.

## 2026-12-10 — `/strategies` exposes `endSessionURL` and `clientID` for RP-initiated logout

authn exchanges the authorization code server-side, so the browser never holds an
`id_token` and the portal could not log an OIDC user out at the provider. Each listed OIDC
entry now has `extensions.clientID` and, when known, `extensions.endSessionURL`: the new
optional `spec.endSessionURL` (explicit wins), else the discovery document's
`end_session_endpoint`, else the key is omitted. The portal builds the logout request with
`client_id` and its own `post_logout_redirect_uri`. A new optional string field, no default,
no validation (as `tokenURL`), for the installer's release notice. authn JWTs are not
revoked by a logout.

## 2026-12-09 — OIDCConfig `spec.stepUp.sendMaxAge`: leave `max_age` out of the step-up request

`spec.stepUp.maxAge` did two things: it was sent to the IdP as `max_age` (and advertised as
`stepUpMaxAge`), forcing a full re-authentication when the last sign-in was older, and it
bounded the ID token's `auth_time` in `checkStepUp`. A realm whose step-up flow asks only
for the OTP was still made to ask for the password. `sendMaxAge` (boolean, default `true`,
`*bool` in Go, nil reads as true) set to `false` leaves `max_age` out of
`stepUpAuthCodeURL` and omits `stepUpMaxAge` from `/strategies`. The check is unchanged:
`auth_time` is still compared with `maxAge` and a missing one is still refused
`StaleAuthentication`, and `maxAge` must still be positive. With `false` the IdP must
refresh `auth_time` on the step-up, or a step-up older than `maxAge` after sign-in is
refused. A new optional field with a default in the CRD, for the installer's release notice.

## 2026-12-08 — OIDCConfig `spec.listed`: serve a config without advertising it (#186)

`GET /strategies` listed every OIDCConfig, so a config for a test client, a service or
step-up only showed up as a sign-in button, and the only way to hide it was to delete it.
`spec.listed` (boolean, default `true`, `*bool` in Go, nil reads as true) set to `false`
leaves the config out of `/strategies`, its step-up advertisement included. `/oidc/login`
and `/oidc/stepup` are unchanged: they resolve a config by name and never read the field,
so `allowedGroups`, `stepUp`, the RESTAction and the audit record still apply. Not a
security control: an unlisted config is not advertised, nothing more. OIDCConfig only;
LDAPConfig and OAuthConfig can follow on request. A new optional field with a default in
the CRD, for the installer's release notice.

## 2026-12-05 — the retracted-versions check refuses `use` == a retracted version and duplicates

`TestRetractedVersionsValidator` accepted an entry whose `use` was a version it retracts (or one
another entry retracts for the same chart), blank or null `versions` elements, and the same
(chart, version) twice. It also took chart names from the directory, and accepted any string as a
version. Now `use` may not be a retracted version, every version and `use` must be a bare `X.Y.Z`
tag, duplicates are refused, "both `version` and `versions`" and "neither" are separate messages,
and `publishedCharts` reads `name:` from each `helm/*/Chart.yaml`. An unquoted `version: 0.1` is
decoded to the string "0.1" by sigs.k8s.io/yaml (no decode error), so the shape rule refuses it
with a quoted-string hint (a value that is not a number or bool, such as `v0.1.0`, gets a plain tag-format message). Mutation controls prove each rule is tested. The file format and
`retracted: []` are unchanged. A retraction withdraws the version, not the change; whether later
versions carry it is for the entry's author to check, no code can.

## 2026-12-01 — authn publishes an empty `retracted-versions.yaml`

installer's CI refuses to pin a version its publisher has retracted, reading
`retracted-versions.yaml` at each publisher repo's root. authn published none, so the gate could
not tell "retracted nothing" from "no information". The root now carries `retracted: []` (charts
`authn` and `authn-crds`); `TestRetractedVersionsFile` keeps it parseable and holds any future
entry to the gate's shape. installer must add authn to its `.github/retraction-sources.yaml`.

## 2026-11-30 — the Service renders `annotations:` only when it has content

`helm/authn/templates/service.yaml` rendered `annotations:` unconditionally, so the default
`service.annotations: {}` produced `metadata.annotations: null`. A null map in the desired
manifest makes Helm's three-way patch delete the live annotations; a cloud provider writes its
own back (GKE: `cloud.google.com/neg`, `networking.gke.io/target-pool`), and under a controller
that reconciles the release that is an endless upgrade loop (+62 revisions in 31 minutes on a
GKE rehearsal). The key now sits inside the `with`, like `ingress.yaml` and `serviceaccount.yaml`;
no other template renders an empty metadata key. Guarded by
`TestChartServiceAnnotationsKeyOnlyWithContent`.

## 2026-11-30 — every OIDC login needs the PKCE verifier

Diego decided that `/oidc/login` and `/oidc/stepup` require `X-Code-Verifier` on every
login, whether or not the OIDCConfig has a `clientSecret`. Until now only a public client
had to send it; a confidential client's verifier was forwarded when present and a login
without one was accepted. The verifier binds each authorization code to the client that
started the sign-in. A missing or empty verifier is now refused `400` `MissingCodeVerifier`
before the IdP is called; a confidential client still sends its `client_secret`.
**Behaviour change:** a client that calls `/oidc/login` without a verifier for a confidential
OIDCConfig is now refused. That includes a portal served over plain HTTP, which can't run
WebCrypto and so sends no PKCE; the frontend always sends an S256 challenge for OIDC on
HTTPS. `/oauth/login` is unchanged.

## 2026-11-28 — a gateway that fronts several targets

Diego chose, for the Agentiko bridge and `krateo-agent-gateway`: the bridge exchanges the
person's token for one addressed to the gateway (`krateo-agent-gateway.krateo-system`), which
exchanges it per target at `/delegate/token` for the target's own name. The gateway's mapping
takes `subjectAudiences` of its own name and `maxDepth: 2`. Documented in
[agent-delegation §4.3](./design/agent-delegation.md); docs only.

## 2026-11-28 — a subject token for another audience is `audience_mismatch`

`/delegate` recorded a subject token that verified but is for another service
(`SubjectAudienceNotAllowed`) as `subject_token_invalid`, as audit had no reason of its own.
audit v0.17.0 adds `audience_mismatch` (snowplow#1596); the record now says it. Records only:
the answer, its cause and status are unchanged.

## 2026-11-28 — an audience is the target's `<service>.<namespace>`

Agreed with agentiko for agentgateway: every audience is the target's in-cluster Service name and namespace, one per target and never shared, with no https URIs; each recipient reads its own name from configuration. snowplow (`snowplow.krateo-system`) is the first recipient.

## 2026-11-24 — a token for one recipient, exchanged by the gateway

A tool server that acts for a person should hold a token only it accepts. Diego chose the
gateway's own RFC 8693 exchange over a service of ours. agentgateway can't send its
ServiceAccount token, so `POST /delegate/token`, on the internal listener over TLS, takes a
client assertion (RFC 7523) signed with the key a mapping registers
(`spec.clientAssertion`). `spec.delegation.audienceRequired` and `subjectAudiences` keep a
limited token from being widened. **A tightening:** an authn token with an `aud` was
exchanged by anyone allowed to delegate, and now only by a service it is for.

Proven before it was built, on disposable clusters with agentgateway v1.5.0 and v1.7.0. That
found the delegated credential's own flaw: one per person and actor meant that two sign-ins
with different groups replaced each other's, and the token the gateway still cached was
refused. It is now one per person, actor and set of groups (plumbing v1.109.0). Design:
[agent-delegation](./design/agent-delegation.md) §4.3.

## 2026-11-22 — the chart's values schema says that `serviceAccount.create: false` needs a name

authn 0.53.0 (#164) binds authn's RBAC to the ServiceAccount the pod runs as. Since then the chart
refuses `serviceAccount.create: false` without `serviceAccount.name` rather than binding the
namespace's `default` ServiceAccount. That was a template `fail` and a values comment, so a reader
of the values schema (installer's `componentValues.authn`) couldn't see the rule. installer found it
diffing 0.52.0 → 0.55.0. The schema now states it (`if create is false then name is required,
non-empty`). helm refuses at validation, and the template `fail` still guards a render that skips the
schema. Clusters that set no `serviceAccount` override (a test installation among them) are unaffected.

## 2026-11-21 — each delegated token is issued with its own credential

A delegated token's apiserver calls went through the person's `<user>-clientconfig`. Its
certificate carried the groups of the last portal sign-in, not the token's, and lived 24h,
renewed only by a sign-in. So snowplow's check of the token and the apiserver's check of
the certificate could disagree, and an agent's calls failed a day after the person's last
visit (agentiko's personal-agent events).

Diego decided (authn#167) that `/delegate` mints, with each token, a certificate for
exactly its username and groups, in one Secret per person and actor. plumbing v1.103.0 is
the shared contract: `endpoints.DelegatedSecretName` and `CheckDelegatedCredential`,
which snowplow serves it by (snowplow#1560). The token never outlives its credential. The
Secret carries no tenant labels, since an exchange isn't a sign-in, and the sweep deletes
it once expired.

An authn token's exchange now needs the person's session Secret, whose strategy and claim
the credential records: none is `403 SubjectNotSignedIn`.

## 2026-11-21 — `/delegate` exchanges only a person's token

An identity provider's access token from a service account (client credentials) verified
like a user's, and an audience scope later attached to a confidential client would have let
one through, refused only because no portal sign-in had claimed its name (authn#165). The
exchange now requires the token's user session, `sid`, and refuses one without it as `403
SubjectNotAPerson` (audit reason `subject_not_a_person`, audit v0.16.0). The marker was
chosen from claim names measured on Keycloak 26.6.3 by keycloak-provider-kog: `sid` is on
authorization-code, refreshed, offline and refreshed-offline user tokens alike and absent
from client credentials; a `service-account-` username is not a marker (Keycloak creates a
real user by that name), nor is `client_id` (RFC 9068 §2.2 puts it on every access token).

## 2026-11-14 — LDAP verifies the server's certificate

`spec.tls`'s StartTLS used `InsecureSkipVerify`, so an LDAP bind, which carries the user's
password, went to whatever server answered (#160). StartTLS and `ldaps://` now verify the
certificate for the host in `spec.dialURL`, against the system roots or a new optional
`spec.tlsCA` (a Secret key with the server's CA). Diego's decision: verify by default, no
option to skip. **Upgrade note:** an LDAPConfig whose server uses a private CA, or a
certificate for another host, fails sign-in (`500 LDAPUnavailable`) until `spec.tlsCA` is
set or the dialURL matches the certificate. Neither a demo nor a test installation had an LDAPConfig when it
shipped.

## 2026-11-14 — a refused ServiceAccount sign-in says whose it was too

The `identity.claim` of 0.48.0 covered sign-ins that reached issuance. A ServiceAccount login
the TokenReview verified but authn refused or failed at the mapping lookup (authn#132's
records: no mapping, ambiguous, a failed lookup) was a verified sign-in without it, which
audit v0.15.0's conditional level requires. Found while giving input on audit#45, which makes
that condition machine-checkable. Those records now carry the ServiceAccount's claim, the one
its successful login records (one `subjectOf` rule for both); `/delegate` and
`/usernames/check` records still never carry the key, and a verified non-ServiceAccount token
has none.

## 2026-11-14 — TLS on the internal listener

`internal.tls.issuerRef` (#145, Diego's decisions: the installer's CA ClusterIssuer, and a
trust-manager Bundle for callers) makes authn serve `POST /usernames/check` over TLS only, with
a cert-manager certificate for `<release>-internal.<namespace>.svc`. In-cluster callers' projected
ServiceAccount tokens no longer cross the pod network in the clear. Rotation needs no restart:
the next handshake after the kubelet swaps the files loads the new pair, and a pair read mid-swap
keeps the previous one in service. Off by default; neither a demo nor a test installation had a caller of the
listener when it shipped (0 mappings with `usernameCheck.allowed`).

## 2026-11-14 — a sign-in record says whose sign-in it was

Every login (basic, LDAP, OAuth, OIDC, ServiceAccount) and OIDC step-up record now carries
the verified identity's claim, `krateo.audit.identity.claim` (audit v0.15.0, audit#37), on
success, refusal and failure alike: the `storage.EncodeClaim` value the name guard compares.
A refusal that names no Secret (a rewritten name, no username) still says whose it was, and
one `identity.claim` query joins an identity's sign-ins across usernames. It comes from the
generator (`config.Issued.Claim`), the same rule the guard uses, never from request input.
No other record carries it: snowplow's ruling as audit schema lead excludes `/usernames/check`
and `/delegate`.

## 2026-11-13 — /delegate exchanges a Keycloak access token (IDE sign-in to Agentiko)

IDEs (Claude Code, Cursor) sign in to Agentiko over MCP with Keycloak as the OAuth
authorization server; authn exchanges the IDE's access token for its own token at
`/delegate` ([#155](https://github.com/krateo-platformops/authn/issues/155); Diego's decisions
there). The bridge's ServiceAccount mapping lists the OIDCConfigs it may exchange from
(`spec.delegation.subjectTokens`) and the audiences it may ask for (`spec.delegation.audiences`).
authn verifies the token against the provider's JWKS, maps the person as `/oidc/login` does,
and issues only if their username already carries exactly their claim from a portal sign-in
(`403 SubjectNotSignedIn` otherwise). The token is the person's, `act` the bridge, `aud` the
requested audience, at most 15 minutes and never past the access token. audit v0.15.0 records
the new reasons (`subject_not_signed_in`, `audience_not_allowed`) and the audience; plumbing
v1.69.0 gives the token its `aud`. A new kind-based suite proves the CRD's audience rule
accepts exactly what audit records. The security review then tightened it: only an access
token (`typ: at+jwt` or Keycloak's `typ: Bearer`, never an ID or refresh token) with an `iat`;
a `kid` the provider no longer publishes is the token's fault (`401`, plumbing v1.70.0's
`jwtutil.NotPublished`), not authn's; an OIDCConfig with `restActionRef` is refused, so an
exchange never maps a person differently from their sign-in; one unresolvable source no longer
fails exchanges another source verifies; discovery is cached and capped at 1 MiB; and no
answer names the provider's addresses, a `kid` or the OIDCConfig. A second review closed the
rest: a `kid` missing from a key set read after the request arrived is `401` whatever the
token's unsigned `iat` claims (plumbing v1.71.0's `jwtutil.NotPublishedSince`), so only a
truly undecidable key, or a provider whose keys can't be fetched, is `503
SubjectKeyUnavailable` (Diego's decision); a token needs a `kid` and RS256, the only keys
plumbing loads; and discovery has its own 10-second timeout and one shared fetch. The 503
carries `Retry-After`, the key source's `NextRefresh`, which the bridge follows. A third
review found plumbing stamping a key set when its fetch completed, which could refuse a
genuine token received mid-fetch; v1.72.0 stamps the fetch's start. The first listed
OIDCConfig whose issuer matches is used and later ones aren't resolved, so a stalled
provider listed after it never delays an exchange. The bridge's contract run (19 of 19 cases)
found one inconsistency, now fixed: with Keycloak down and discovery not yet cached,
`/delegate` answered `500`, but with discovery cached it answered `503`. An unreachable
provider is now `503 SubjectKeyUnavailable` with `Retry-After` either way; only a
misconfigured OIDCConfig is `500`.

## 2026-11-13 — a refusal names only the username's own Secret

A sign-in refused after verification wrote a `denied` record naming the Secret it would have
written, derived by a rewrite (lowercase, `[-a-z0-9]` only, at most 63). So a refused
`Alice@Example` or `alice:example` named `aliceexample-clientconfig`, which may be a real
user's Secret, and an `object_ref` query for that user showed refusals of names that were
never theirs. A refusal (login or step-up) now names the derived Secret only when the rewrite
leaves the username unchanged (`storage.OwnsDerivedName`, the derivation's own transform, also
used by `/usernames/check`); otherwise it names the Secret resource without a name, as
`name_missing` does. Well-formed names, reserved ones included, are named as before; a
success names the Secret it wrote. Snowplow's rule as audit schema lead ([#138](https://github.com/krateo-platformops/authn/issues/138)).

## 2026-11-12 — /usernames/check says whose claim, and the internal port is fenced

identity-lifecycle marked an access request onboarded when `/usernames/check` answered
`name_claimed`, but anyone who took the name first would have counted. The request may now
name the identity it expects (`claimant`: strategy, issuer, subject), and a claimed name's
answer says `claimedBy: you` or `another`. No answer names who holds a name (Diego chose this
over returning the claimant). The chart also adds a NetworkPolicy, on by default, admitting
the internal port only from identity-lifecycle's controller and leaving the public port open;
TLS on that listener is a follow-up (#145). A new `chart-tests` workflow runs the chart's Go tests
with helm required.

## 2026-11-12 — exact session-Secret names, behind a flag

A session Secret was named after its username through a rewrite (lowercase, only
`[-a-z0-9]`, at most 63), so `john.doe` and `johndoe` shared `johndoe-clientconfig`, and a
tenant generated from it was bound to the wrong name. Behind a new chart value,
`exactUsernames.enabled` (`AUTHN_EXACT_USERNAMES`, **off by default**), authn now names it
`<username>-clientconfig` exactly ([#140](https://github.com/krateo-platformops/authn/issues/140)),
and stamps every Secret it writes with `authn.krateo.io/username` and the labels
`authn.krateo.io/principal` and `authn.krateo.io/username-label` (`Bounded(u, 56)`), which
acmp's tenant policy selects and names tenants by ([#144](https://github.com/krateo-platformops/authn/issues/144)).
Readers try the exact name, then the legacy one, and use a Secret only when it is the
username's own (plumbing v1.61.0's `endpoints.OwnsSecret`): `johndoe`'s Secret never admits,
refuses or serves `john.doe`. A user's own legacy Secret keeps their claim, which their next
sign-in carries to the exact Secret; the legacy Secret is never written or deleted (Kyverno's
`synchronize: true` would delete the tenant). An LDAP, OAuth or OIDC name that can't be exact
is refused (`name_not_issued`, audit v0.10.0). A startup backfill stamps the keys where absent,
from the certificate's CN, and leaves a differing value as found: one log line (kind, key and
uid only) and one audit record per key (audit v0.14.0's `kept_existing_value`, the key in
`krateo.audit.authorization_key`, never a value). Off, nothing changes. installer turns it on per cluster once
snowplow's exact-then-legacy reader is rolled there and the Kyverno tenant handover is done.

## 2026-11-12 — a Secret from before claims is adopted only by the name its certificate names

A session Secret's name is the username through a rewrite that drops dots and case, so
`john.doe`'s Secret is `johndoe-clientconfig`. A Secret written before claims (0.41.0)
carries no claim, and the strategy that wrote it adopted it at its next login, so a basic
User `johndoe` would have adopted, and overwritten, `john.doe`'s pre-claim Secret. On a test installation,
6 of 14 unclaimed Secrets hold a certificate issued to a dotted name. Adoption, and the
write's re-check, now require the certificate to have been issued to the signing-in
username (plumbing v1.61.0's `endpoints.OwnsSecret`); otherwise `403 UsernameUnavailable`,
`name_held_legacy`. On that installation each of those 6 certificates names an existing basic User
exactly, so their real owners still adopt them; only an aliasing name is refused. A
pre-claim Secret with no readable certificate (a synthetic fixture such as a tenant's)
is adopted by no one: an administrator writes the needed identity's claim onto it, never
deletes it. Found by snowplow reading authn#147.

## 2026-11-12 — a RESTAction that identifies no one is its own cause

`RESTActionFailed` meant two things with opposite advice: the RESTAction couldn't be
resolved (snowplow answered an error, or nothing answered: retry later), or it was
resolved and its answer can't identify anyone (no `name` or `subject`, a field of the
wrong type, or an OAuthConfig with no `restActionRef`: an administrator has to fix it).
An answer that isn't JSON at all is snowplow failing, so it stays `RESTActionFailed`. api.md gave "Retry
later" under `/oidc/login` and "Tell an administrator" under `/oauth/login`, so a client
couldn't follow the cause alone (found by frontend mapping login causes). The second is now
`500` `RESTActionIdentityInvalid` on both routes; `RESTActionFailed` keeps the first. The
status code and the response shape are unchanged.

## 2026-11-12 — an in-cluster check of whether a username is available

identity-lifecycle's AccessRequest controller refused a requested username that an existing
authn user holds by reading `<user>-clientconfig` Secrets, so its RBAC granted every tenant's
kubeconfig. No non-secret marker covers every held name: the tenant namespace and its RoleBinding
are generated from the Secret, and an admin's pre-claim lives only on it. So authn now answers
the question itself (Diego): `POST /usernames/check`, the name guard's reads without issuing, for
a `ServiceAccount` mapping that opts in (`spec.usernameCheck.allowed`). It's served only on a new
internal listener (`internal.port`, Service `<release>-internal`). The public HTTPRoutes forward
every path to the public port, so a route there would have let anyone ask whether a name is held.
The check is stricter than a sign-in: any existing Secret makes a name unavailable. It fails
closed with a `503`. Each decision is an audit record, `authn.username.check` (audit v0.9.0,
snowplow's rulings): a `get` of the checked name's clientconfig Secret, `success` with
`krateo.audit.check_result` whatever the answer, `denied` `username_check_not_allowed` for a
mapping that didn't opt in, and `failure` for a failed lookup.

## 2026-11-12 — authn's log lines carry no identity

No authn log line names who signed in, was refused or acted (Diego's decision): no
username, OIDC `sub`, LDAP DN, `authn.krateo.io/claim`, email, delegation subject or
actor, caller, nor a person's groups, nor an object named after a user. The ruling is
strict, with one exception: an ID token's `iss` on an issuer mismatch, which names the IdP.
authn's errors say what failed, not who; the apiserver's are wrapped to an operation, a
Kubernetes-defined reason and a code (`internal/helpers/kube/kerr`); text other systems
write (an LDAP server's diagnostics, an IdP's `error_description`, snowplow's message and
any reason of its own, the TokenReview's verdict) is reduced to its code or answered without being logged. Every
line of a request, the issuance's included, carries the request's `session.id`, accepted
only in audit's `session_id` format (audit#32); identity lives in the audit record, which the `session.id`
joins. Sentinel tests (`internal/logtest`) drive the logins, `/delegate`, the generator,
the backfill and the step-up sweep through their main branches and fail if a sentinel
identity reaches a line; they cover the branches they drive, not every possible line.

## 2026-11-12 — authn's service name is `authn`

authn named itself `auth`: the OpenTelemetry resource's `service.name`, its audit records'
service, the `service` field of its log lines and `/health`'s `name`. Everything else that
names the component (the container, the chart, the Deployment and its Service) says `authn`,
so a query for `authn` in OTLP data found nothing. observability found it on a test installation after
0.42.0, the first release that exports at all, so nothing could have been reading `auth`
from OTLP. It is now `authn` everywhere.

## 2026-11-11 — a refusal after verification is always a record (audit v0.8.0, #132)

Some refusals of an identity authn had already verified wrote nothing: a step-up the ID
token doesn't prove, and a ServiceAccount the TokenReview authenticated but no single
mapping names. The rule (snowplow, the schema lead) is that only a refusal *before*
verification goes unrecorded. Step-up's check now runs inside issuance, like
`allowedGroups`, so its refusals are `denied` with the step-up Secret they would have
written: `stepup_not_enabled`, `insufficient_assurance`, `stale_authentication`. A
misconfigured `spec.stepUp` is a `failure`. `serviceaccount.Authenticate` reports what it
verified, so `/serviceaccount/login` and `/delegate` record `no_mapping`,
`ambiguous_mapping` and `not_a_service_account`. A failed mapping lookup is a `failure` with
the apiserver's code only when it answered. A ServiceAccount token addressed to another
audience isn't verified for authn and stays unrecorded.

## 2026-11-11 — every refusal names its reason (audit v0.7.0, #127)

Three refusals reached the audit trail without a reason. A verified identity with no
username was recorded as `failure`, although authn refused it; it is now `denied` with
`name_missing`, and its record names the Secret resource in authn's namespace without a
name, never a bare `-clientconfig`. An identity source's `krateo:` group now carries
`platform_group`, and `/delegate`'s refusals carry `delegation_not_allowed` or
`delegation_too_deep`, and a refused subject token `subject_token_expired` or
`subject_token_invalid` (audit v0.7.0). A token signed with a retired key is the invalid
one, the case revoking leaked tokens relies on. The list of authorization-bearing annotations moved from authn's `storage` into the
schema (`audit.AuthorizationAnnotations()`), the one list the content hash also counts,
and a test pins it to the two annotations authn writes.

## 2026-11-11 — `krateo:` names and groups are the platform's

snowplow#1334 impersonates the identity `krateo:public` for token-less public widgets, and
its safety rests on authn never issuing that name. That didn't hold: LDAP issues the
entry's `uid` as-is, and any identity source could assert a `krateo:` group. The guard now
takes its reserved names from plumbing v1.46.0's `usernames` (one definition, shared with
a demo installation's access-request form), which reserves `krateo:`. An identity source asserting a
`krateo:` group is refused with `403 PlatformGroupNotAllowed` (Diego), while administrator-
provisioned identities keep theirs. The audit record's `denial_reason` for it,
`platform_group`, comes with audit v0.6.0; until then the denied record carries none.

## 2026-11-11 — authn records the credentials it issues (AUDIT-4, #119)

authn wrote every credential later requests ride on and recorded none of it. Logins,
step-up and `/delegate` now write schema-v1 audit records over OTLP logs, gated by
`OTEL_LOGS_ENABLED`, and so does the step-up sweep, as authn's ServiceAccount. The
chart now turns authn's OpenTelemetry on (`OTEL_ENABLED: "true"`, every signal to the
node-local agent at `http://$(HOST_IP):4318`), as snowplow's does: before this, authn
sent no traces or metrics on any cluster, because its chart never set the gate. Diego
chose this default over a per-cluster opt-in. Decided
with snowplow, the AUDIT-4 lead:
- one record per verified login, right after issuance, naming the Secret written and the
  verb sent;
- a refusal of a verified identity is `denied`, with the Secret it would have written and
  no status code;
- step-up is its own action, `authn.stepup.oidc`.

To make the verb and the uid known, `storage.Put` now returns what it wrote, and
`Generate` returns it in `Issued`. The guard's refusals carry a closed-set reason
(`config.RefusalOf`), recorded as audit v0.5.0's `krateo.audit.denial_reason`. An
OIDCConfig's `allowedGroups` check moved from the route into `Generate` (`Admit`), so its
refusal is recorded like the guard's. authn's own certificate writes are recorded from
plumbing v1.43.0's `signup.DoWritten`. `endpoints.Store` sends a create, then an update
after a 409, and used to report neither, and the record must state what was sent, not
guess it.

## 2026-11-11 — Moving a name to a new identity: an admin-written claim, never a delete

A demo installation's sign-in moves from GitHub to Keycloak-local users with the same usernames (Diego,
2026-11-11). A first proposal, deleting the old `<user>-clientconfig` Secret and the
bindings that name the user, would have deleted each user's tenant: that installation's Kyverno
policy generates the tenant namespace from that Secret with `synchronize: true` (caught
by acmp). The supported path, which 0.41.0 already allows, is an administrator writing
the new identity's claim onto the existing Secret. The new identity's first sign-in
adopts the name in place, while any other identity, or the new one without the claim,
is refused. Pinned by `TestAnAdminClaimMovesALegacyNameToANewIdentity`.

## 2026-11-10 — A retired signing key signs the user out instead of failing as 503

Rotating authn's key to revoke the tokens it signed left every signed-in user on an
error page: snowplow answered a token whose key was no longer published with `503`
(retry), and the portal offers sign-in only on `401`. A rotation planned on 2026-11-09
was cancelled once the tokens it targeted had expired, and Diego chose to fix the status
first. plumbing v1.36.0 (#107, closing plumbing#63) reports a `kid` missing from a
key set fetched after the token was issued as an invalid token (`ErrKeyNotPublished`);
an unreachable JWKS, a failed fetch and the rotation moment stay `503`. snowplow 1.12.69
answers `401` `KeyNotPublished`, frontend 1.8.36 shows "Sign-in revoked", and the installer
chart's `authn.jwt.keyGeneration` (installer#782) makes a revoking rotation one value.
[jwt-jwks](./jwt-jwks.md#revoking-tokens) describes the procedure.

## 2026-11-10 — A username goes only to the identity it was issued to

A certificate's CN is a Kubernetes username, and the cluster grants that name whatever
its bindings grant it. OAuth and OIDC usernames came from the identity source's
`preferredUsername`, and nothing tied a name to the identity it was first issued to, or
kept an identity source away from names the cluster already grants rights to. Diego
chose the design: a username goes only to the identity it was first issued to, and an
identity source may not take a name the cluster already grants rights to.

What changed (0.41.0):
- Every login names a stable subject: the OIDC `iss` and `sub`, the OAuth RESTAction's new
  required `subject`, the LDAP DN, the basic User, the ServiceAccount. It is recorded on
  the session Secret as `authn.krateo.io/claim`.
- Before minting, the name guard refuses (`403` `UsernameUnavailable`) a name claimed by
  another identity; and, for identity sources, a reserved name, a name an administrator
  provisioned, or a name any RoleBinding or ClusterRoleBinding names as a User. The
  write re-checks the claim, so two simultaneous first logins can't both keep a name.
- Secrets from before the guard are adopted by the first login of the strategy that
  wrote them (Diego's choice). An identity source never adopts a Secret of unknown
  origin.
- No login issues a `system:` group (`403` `SystemGroupNotAllowed`); Kubernetes only
  blocks `system:masters` itself.
- The chart grants `list` on RoleBindings and ClusterRoleBindings.

## 2026-11-09 — a service identity's Secret goes away with its mapping

core-provider 2.13.77 deleted a retired composition controller's `cdc-…-clientconfig`
Secret itself, on every Undeploy, without the RBAC to do it, so retirements and
definition deletes wedged. Diego chose that core-provider (2.13.78) stops deleting
authn's Secret, and that authn owns its lifecycle instead. Nothing else did: authn set no
owner and ran no pruning, so each retired controller would have left a Secret holding a
certificate for `krateo:cdc:<sa>`, valid until it expired (about 30 days as GKE grants
it).

`/serviceaccount/login` now writes the Secret with its `ServiceAccount` mapping as
ownerReference, by UID, and the startup backfill adds it to existing Secrets that have no
owner. Deleting the mapping, which core-provider still does, lets the garbage collector
delete the Secret. Orphans whose mapping is already gone are reported, not deleted. A test installation's
one (`cdc-demo-system-eventsites-v0-1-0-clientconfig`, certificate expired 2026-11-05)
was deleted by name on Diego's go before this shipped.

## 2026-11-08 — every token names the kind of identity it's for

The shared audit schema (installer#716, owned by snowplow) records whether a human, an
agent, a controller or a service acted. Nothing on a token said so: a
`/serviceaccount/login` token looked like a person's, and under token passthrough an
agent presents a person's token. Diego chose that authn signs the kind into every
token, as a plain `principal` claim (plumbing v1.34.0 `jwtutil.Principal`), with the kind
also on each `act` link:

- a person's sign-in (basic, LDAP, OAuth, OIDC, step-up) → `human`;
- `/serviceaccount/login` → the mapping's new `spec.principal` (`agent`, `controller`,
  `service`), `service` when it declares none;
- `/delegate` → the subject token's own kind at the top, and the acting service's kind
  on its `act` link, so a writer reads the acting kind from `ActorPrincipal()`;
- authn's own token to snowplow → `service`.

`encode.Success` refuses to sign without a known kind, so a login that forgets it fails
its tests instead of issuing an unlabelled token. Validators read an absent or unknown
kind as `""` and omit it, which covers tokens issued before 0.39.0.

## 2026-11-08 — the legacy RESTAction copy path is gone

`LegacyResolve` served RESTActions written without a `${ .token }` header. It copied the
RESTAction and its endpoint Secrets per user, wrote the user's IdP token into each Secret
copy, called the copy and deleted it. On a demo installation, every GitHub sign-in went that way: its
`github-oauth-restaction` was applied by hand, not from krateo-saas, whose #44 had already
added the header. With Diego's approval authn added that one header there. The GitHub
sign-ins that followed, at 19:59Z and 20:00Z, logged `user info successfully fetched` and
no `restaction fell back to the legacy copy path` warn. The test installation has no OAuth or OIDC configs,
and acmp's GitHub RESTAction and child configs need no fallback. So authn dropped:

- the path itself, so a RESTAction without the header now fails sign-in with `500`
  `RESTActionFailed`, logged as `unable to resolve restaction`;
- the Role's `restactions` create/update/delete rule;
- `checkKeys`, whose only effect was to send a RESTAction with extra status fields down
  the copy path. Extra fields are now ignored.

## 2026-11-08 — a service can act for a person, and say so (AUDIT-6)

When an agent acted for a person, the record named whichever credential it presented:
its own, losing the person, or the person's replayed JWT, losing the agent. Baggage
could carry a name, but any caller can set baggage. `POST /delegate` exchanges a
person's authn JWT, together with the service's own projected ServiceAccount token, for
a short-lived JWT that keeps the person as `sub` and names the service in RFC 8693's
`act`, nested for a chain. Snowplow derives `user`, `on_behalf_of` and `delegation`
from that verified token. Diego chose RFC 8693 `act` over a custom claim, the person's
groups (minus `krateo:loa:`) over an intersection with the agent's, a per-mapping
opt-in (`spec.delegation.allowed`, `maxDepth` 3), and an explicit
`delegation_verified: false` for a hop that can't prove the person. Kubernetes' own
audit log is out of scope for this step: snowplow still dials as the person, so the
apiserver sees only them. The claim needed `plumbing` v1.30.0, and reading the
subject token's expiry from a verified parse needed v1.31.0's
`ValidateClaimsWithKeySource`. The bump moved authn to Go 1.26. Design: [agent-delegation](./design/agent-delegation.md).

## 2026-11-07 — an OIDCConfig can be a public client

Gate 1 signs each child portal in through the parent's Keycloak, and its rule is that no
child stores a credential. A confidential client needs its secret in the child, so each
child's Keycloak client is public, with PKCE. authn couldn't use one: the CRD required
`clientSecret`, and the token exchange always sent `client_secret`, empty when the
Secret had no value. Diego chose to make the secret optional over an explicit
`publicClient` flag. Omitting `clientSecret` makes the client public: authn sends no
`client_secret`, and refuses a login without a PKCE verifier (`400`
`MissingCodeVerifier`) before calling the IdP, since without a secret the verifier is
the only proof that the caller started the sign-in. A named Secret with no value under
its key now fails `500` `ClientSecretLookupFailed` instead of sending an empty secret, so
a broken reference never turns a confidential client into a public one. Frontend
1.8.23 and later send the verifier.

## 2026-11-06 — debug is off by default, and the environment dump is gone

The chart shipped `AUTHN_DEBUG=true` and `AUTHN_DUMP_ENV=true`, so production wrote its
whole environment as one line at each start, and that line falsely tripped
`sre-certificate-expiry-warning` on every authn restart. Debug also logged each OIDC and
OAuth sign-in's name, username, email, groups and avatar URL, and the values a RESTAction
adds. Info-level login lines keep the username and groups, on purpose. Observability
found the dump, and its count found ten matching lines on a demo installation. Diego chose to set debug
off in the chart and delete `--dump-env` and `AUTHN_DUMP_ENV`: `kubectl` already shows this
configuration, and a future secret in the environment can't reach the logs this way.
`AUTHN_DEBUG` remains as an override for debugging, with the personal data that brings.

## 2026-11-06 — an unknown basic user costs a Secret read too

A known user cost a Secret read that an unknown user didn't, so response time could reveal
which usernames exist even though the `403` bodies are identical. Diego chose a decoy Secret
over a minimum response time, which would have slowed every mistyped password and left a
number to tune. The chart now installs `<fullname>-basic-decoy`, and `/basic/login` reads it
for an unknown user. It holds no credential: the login is refused whatever it contains. A
failed read stays a `403 InvalidCredentials`, because a `500` would say the name is unknown,
and the reason goes to the log.

## 2026-11-06 — a login no longer waits a fixed 3s for its certificate

`WaitForCertificate` polled the CSR every 3s and made its first check only after the first
interval, so every login that issues a clientconfig, on any strategy, waited at least 3s
after approving the CSR. A basic login was reported at a 3.2s median, credited to
snowplow's run 6, which that wait fits. There's no evidence file for that figure on
record, and the steps weren't timed separately. Diego chose a watch over a
faster poll: `WaitForCertificate` now uses client-go's `csr.WaitForCertificate`, which lists
then watches, so a certificate issued before the watch starts isn't missed. It returns the
certificate, so the separate read is gone, and a denied or failed CSR ends the wait at once
instead of after the 5-minute timeout. The chart's ClusterRole already granted `list` and
`watch`, so there is no RBAC change.

Measured on a test installation on 2026-11-07: one basic login through the portal answered 200 in
393 ms on 0.35.5, timed by the browser. Every successful login issues a CSR, and the old
poll's floor was 3s. One sample, not a benchmark.

Snowplow's run 22 (2026-11-08, authn 0.35.7 via installer 0.3.519) measured basic
browser sign-in, k6 `browser.js` `browser_signin_ms`, at p50 0.31–0.33s and p95
0.62–0.69s across its two snowplow arms, plus a 1000-user login curve with no failures.
The bench, snowplow, frontend and cluster all changed since the 3.2s figure, so the two
aren't a before and after: the drop can't be credited to this change from that pair. An
authn A/B under one bench (0.35.4 against 0.35.5 or later) is planned for a later
paired run.

## 2026-11-05 — the login response names its strategy

The portal has to decide whether to offer a step-up before it redirects anyone, and it
had no record of how a person signed in. `/oidc/stepup` couldn't answer that: it reads
no session, so it can only refuse after the redirect. Every login response now carries
`strategy`, in `/strategies`' terms. Authn doesn't bind a step-up to the session: someone
with an IdP account can complete one whatever session they hold, and the credential
belongs to that IdP identity. That grants nothing they didn't already prove, and the
admission policy still enforces the gate, so the portal compares usernames and discards
a mismatch.

## 2026-11-04 — outbound calls refuse redirects

oasgen-provider measured, in its own client (#401), that net/http keeps `Authorization`
on a redirect to a subdomain or another port. A 307/308 also resends the body to any
host. authn's own outbound calls all carry credentials and all followed redirects by Go's
default: the token exchange (client secret, code, verifier), UserInfo (the user's token),
discovery, and snowplow (authn's JWT and the user's token). Diego chose to refuse
redirects on all four. They now share `outbound.Client()`, and each test drives a real
redirect and asserts that the target received nothing.

## 2026-11-04 — basic auth compares passwords in constant time

`/basic/login` compared `password != string(pwd)`, so the time to refuse a guess grew with
how much of it matched. It now hashes both sides to SHA-256 and compares them with
`subtle.ConstantTimeCompare`. An unknown user costs the same comparison, against a fixed
value. Diego chose this over also accepting bcrypt hashes. The stored format is
unchanged, so installer has nothing to migrate. Still open: a known user costs a Secret
read that an unknown user doesn't (gotchas).

## 2026-11-04 — the RESTAction token leaves the URL

authn resolved a `restActionRef` with `GET /call?…&extras={"token":"<the user's IdP access
token>"}`, unescaped, so the token sat in every URL a gateway logged, and in authn's own
trace spans when tracing was on. It also read snowplow's error body twice, so a refusal or
a timeout reached the log as an empty string. snowplow confirmed that `POST /call/read`
takes the extras in the body, in every live version (since 1.12.28), and that snowplow
itself records no query. authn now sends the token there, and a snowplow failure is `500`
`RESTActionFailed` carrying snowplow's code and reason.

Diego first chose to delete the `LegacyResolve` fallback as well, which copies the
RESTAction and its endpoint Secrets with the user's token written in. Reading the
krateo-saas installer then showed `github-oauth-restaction` has no `${ .token }` header,
so it works only through that copy. The fallback stays, logged at warn on every use, and
goes once the RESTActions carry the header and installer confirms nothing falls back.

## 2026-11-04 — /oauth/login forwards the PKCE verifier

PKCE is the client's to add: authn is stateless between the redirect and the exchange, so
the portal generates the verifier, puts the `code_challenge` on the authorization URL and
sends the verifier back in `X-Code-Verifier`. `/oidc/login` and `/oidc/stepup` forwarded it;
`/oauth/login` didn't, so once the portal added PKCE every OAuth (GitHub) login would have
been refused as `AuthorizationCodeRejected`. frontend found that the portal sends no PKCE at
all. That matters even though authn is a confidential client: authn redeems any code posted
to it with its own secret, so a code intercepted from the victim's browser can be traded at
authn for the victim's credential. PKCE closes that. The portal enables it on OAuth flows
once a release with this fix is pinned.

## 2026-11-04 — a wrongly typed OIDC claim is refused, not a dropped connection

`doLogin` read ID-token and UserInfo claims with unchecked type assertions. An IdP sending
`"groups":"devs"`, a numeric `email` or a `null` `name` panicked the request. net/http
recovered and closed the connection without answering, so the portal saw "authn
unreachable", and nothing was logged as a failed login. Diego chose typed reads, with no
panic-recovery middleware that could hide the next one. A wrongly typed ID-token claim is
`403` `IDTokenInvalid`, a wrongly typed UserInfo field `500` `UserInfoFailed`, and `null` counts
as omitted (OIDC Core §5.1). UserInfo's status code is now checked and its body closed.

## 2026-11-04 — oidc and oauth logins answer the failure contract; no more 417

The oidc and oauth logins were the last routes outside the failure contract. A missing or
unreadable config answered `417` without a cause, and an authorization code the IdP refused
(expired, reused, wrong PKCE verifier) answered oidc `500`: a caller's mistake logged at
error, as if authn had broken. Diego chose to split the exchange by the token endpoint's
OAuth `error`: `invalid_grant` (and GitHub's `bad_verification_code`) is `403`
`AuthorizationCodeRejected`, anything else `500` `TokenExchangeFailed`, with the IdP's own
answer kept to the log. A missing config is `404` `OIDCConfigNotFound` /
`OAuthConfigNotFound`, like LDAP's. Every `400` gained a cause (`MissingConfigName`,
`MissingAuthorizationCode`, `InvalidRequestBody`), and a non-`2xx` `Status` now always says
`Failure`: `400` and LDAP's `300` said `Success`. frontend confirmed the portal never
branched on `417`.

## 2026-11-04 — OIDCConfig `allowedGroups`: admit only members

An OIDC login used to admit everyone the IdP authenticated; only RBAC limited what they could
do. For child platforms signing their owner in through the parent's Keycloak, Diego chose a
gate in authn as well, as defence in depth. `spec.allowedGroups` admits a user only if their
final groups include one of its entries. Everyone else gets `403 GroupNotAllowed` at
`/oidc/login` and `/oidc/stepup`, and nothing is minted. The check runs after the RESTAction
and after reserved `krateo:loa:` groups are stripped, so a step-up group can never be what
admits someone. Empty or omitted keeps today's behaviour. CRD change (authn-crds).

## 2026-11-03 — /health reports the version actually running

`GET /health` answered `{"name":"auth","version":""}` on every cluster: nothing stamped
`main.Version` at build time, so the endpoint documented to identify the running build
couldn't. A live read on a test installation and a demo installation found it while confirming their authn version. The
release build now passes the tag and commit (`release-tag.yaml` → `build_args`), and the
Dockerfile injects them with `-ldflags -X main.Version / main.Build`. A build without
them, such as a PR validation or a local build, reports `dev`.

## 2026-11-03 — `/strategies` answers `application/json`

`GET /strategies` set `Content-Type` after `WriteHeader(200)`, so the header was dropped and
Go sniffed the body as `text/plain`, although it is a JSON array. installer's pre-roll smoke
baseline caught it on a test installation and a demo installation. `TestSmokeAnswers` had passed, because it read the
recorder's live header map (`rec.Header()`) instead of the headers actually sent
(`rec.Result().Header`). Both are fixed. The surface tests now read sent headers, so a
header set too late fails them.

## 2026-11-03 — LDAP users get their groups

The LDAP login looked up a user's groups with a hardcoded filter,
`(uniquemember=uid=<username>,dc=example,dc=com)`, so in any directory not laid out
exactly like that the search matched nothing (#72). The login still succeeded, with no
groups: the certificate's `O=` and the JWT's `groups` were empty, and group-based RBAC
failed later as a "permission denied" nobody could trace. The new optional
`LDAPConfig` `spec.groupSearch` sets the search's `baseDN` (default `spec.baseDN`), its
`filter`, a Go template over the user's escaped `.DN` and `.Username` (default
`(|(member={{.DN}})(uniqueMember={{.DN}}))`, which covers groupOfNames, Active Directory
and groupOfUniqueNames), and the `nameAttribute` naming each group (default `cn`; an
entry without it is skipped instead of becoming an empty group). A filter that isn't a
usable template is a `500` `LDAPConfigInvalid`, found before authn connects to the
server. The user's groups are now exactly what the search finds, each once; the user
entry's `ou` values, which used to be its groups whenever it had any, are no longer
read. authn no longer asks the directory for password hashes: the user search requested
`userPassword` (and `memberof`, `ou`, `o`) though nothing read them, so a bind DN allowed
to read hashes received the user's on every login. It now asks only for `uid`, `cn` and
`mail`.

**Behaviour change:** deployments that relied on a user's `ou` values as groups must
bind RBAC to real directory groups, or set a `groupSearch.filter` that returns them.
A directory laid out as the old filter assumed (users at
`uid=<name>,dc=example,dc=com`, groups listing them in `uniqueMember`, users without
`ou`) gets the same groups as before. The default also matches `member`, so there a
group that lists the user only in `member` now counts too.

## 2026-11-02 — Basic and ldap tell refusals from their own failures

Basic and ldap answered `403` for anything that went wrong, so an unreachable LDAP server
or an apiserver error reading a `User` looked like a wrong password, and logged at warn.
Both now follow the failure contract of `/serviceaccount/login` and `/oidc/login`: each
failure is a `Status` with a cause, `401`/`403` when the caller is refused, `500` when
authn failed. The causes are listed in [api](./api.md). An unknown user, an unusable
user name and a wrong password are one response, `403` `InvalidCredentials`, byte for byte:
before, an unknown basic user's `403` carried the apiserver's not-found text and an
unknown LDAP user got `404`, so a caller could probe which usernames exist. The real
reason is now only in the warn log line. Besides the new `500`s, three answers changed: a
missing basic `Authorization` header is a JSON `Status` (`MissingCredentials`) instead of a
plain-text `401`, an unknown LDAPConfig is `404` `LDAPConfigNotFound` instead of `417`,
and an unknown LDAP user is `403` instead of `404`. An ambiguous LDAP user keeps its
`300`. The oauth login no longer writes a second response after a RESTAction answer it
can't parse.

## 2026-11-02 — Refused logins are logged at warn

Every failed login was logged at error, so a caller with an expired token or a wrong
password looked like an authn failure, and error-level alerts fired on it. The level now
follows the status code: a refusal of the caller (`401`/`403`, other `4xx`) is logged at
warn, authn's own failure (`5xx`) stays at error. `status.LogFailure` picks the level from
the code `status.FromError` answers with, and adds `code` and `cause` to the line; the
step-up, serviceaccount and OIDC login refusals use it. Basic, ldap and the `400`s for a
missing `name` or code log at warn directly. No response changed. Basic and ldap still
answer `403` when the apiserver or LDAP server is unreachable, so those log at warn until
they get a `5xx`.

## 2026-11-02 — The signing key can be rotated without signing everyone out

The JWT docs described rotation as publishing the old and new keys together, but authn's
JWKS served exactly one key. Rotating was a hard cutover: every outstanding token failed
at once. In permissive validation nobody noticed. Once agentgateway enforces (roadmap A3),
every signed-in user would be cut off. `jwt.previousKeys` (`JWT_PREVIOUS_KEYS`) now
publishes retired keys next to the current one, for verification only. The current key
comes first in the JWKS. A retired key is mounted from its Secret, as the private key or
just its public half. Misconfiguration fails at boot rather than silently dropping a key.
Tests sign tokens with the old and new keys and verify both through plumbing's
`JWKSKeySource`, the client snowplow uses. A key no longer published verifies nothing.

## 2026-11-01 — Expired step-up credentials are deleted

`<user>-clientconfig-stepup` lives about 15 minutes and is never renewed, but nothing removed
it, so expired keys and certificates stayed at rest, one per user who ever stepped up (found
by acmp's end-to-end run). The replica holding the `authn-cert-renewal` Lease now sweeps
them every 5 minutes. It deletes only Secrets named like a step-up credential, whose
certificate (read from the Secret, not an annotation) has been expired for 5 minutes, and
only if they are still the object it read. A step-up that rewrote the Secret in the
meantime keeps its credential. Unreadable certificates are left in place and logged.
Session Secrets are never touched. Verified on kind: an expired step-up Secret is deleted
at the first pass; a valid one and an expired session Secret stay.

## 2026-10-31 — The HTTP surface is pinned and checked for leaks

`main.go` built the routes inline, so nothing tested the surface as a whole. Route
construction moved to `buildRoutes` (`go/authn/routes.go`), and `TestPublicSurface`:
- pins the list of routes, so a new route fails CI until it is reviewed;
- runs every route against a fake apiserver whose Secrets all hold canary key material,
  passwords and client secrets, with every method and the inputs a caller without valid
  credentials can send: no credentials, wrong or junk ones, and real identity names (792
  requests). It fails if any response body or header carries a canary, a private key or
  `client-key-data`, or if a credential is minted.

`TestPublicSurfaceGuardCatchesALeak` adds a route that returns a stored credential and
checks that the guard flags it, so the guard can't silently stop working.
`TestJWKSIsPublicOnly` checks the JWKS carries only `kty`, `use`, `alg`, `kid`, `n`, `e`.
Audit of the remaining routes: `/strategies` returns names, graphics, client IDs and
authorization URLs only; CORS answers a literal `*`, which browsers refuse for credentialed
requests.

## 2026-10-31 — The OIDC `authCodeURL` scope has no trailing space

With an empty `additionalScopes`, `authCodeURL` sent `scope=openid email profile ` with a
trailing space. Keycloak accepts it, but it isn't a well-formed space-separated scope
list. The scope is now normalized: single spaces, nothing leading or trailing.

## 2026-10-31 — `GET /info` is removed

`GET /info?name=<user>` returned the stored `AuthInfo` of an identity. No caller exists:
every team that owns a consumer of authn checked its code, charts, scripts and docs, and
none calls it. Credentials are read in-cluster from the `<user>-clientconfig` Secrets,
under RBAC, so the route is removed, together with the storage layer's read path that only
it used. Requests to `/info` now get `404`.

## 2026-10-31 — `/strategies` tells the portal how to ask for a step-up

The portal had no way to learn which OIDC providers support step-up, or which `acr_values`
to request: those live in `OIDCConfig.spec.stepUp`, which only authn reads. An oidc entry
whose `spec.stepUp` is valid now carries `extensions.stepUpAuthCodeURL`, the complete
step-up authorization request, plus `stepUpPath`, `stepUpAcrValues` and `stepUpMaxAge`.
authn builds the URL (the login `authCodeURL` with `acr_values` and `max_age` set, so the
IdP re-authenticates instead of authn answering `StaleAuthentication`), because the portal
composing it would stack string operations on a URL whose shape it doesn't own. No IdP
values are hardcoded in the portal. The keys are added only when step-up is enabled, so existing
clients see no change. `spec.stepUp.acrValues` now also refuses an empty value, which would
have matched an ID token with no `acr` at all, and a value containing whitespace, which
can't be sent in the space-separated `acr_values`. Both answer `StepUpMisconfigured`.

## 2026-10-31 — The OIDC `authCodeURL` state is printable; Keycloak refused 1 login in 8

`authCodeURL` built `state` from 32 raw random bytes. The URL therefore carried binary
bytes, and about 1 in 8 times a NUL (`%00`), which Keycloak 26 answers with `400`. A
real-Keycloak test of step-up found it. The portal hid it until now because it replaces
`state` with its own; any client using `authCodeURL` as is failed about 1 login in 8. `state`
is now 32 random bytes, base64url-encoded without padding. authn still neither stores nor
checks `state`: a client that wants CSRF protection sets and verifies its own.

## 2026-10-31 — A login that can't sign its token answers 500, never an empty 200 (#48)

When the JWT couldn't be signed (for example, an empty key ID), `encode.Success` returned
before writing anything. The basic, ldap, oauth and oidc logins ignored the error, so the
caller got an empty `200`: a "successful" login with no body and no token. `encode.Success`
now answers the request itself in that case, with `500` and cause `IssuanceFailed`. Every
current and future login is covered, and each handler logs the error.

## 2026-10-31 — The ServiceAccount CRD drops the `serviceaccount` category (#34)

`serviceaccounts.serviceaccount.authn.krateo.io` declared the categories `krateo`, `authn` and
`serviceaccount`. kubectl expands a category before it looks up a resource name. So on any
cluster with authn's CRDs, `kubectl get serviceaccount <name>` read authn's ServiceAccount
instead of the core one, and answered NotFound for a ServiceAccount that exists. Scripts that read
"not found" as "gone" then decided wrongly. The category is gone; `kubectl get krateo` and
`kubectl get authn` still list it. The fix is EdmondDantes21's branch (Oct 22), rebased onto main.

## 2026-10-30 — Step-up login (#49)

`POST /oidc/stepup` issues a short-lived credential carrying `krateo:loa:2` to an OIDC
login that proves a higher assurance level, so admission policies can require a fresh,
stronger login for destructive operations (acmp; first consumer: the OpenStack
decommission guard).

- **Proof.** The validated ID token's `acr` must be in `spec.stepUp.acrValues`, and its
  `auth_time` must be within `maxAge` (default 5m), so an old SSO session at the right
  level is not enough.
- **Credential.** It is stored as `<user>-clientconfig-stepup`, beside the session
  credential and never in place of it. Its `ttl` defaults to 15m (minimum 10m) and it
  is never renewed. The JWT's groups carry `krateo:loa:2`; snowplow keys on that group
  to pick the step-up Secret (snowplow#994). No `loa` claim was added, because plumbing's
  JWT signs only username and groups, and one marker everywhere is simpler.
- **Naming.** The Secret name ends in `-stepup` because an infix name
  (`<user>-stepup-clientconfig`) let user `bob-stepup`'s session collide with `bob`'s
  step-up.
- **CSRs.** Every issuance now gets its own CSR (`generateName`), deleted once used.
  Before, the CSR was named after the user and deleted and recreated, so a normal login
  and a step-up for one user could destroy each other's request.

## 2026-10-30 — Go tests run on main too, so release commits carry them

installer's pin gate refused 0.29.0: the tagged commit had no test check-run. The tests
had run with `-race` on #51's PR head, whose tree is byte-identical to 0.29.0's. But PR CI
triggers only on `pull_request`, and a release tags the squash commit on `main`.
`checks-main.yaml` now runs the same shared go-checks job on every push to `main`, so
every release commit has its own `checks / test`. The release runbook says to tag only
when it is green.

## 2026-10-29 — OIDC login accepts a PKCE verifier (#49)

An OIDC login can now use PKCE (RFC 7636). The client that starts the authorization
request adds `code_challenge`, then sends the verifier to `/oidc/login` in
`X-Code-Verifier`, and authn forwards it as `code_verifier` on the code exchange.
Without the header nothing changes. CORS allows the new header. This is groundwork for
the step-up login (#49), whose browser flow uses PKCE.

## 2026-10-29 — `krateo:loa:*` groups are reserved to authn (#49)

Step-up logins will mark their credential with the group `krateo:loa:2`, and admission
policies will require it for destructive operations. To make that group unforgeable,
every identity authn builds now drops `krateo:loa:*` groups, whatever the strategy or
source:
- IdP claims;
- RESTActions;
- basic `User`;
- `ServiceAccount` mappings.

Each drop is logged. The generator also refuses to mint any identity that still carries
one. Groups that merely look similar, such as `krateo:loader`, are untouched.

## 2026-10-29 — OIDC login validates the ID token (#50)

`/oidc/login` used to trust whatever the token endpoint returned: it base64-decoded the ID
token and read its claims without checking who issued it, for whom, or until when. It
now checks `iss`, `aud`/`azp` and `exp` first, as OIDC Core §3.1.3.7 requires. It does
not check the signature, which §3.1.3.7 allows for a token fetched back-channel over TLS
with client authentication.

**Breaking for hand-configured OIDCConfigs.** The expected issuer comes from
`discoveryURL`, or from the new `spec.issuer`. A config with neither refuses every login
(`500` `IssuerUnknown`), and authn names it in a startup warning. Fix:

```yaml
spec:
  tokenURL: https://kc.example/realms/krateo/protocol/openid-connect/token
  issuer: https://kc.example/realms/krateo   # exactly the ID token's iss
```

Before upgrading, list the configs that need `issuer`. Use the full resource name: with a
wrong group (e.g. `oidc.krateo.io`), kubectl reports that the *resource type* doesn't
exist, which reads like "no OIDC here" but isn't.

```sh
kubectl get oidcconfigs.oidc.authn.krateo.io -A -o json | jq -r '.items[]
  | select((.spec.discoveryURL // "") == "" and (.spec.issuer // "") == "")
  | "\(.metadata.namespace)/\(.metadata.name)"'
```

An empty output means nothing to change. authn also names any such config in a warning at
startup.

A config with a `discoveryURL` keeps working unchanged, and authn now reads the discovery
document on every login, even when all endpoints are set. Split out of the step-up work
(#49), which builds on it.

## 2026-10-29 — `/serviceaccount/login` failures name their cause and their side

core-provider's `ApiResolved` condition (core-provider#251) needs to say why a cdc could
not authenticate without parsing English. Every serviceaccount login failure now carries a
stable token in `details.causes[0].reason`, Kubernetes `StatusDetails`-style. The status
code says whose failure it is.

Refusals of the caller (`401`/`403`):
- `MissingBearer`
- `TokenNotAuthenticated`
- `AudienceMismatch`
- `NotAServiceAccount`
- `NoMapping`
- `AmbiguousMapping`

Failures of authn (`500`, `InternalError`):
- `TokenReviewFailed`
- `MappingLookupFailed`
- `IssuanceFailed`

Status codes changed:
- A failed TokenReview call and a failed mapping list used to be `403`. They are now
  `500`: a client that classifies on the code would otherwise send an operator to check
  audiences and mappings when the fault was authn's own dependency (core-provider's
  review).
- A TokenReview `status.error` (invalid or expired token) is the apiserver's verdict on
  the caller, so it is `TokenNotAuthenticated` with that error in the message.
- The missing-bearer `401` is now a JSON `Status` like every other failure; it used to be
  plain text.
- A JWT that could not be signed used to produce an empty `200`. It is now `500`
  `IssuanceFailed`, because `encode.Success` builds the whole body before writing.

## 2026-10-29 — authn can run more than one replica (#45)

0.28.0 renewed `authn-clientconfig` in a loop that assumed a single replica: its CSR is
named after the username and recreated on conflict, so two replicas would delete each
other's requests.

Now only the replica holding the `authn-cert-renewal` Lease does authn's own-identity
work: issuing, renewing and the identity backfill. Every replica serves logins, so
`replicaCount > 1` and autoscaling are safe. A crashed leader is replaced within 15s.
The chart's Role gains `get/create/update` on `leases`.

## 2026-10-29 — clientconfig Secrets record their strategy and groups (#42)

Tenant onboarding (a Kyverno policy) fires on every `<user>-clientconfig` Secret, but nothing
on them told a tenant from a platform admin or from authn's own identity. So every
clientconfig authn writes now carries:
- `authn.krateo.io/strategy` (`self` for authn's own identity);
- `authn.krateo.io/groups`: the certificate's `O=`, newline-separated, because group names
  can contain commas.

A startup backfill stamps older Secrets. Groups come from the certificate; the strategy is
set only where it can be proven, otherwise it's `unknown`. The policy decides from these
facts, so there's no hand-kept list of names.

## 2026-10-29 — `/serviceaccount/login` no longer returns the kubeconfig (#36)

The serviceaccount login returned the full kubeconfig in `data`, including
`client-key-data`, a private key. The natural first step when integrating, printing the
response, wrote that key into a terminal ([#36](https://github.com/krateo-platformops/authn/issues/36)).

**The fix:** the response now carries only `accessToken`, `user` and `groups`. authn still
mints the identity and writes `<username>-clientconfig`, which plumbing endpoints,
snowplow and bff read from the Secret.

**Fleet check before the change:** across 56 repos, the four clients of this endpoint
decode `accessToken` only:
- core-provider
- core-provider's cdc
- rest-dynamic-controller
- snowplow

The human strategies are unchanged.

## 2026-10-29 — client certificates: authn's own is renewed, login JWTs are clamped (#28)

Fixes [#28](https://github.com/krateo-platformops/authn/issues/28), ported from
PR #76 of the legacy pre-fork repository (by EdmondDantes21), which never reached this repo:
- `authn-clientconfig` was written once at boot and never renewed. A pod that outlived
  its certificate failed every RESTAction call with `x509: certificate has expired`
  until restarted.
- The signer may grant far less than requested: OpenShift caps at 720h and rotates its
  CA every 30 days.

What changed:
- authn now reads the **granted** `NotAfter` and annotates every Secret with it.
- It renews its own certificate in the background at a fraction of the granted lifetime.
- Every login JWT, including `serviceaccount`, is clamped to its certificate's real
  expiry, so a session can no longer outlive its credential.
- New knobs: `AUTHN_SERVICE_CRT_EXPIRES_IN`, `AUTHN_CRT_RENEWAL_THRESHOLD`,
  `AUTHN_CRT_RENEWAL_ENABLED`.

See [certificate-renewal](./certificate-renewal.md). Verified on kind; capped-signer
distributions are still unverified.

## 2026-10-29 — intra-service auth: §6 open questions closed

The [decision record](./design/kubernetes-intra-service-auth.md) still listed token
audience & naming, JWT lifetime and the endpoint shape as open, although 0.23.0 had already
settled them. The record now matches the shipped code:
- one global audience, `authn`, configurable per install;
- the username is the mapping's `metadata.name`;
- `POST /serviceaccount/login`;
- the JWT lives as long as the client certificate (`AUTHN_KUBECONFIG_CRT_EXPIRES_IN`), with no
  per-mapping TTL.

Revocation is mapping deletion for new exchanges, plus RBAC unbinding or expiry for
credentials already issued. Multi-cluster is decided as **target-local authn**: a service in
a remote target exchanges its token with an authn in that target, because TokenReview is
cluster-local. Bootstrap ordering is resolved as caller-side degradation, which both shipped
callers already do (core-provider's cdc and snowplow's prewarm seed). §6 is now fully closed.

## 2026-08-07 — adopted the Krateo Documentation Standard

This bundle: root `docs/` core set + `examples/` + thin README. The internals corpus
(architecture/behavior/gotchas) was re-verified line-by-line against the source: the
`main.go` and `routes.go` citations had drifted since the OpenTelemetry
instrumentation landed (the docs predated it entirely), the `oidc/support.go`
citations had shifted ~8 lines, and the OAuthConfig type was attributed to the base
`apis/authn/oauth/types.go` while the served kind (with `restActionRef`/`graphics`)
lives in `apis/authn/oauth/v1alpha1/`. `docs/llms.txt` still routed the deployment
view to a long-dead separate chart repo — the chart has lived in `helm/` since the
monorepo fold. All re-grounded; the intra-service-auth design doc is now a living
decision record (`status: implemented`).

## 2026-08-03/04 — 0.26.0: the monorepo fold + org independence

The separate chart repo was collapsed into `helm/` (one version line: image + both
charts ship from one tag), the app moved into `go/authn/`, and Go module identity
migrated to `github.com/krateo-platformops/authn`; CI moved to the org's shared
reusable workflows (multi-arch image build, Go checks + CRD-drift guard, security).
Lesson paid for en route: the migration was first tagged `v0.25.0` — the `v` prefix
matches no release-workflow trigger, so it shipped nothing; `0.26.0` is the release
that followed. Tag without `v`, always ([release](./release.md)).

## 2026-06-25 — gated, default-off OpenTelemetry (#9, #10)

Traces + metrics + trace/log correlation landed behind the `OTEL_ENABLED` master gate
(per-signal `OTEL_TRACING_ENABLED` / `OTEL_METRICS_ENABLED` overrides, OTel-Go
v1.44). Off-path is byte-identical to the un-instrumented service; `/health` is
filtered out of tracing. The CORS allowlist grew the W3C trace-context headers
(`traceparent`/`tracestate`/`baggage`) so the browser→authn hop can carry a trace.

## 2026-06-20 — 0.23.0: the `serviceaccount` login strategy

Kubernetes intra-service auth shipped as designed
([decision](./design/kubernetes-intra-service-auth.md)): a backend service exchanges
its own projected, audience-bound SA token (validated via the TokenReview API)
against a `ServiceAccount` allowlist CRD for the same JWT + kubeconfig human users
get — no signing-key sprawl, RBAC stays standard Kubernetes on the mapping's groups.
The chart gained `tokenreviews:create` + allowlist-read RBAC (#25). First consumers:
core-provider's cdc and snowplow's prewarm seed.

## Earlier (the 0.22.x line and before)

The five-strategy shape settled: per-strategy config CRDs, the CSR-minted per-user
client-cert kubeconfig as the one identity output, RESTAction-based identity
compilation for OAuth2/OIDC via snowplow, and the crds-subchart versioning reversal
(CRD chart released at the main chart's tag — hand-copied CRD drift once broke portal
login). Release notes: GitHub Releases.
