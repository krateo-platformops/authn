---
type: API
title: authn — runtime behavior (internals)
description: The HTTP endpoints the running service exposes, the CRDs it reads and writes, the login/response contract and its integration contracts — traced to file:line.
resource: ghcr.io/krateo-platformops/authn
tags: [internals, http, crd, code-traced]
timestamp: 2026-08-07T00:00:00Z
---

# authn — runtime behavior

What the running service exposes and the contracts it depends on (paths relative to
`go/authn/`). All paths are **literal** (exact match, see
[architecture.md](./architecture.md)); the default listen port is `8082`
(`AUTHN_PORT`, `main.go:55`).

## HTTP endpoints

Every route is registered in `main.go:169-233` and implements `routes.Route`.

| Method | Path            | Purpose | Source |
| ------ | --------------- | ------- | ------ |
| GET    | `/strategies`   | List configured login strategies (for the frontend login page) | `internal/routes/auth/strategies/strategies.go` |
| GET    | `/health`       | Liveness/readiness; returns `{name,version}` once healthy, else `503` | `internal/routes/health/health.go` |
| GET    | `/.well-known/jwks.json` | Public key set for verifying authn's RS256 JWTs ([jwt-jwks](./jwt-jwks.md)) | `internal/routes/jwks/jwks.go` |
| GET    | `/basic/login`  | HTTP Basic login → kubeconfig (+JWT) | `internal/routes/auth/basic/login.go` |
| POST   | `/serviceaccount/login` | Kubernetes intra-service auth: SA token (TokenReview) → kubeconfig (+JWT) | `internal/routes/auth/serviceaccount/login.go` |
| POST   | `/delegate`     | Agent delegation: a mapped service's SA token plus a person's authn JWT → a short-lived JWT naming the person (`sub`) and the service (`act`) | `internal/routes/delegate/delegate.go` |
| POST   | `/pam/exchange` | Break-glass exchange (only with `pam.credentialsNamespace`): a fresh step-up token plus one approved Grant → a token for audience `krateo-pam`, after the Grant's certificate is stored in `pam-<grant>` | `internal/routes/pam/pam.go` |
| POST   | `/exchange` | Audience exchange (only with `audienceExchange.audiences`): a fresh step-up token plus one allowed audience → a short token for that audience, the person's username and groups unchanged | `internal/routes/exchange/exchange.go` |
| POST   | `/ldap/login`   | LDAP login (JSON body) → kubeconfig (+JWT) | `internal/routes/auth/ldap/login.go` |
| GET    | `/oauth/login`  | OAuth2 code exchange → kubeconfig (+JWT) | `internal/routes/auth/oauth/login.go` |
| GET    | `/oidc/login`   | OIDC code exchange → kubeconfig (+JWT) | `internal/routes/auth/oidc/login.go` |

Note: `internal/routes/list.go` defines a `/list` route (OAuthConfigs only), but it
is **not registered** in `main.go` and so is not served at this tag.

### `/strategies`

Returns a JSON array of `{kind, name?, graphics?, path, extensions?}`
(`strategies.go:191-197`).
- `basic` appears **only if at least one `User` CR exists** (`strategies.go:58-64`) **and**
  chart value `basic.listed` is on (default `true`, `AUTHN_BASIC_LISTED`). With `false` the
  entry is left out although Users exist, so a tenant child with parent SSO shows only the
  SSO button while keeping a break-glass `admin` User. `/basic/login` is unchanged and still
  serves a direct call. Not a security control, like OIDCConfig `spec.listed: false`: it
  only hides the form.
- `oidc`/`ldap`/`oauth` produce one entry per CR. Missing `graphics` is filled with a
  default (`key` icon, "Login with <Kind>", white/black, `support.go:12-19`).
  `graphics.displayNameKey` (optional, on all three CRDs) is passed through unchanged and only
  when set; the defaults carry none. The portal resolves it from its message catalog for the
  button text, with `displayName` as the literal fallback; authn doesn't interpret it.
  `graphics.displayNameParams` (optional, a map of texts) goes with it in the same way: the texts for the
  placeholders in that message. An empty map is left out.
- `oidc` and `oauth` entries carry `extensions.authCodeURL` / `extensions.redirectURL`
  so the frontend can start the provider redirect (`strategies.go`, `forOIDC` and
  `forOAuth`).
- The `state` in an oidc `authCodeURL` is random per `/strategies` call. authn never
  stores or checks it: neither `/oidc/login` nor `/oidc/stepup` receives `state`. A
  client that wants CSRF protection sets its own `state` (e.g.
  `URL.searchParams.set('state', …)`, never by cutting the URL) and verifies it on the
  redirect back.
- An OIDCConfig with `spec.listed: false` is skipped by `forOIDC` (`OIDCConfigSpec.IsListed`),
  with its step-up hints; the login and step-up routes resolve configs by name and never
  read the field.
- An `oidc` entry whose OIDCConfig has a valid `spec.stepUp` also carries the step-up
  hints (`oidc.StepUpExtensions`): `stepUpAuthCodeURL` (the entry's `authCodeURL`
  parsed, with `acr_values` and `max_age` set and every other parameter kept),
  `stepUpPath` (`/oidc/stepup`), `stepUpAcrValues` (the `acrValues`, space-separated)
  and `stepUpMaxAge` (`maxAge` in seconds). With `spec.stepUp.sendMaxAge: false`
  (`OIDCStepUp.IsSendMaxAge`, nil reads as true) `stepUpAuthCodeURL` carries no
  `max_age` (any the login URL had is removed) and `stepUpMaxAge` is absent;
  `checkStepUp` is unchanged, so the IdP must return an `auth_time` within `maxAge`.
  The portal redirects to
  `stepUpAuthCodeURL` as is, then POSTs the code to `stepUpPath`; it never composes
  the URL itself. `max_age` makes the IdP re-authenticate a user whose last
  authentication is too old, instead of authn refusing the step-up as
  `StaleAuthentication`. A misconfigured `spec.stepUp`, or an `authCodeURL` that isn't
  an absolute URL, is not advertised and is logged as a warning.

### The login response contract

All five login routes converge on `encode.Success` (`encode/success.go:18-53`) and
return:

```json
{
  "accessToken": "<JWT, omitted if no signing key>",
  "user":   { "displayName": "...", "username": "...", "avatarURL": "..." },
  "groups": ["..."],
  "strategy": { "kind": "oidc", "name": "..." },
  "previousLogin": "<RFC 3339, absent at a first sign-in>"
}
```

`user.avatarURL` is what the identity source or the basic `User` says, and empty when it says nothing. An LDAP
sign-in never has one: authn makes no address up, and the portal draws the person's initials.

- `strategy` names the login that issued the session, in `/strategies`' terms. Each login
  route sets it on `encode.Extras`; `name` is absent for `basic` and `serviceaccount`,
  and a step-up sets none.
- `previousLogin` is the `authn.krateo.io/issued-at` of the session credential that this sign-in replaced, read
  when the Secret is written, so it needs no object and no right of the person's. A replaced credential of another strategy
  is left out: the name moved to a new identity. A name that
  [moved by hand within one strategy](#moving-a-name-to-a-new-identity) answers the former identity's time once. The first sign-in after `exactUsernames` gives the Secret a new name has none.
- `data`, the per-user kubeconfig minted by the generator, is only there with the chart value `signIn.returnKubeconfig: true`
  (`AUTHN_RETURN_KUBECONFIG`, `encode.Extras.ReturnKubeconfig`; default `false`).
  Its `client-key-data` is a private key ([gotchas](./gotchas.md)).
- **`/serviceaccount/login` omits `data`.** It still mints the identity and persists the
  `<username>-clientconfig` Secret (which snowplow, plumbing endpoints and bff read), but
  the response carries only `accessToken`, `user` and `groups`. No service caller reads
  the kubeconfig, and leaving it out means a printed or logged success response can't
  leak the key ([#36](https://github.com/krateo-platformops/authn/issues/36),
  `serviceaccount/login.go`).
- `accessToken` is always present, since authn fails to boot without a valid signing key. The JWT
  duration is the cert-duration knob (8h default if none is given), **clamped to the issued
  certificate's real `NotAfter`**, so a token never outlives the credential minted with it
  (`tokenDuration`, `success.go:37`; [certificate-renewal](./certificate-renewal.md)).
  It carries `principal`, the kind of identity, which each login sets in
  `encode.Extras.Principal`: `human` for basic, LDAP, OAuth, OIDC and step-up, and the
  mapping's kind for a service. `successBody` refuses to sign without a known one
  (`500 IssuanceFailed`), so a login can't issue a token that omits it.
  A step-up token also carries the OIDC `auth_time` claim (`encode.Extras.AuthTime`):
  the verified ID token's `auth_time`, never `iat` or the request time. `checkStepUp`
  refuses an ID token with none, or more than 5 seconds ahead of authn's clock (the
  skew plumbing's `CreateToken` allows between `auth_time` and `iat`), as
  `403 StaleAuthentication` before any credential is issued; should `CreateToken`
  refuse it anyway, `Success` answers `500 IssuanceFailed` with a body and the route
  logs "step-up access token creation failure". The token of an ordinary OIDC sign-in
  carries `auth_time` when the ID token has one; one more than 5 seconds ahead of authn's
  clock is left out (`signInAuthTime`) and the sign-in goes on. Other sign-ins carry none.
  An OIDC sign-in and a step-up also state **how** the person signed in, as
  `authentication_methods`: the methods the OIDCConfig's `spec.secondFactor` maps from the
  verified ID token, the names the audit record uses (`password`, `otp`, `security_key`,
  `external_idp`, `external_second_factor`). Three of them prove a second factor:
  `otp`, `security_key`, `external_second_factor`. No claim means the token doesn't say (no
  `spec.secondFactor`, or nothing in the ID token that it lists), **never "no second
  factor"**. `krateo:loa:2` alone is no proof of one either. A delegated token carries
  neither claim; an exchanged one (`POST /exchange`) keeps both.
  With `signIn.accountHash: true` the same two tokens also say which account signed in, as a
  hash (`encode.Extras.AccountHash`): see [`account_hash`](./jwt-jwks.md#what-a-token-looks-like).
- `/basic/login?d` instead returns the kubeconfig as a file download
  (`Content-Disposition`, `basic/login.go:94-96` → `encode/attach.go`).

### The break-glass exchange (`/pam/exchange`)

Served only when `--pam-credentials-namespace` (`AUTHN_PAM_CREDENTIALS_NAMESPACE`) is set, on the public
listener, for the person's own step-up token (`internal/routes/pam`). It is the issuing side of a pairing
with the hop that uses the credential; the hop does not trust authn's word, it re-reads the Grant itself.

Order of checks (each refusal is the cause of that name in [api](./api.md#pamexchange-failures)):

1. **The token.** `Authorization: Bearer`, verified against authn's current and previous keys (`token_missing`,
   `token_invalid`). The person is its `username`.
2. **Step-up and freshness.** The token must carry `krateo:loa:2`, the `principal` `human`, no `act` and an
   `auth_time`; else `stepup_missing` (a token issued before `auth_time` existed has none, and neither does a
   session token or a break-glass token, which has no groups). `now - auth_time > pam.stepUpMaxAge` (5m) is
   `stepup_stale`. `auth_time` is the ID token's, set by the step-up route, never `iat`.
3. **The Grant, read live**: a `get` on `grants.breakglass.krateo.io`, no informer, no cache. Not found is
   `grant_not_found`. Then, from that one read, in this order: `spec.requester` must equal the token's person
   (`requester_mismatch`); `status.revokedBy` empty and the phase not `Revoked` (`grant_revoked`); the phase not
   `Expired` and `now < status.expiresAt` (`grant_expired`); the phase `Active`, not being deleted, with a valid
   `expiresAt` (`grant_not_active`); `status.approvedBy` non-empty and not the requester
   (`grant_not_approved`, the four-eyes rule: the admission policy that stamps `approvedBy` is not trusted
   alone). No field is trusted by itself: a revoked Grant whose controller has not yet moved its phase is refused
   by `revokedBy`. A Grant with under 10m30s left and no credential Secret yet is `grant_expired` (a repeat exchange reuses the Secret and still gets a token), because the CSR API issues no certificate
   under 10 minutes and authn takes 30 seconds off the requested life for the signing.
4. **The token is signed** (before anything is stored, so a signing failure leaves nothing to clean up). Claims:
   `iss` `krateo.io`, `sub` = `username` = `krateo:pam:user:<username>` (the reserved prefix, fixed in code),
   `aud` `["krateo-pam"]`, `pam_grant` = the Grant's name, `principal` `human`, a random `jti`, `iat`/`nbf`/`exp`
   with `exp = now + min(pam.tokenTTL, expiresAt - now)`; **no `groups` claim and no `act`**, so a consumer that
   ignored the audience would still see a reserved principal with no groups. plumbing's `CreateToken` can neither
   omit groups nor carry `pam_grant`, so the exchange signs these claims itself (RS256, `kid`), like
   `CreateToken`; it verifies with `ValidateWithKeySource` like any authn token.
5. **The credential Secret** `pam-<grant>` in `pam.credentialsNamespace`, type `kubernetes.io/tls`, annotated
   `breakglass.krateo.io/grant-uid` (the live Grant's UID) and `breakglass.krateo.io/requester`. It is **created and
   never updated**. authn reads the Secret's annotations first, as metadata only (the data is never read): if it
   exists it is reused only when `grant-uid` equals the live Grant's UID, else `credential_grant_mismatch` (a Grant
   re-created over a surviving Secret; the break-glass controller cleans up, authn never deletes). If it does
   not exist, authn issues the certificate through the CSR API (CN `<certSubjectPrefix><username>`, O exactly one value,
   `<certGroupPrefix><grant>:<grant UID>` (the live Grant's `metadata.uid`, so a Grant re-created under the same name never re-binds an old certificate's group); requested life = time to `expiresAt` minus 30s, so notAfter stays at or before it; one
   that would outlive the Grant is refused `exchange_failed` and not stored) and creates the Secret. A create
   that loses a race (`AlreadyExists`) reads the winner and decides the same way. A repeat exchange therefore spends
   no certificate and mints only a fresh token.

The client of this exchange is `kubectl-krateo-pam` (`go/kubectl-krateo-pam`, with its own README): a kubectl
credential plugin that runs the step-up and the exchange, holds the tokens in one session process's memory and
hands `kubectl` only the grant-bound token. It uses `/oidc/stepup` and `/pam/exchange` as they are; the server
has no change for it.

`pam.certSubjectPrefix` and `pam.certGroupPrefix` must start with the reserved `krateo:pam:`, or authn does not
start. That prefix is reserved on every other path (logins, mappings, clients, delegation policies).

Audit: one `grant.exchange` record per exchange of a verified requester (`verb` create, object the
Grant, `subresource` credential, `krateo.audit.object_ref.uid` the Grant's UID), outcome success, denied or
failure. Since audit v0.20.0 every refusal has its own `denial_reason`, the cause's own name: `grant_not_found`,
`grant_expired`, `grant_revoked`, `grant_not_active`, `grant_not_approved`, `requester_mismatch`,
`credential_grant_mismatch`, `step_up_required` (for `stepup_missing`), `stale_authentication` (for `stepup_stale`)
and `invalid_request`. The record's body still ends with the cause (`break-glass exchange refused: <cause>`), a closed
set. The approver, `krateo.audit.approver.user.name`, is the live Grant's `status.approvedBy`: on a success always
(non-empty and not the requester's, by the checks above); on a `grant_not_approved` refusal only for a self-approval
(`approvedBy` equal to the requester), and absent when nobody approved; never on any other refusal or on a failure. A
value that is not printable text is omitted and marked `approver` in `krateo.audit.incomplete`. A verified requester
whose body is malformed (`invalid_request`) is recorded too: denied, `invalid_request`, its target the endpoint's
`url.path` (no query) and no `object_ref` or `k8s.*` key, since no Grant is named. A request that fails before the
token verifies has no requester and no record.

Log line (zerolog, joined to the audit record by `session.id`): a refusal is `warn` ("break-glass exchange
refused"), authn's own failure `error`, each with `error` (a fixed text), `code` and `cause`, never an identity,
a Grant name, a token or a credential; a success is `info` "break-glass token issued" with `outcome`, `reused`
and `expires`.

RBAC (chart, only with `pam.credentialsNamespace`): a ClusterRole `get` on `grants.breakglass.krateo.io`
(cluster-scoped objects), and a Role in the credentials namespace only: `get` and `create` on Secrets. Nothing
else: authn never updates or deletes a break-glass Secret.

The Role needs the credentials namespace, which another chart creates: without it the API server refuses authn's whole
release, and a new installation has no sign-in because of an optional feature. With `pam.createRole: false` the chart
renders neither the Role nor its RoleBinding, and the namespace's owner grants them:

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: {name: authn-credentials, namespace: <pam.credentialsNamespace>}
rules:
- {apiGroups: [""], resources: ["secrets"], verbs: ["get", "create"]}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: authn-credentials, namespace: <pam.credentialsNamespace>}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: authn-credentials}
subjects:
- {kind: ServiceAccount, name: <authn's ServiceAccount>, namespace: <authn's namespace>}
```

authn asks nothing about the namespace when it starts. While it, or the right to it, is missing, sign-ins work and an
exchange is answered `500` `exchange_failed`. To switch an installation over: first the owner's Role and RoleBinding,
**under names of their own** (not `<release>-pam-exchange`, the names this chart uses: Helm deletes those with the switch), then `pam.createRole: false`.

### The audience exchange (`/exchange`)

Served only when `--audience-exchange-file` (`AUTHN_AUDIENCE_EXCHANGE_FILE`, rendered by the chart from
`audienceExchange.audiences`) names at least one audience, on the public listener, for the person's own step-up
token (`internal/routes/exchange`). It reads and writes nothing in the cluster. It exists so a hop that must know
"this person authenticated again a moment ago" can be handed a token addressed to it alone. `kubectl krateo-pam replay`
(`go/kubectl-krateo-pam`) is a client of it, for the audience `krateo-pam-replay`.

Order of checks (each refusal is the cause of that name in [api](./api.md#exchange-failures)):

1. **The bearer.** Missing: `token_missing`.
2. **The token.** Verified against authn's current and previous keys, `exp` required, a `username` present;
   else `token_invalid`. From here the requester is verified, and outcomes are audited.
3. **The body.** One `audience`, form or JSON, not empty; else `invalid_request`.
4. **No `aud`.** A token that carries any `aud` is `stepup_missing`: only a person's own session or step-up
   token qualifies, never one already addressed to a hop (break-glass included).
5. **Step-up.** `krateo:loa:2` in the groups, `principal` `human`, no `act`, an `auth_time` no more than 5s ahead of authn's clock; else `stepup_missing`.
6. **The audience.** Not in the allow-list, or reserved (`krateo-pam`): `audience_not_allowed`.
7. **Freshness.** `now - auth_time` greater than THAT audience's `stepUpMaxAge`: `stepup_stale`.
8. **Signing.** A failure is `exchange_failed` (500), class-logged only. A token that expired in the instant
   between check 2 and signing is `token_invalid`.

The audience (6) is checked after 4 and 5, so only a person holding a step-up token can tell allowed from
disallowed audiences, and before 7, because the maximum age is the entry's own. A request for a reserved audience
is refused here whether or not the file could ever hold it (startup refuses a file that does).

The token: RS256 with authn's current key, `iss` `krateo.io`, `aud` exactly `[<audience>]`, `sub` and `username` the
input's `username` byte for byte, `groups` the input's, unchanged and in order (authn adds nothing, so there is no
`system:authenticated`), `principal` `human`, `auth_time` and `authentication_methods` the input's, `exp = now + min(ttl, input exp - now)`.
Never `act` and never `pam_grant`. The consumer reads `principal` = `human` as the signal; the
`krateo:principal:human` group is only one of the groups.

**The two windows.** The consumer applies its own maximum age to `auth_time`, so the smaller limit wins, and raising
`stepUpMaxAge` here does not lengthen the consumer's access. The window is measured from `auth_time`, not from
`iat`: a token issued 4 minutes after the step-up is usable for about 1 minute at a 5-minute consumer, whatever its
`exp`. The token keeps the username byte for byte, so a consumer that refuses a person replaying their own session compares usernames: it cannot tell one person signed in under two usernames.

Startup refuses the allow-list when an audience is empty, repeated, has whitespace, is reserved (`krateo-pam`, one
list in `exchange.ReservedAudiences`), or when a `ttl` or `stepUpMaxAge` is not positive and at most 15m (defaults
5m).

Logging: a refusal is a `warn` with the fixed text, `code` and `cause`; a success is `info` "audience token issued"
with `outcome`, the configured `audience` and `expires`. Never a username, a group, a token or the body. The audit
record (`krateo.action` `token.exchange`, an exchange of a person's own fresh credential for a short token bound to
ONE configured audience: no delegation, no mapping object) has `url.path` `/exchange` as its target and no
`object_ref` key, and `krateo.audit.token.audience` on an issued record and on an `audience_not_allowed` denial.

### Log level of a failed login

A failed login is logged at the level its status code implies: a refusal of the caller
(`401`/`403`, and any other `4xx`) at **warn**, authn's own failure (`5xx`) at
**error**. Routes that answer with `status.FromError(err)` log with
`status.LogFailure(log, err)` (`internal/status/log.go`), which picks the level from
the same code and adds `code` and `cause` (`details.causes[0].reason`) to the line.
So an alert on error-level logs fires for authn's failures, not for callers with a bad
or expired credential. Every login answers this way since #81, which replaced the oauth
and oidc `417`s: a refused authorization code is a `403` (`AuthorizationCodeRejected`,
warn), any other failed exchange a `500` (`TokenExchangeFailed`, error).

### Policy refusals and declared codes

The credential Secrets (`<user>-clientconfig`, `<user>-clientconfig-stepup`, a delegated
credential's) are written by authn, so an admission policy can refuse them. The one
classification is `policyRefusal` in `internal/helpers/kube/config/policy.go`, called by
`issue()` after the store's write, so every strategy, `/oidc/stepup` and `/delegate`
share it. An apiserver answer of `400`, `403` or `422` to the create or update (the
write's own answer, not a failed read of the Secret) becomes `status.PolicyRefused`: a
`CauseError` of `403` `CredentialRefused` whose text is fixed (a cluster policy refused
the credential). The apiserver's identity-free class from `kerr` (`Bad Request (400)`)
travels as `Private`, so the warn log line keeps it; this is also how an RBAC gap in
authn's own permissions is told from a policy. `status.IssueFailure` lets it through.

The declared code is read from the underlying `apierrors.APIStatus`
(`errors.As` through `kerr`'s wrapper), by `DeclaredCode`: the first
`[krateo:<code>]` in the Status message with `<code>` being
a DNS label (1 to 63 lowercase letters, digits or `-`, starting and ending with a letter or digit). It rides `CauseError.Declared`, is answered as
`details.causes[0].policyCode` and logged as `policyCode`. It is the only text of the message
that goes anywhere; `kerr` still never repeats the webhook's text. The audit record is
unchanged: the audit module has no denial reason for this (the closest,
`invalid_request`, would misname it), so it stays `failure` with the apiserver's status
code.

### How a pod stops
When Kubernetes tells a pod to stop, authn answers requests for 5 seconds more (`stopServers`, `listeners.go`): Kubernetes takes the
pod out of its Services at the same moment, and requests still reach it until every node knows. `/health` answers `503` from the
signal on. Then authn stops accepting and finishes the requests it has, all within 30 seconds of the signal, and delivers the audit records, metrics and traces that still wait, for up to 20 seconds more. The chart gives the pod 60 seconds (`terminationGracePeriodSeconds`). The leader's
work ends at the signal, so another replica takes over at once.

### The running line

Every authn pod writes this line when it is ready, and then once an hour (`runningline.go`):

```json
{"level":"info","service":"authn","version":"0.105.0","kid":"krateo-authn-key-1","keyThumbprint":"NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs","uptimeSeconds":3600,"time":1798300800,"message":"authn is running"}
```

authn writes no line for a successful sign-in (the audit record says it), so a quiet authn and one whose log no longer
arrives look the same without it. An alert can count the lines per pod.

- `kid` is the key ID in the header of every token (`jwt.kid`). `keyThumbprint` is the signing key's own fingerprint: the
  JWK SHA-256 thumbprint (RFC 7638) of the public key. The `kid` is a setting and can stay the same when the key changes;
  the thumbprint can't.
- `uptimeSeconds` is the time since the pod's first running line, which has `0`. `time` is in Unix seconds.
- The message and the names of the fields don't change without a note in the [log](./log.md).

### No identity in a log line

No log line names an identity: not a username, an OIDC `sub`, an LDAP DN, a claim, an
email, a delegation's subject or actor, a person's groups (counted, never listed), nor
an object named after a user (Diego, 2026-11-12). The one exception is an ID token's
`iss` on an `IssuerMismatch`: it names the IdP, which is configuration, not a person.
Config names (an OIDCConfig's, a RESTAction's) and the IdP's URLs are configuration too.

- **authn's own errors**, which `status.LogFailure` logs and the caller is often
  answered, say what failed, not who. A group refusal names the rule (`system:`,
  `krateo:`, `krateo:loa:` prefix), not the group.
- **The apiserver's errors** about a session or step-up Secret, a basic User or its
  password Secret, a ServiceAccount mapping, a CSR or the RBAC bindings are wrapped as
  `<operation>: <reason> (<code>)` (`internal/helpers/kube/kerr`). Only a reason
  Kubernetes defines is repeated (an admission webhook can answer any text); a request
  that got no answer is described by its cause's kind, never by its URL.
  `apierrors.IsNotFound` and the status code still work through the wrapper.
- **A CSR that never got its certificate** is described from the CSR's state: timed
  out, deleted, replaced, denied or failed. client-go's text, which names the CSR and
  quotes the approver's message, is dropped.
- **Text other systems write** never reaches a line: an LDAP server's diagnostic message
  (only the result code, e.g. `LDAP result 49 (Invalid Credentials)`), an IdP's
  `error_description` and token-endpoint body (only a registered OAuth `error` code,
  e.g. `invalid_grant`), snowplow's message (only its code, and its reason when that is
  one of Kubernetes' own StatusReasons, else `unknown`). The
  TokenReview's `status.error` goes in `CauseError.Answered`: the caller is answered it,
  no line carries it.
- **Every line of a request carries its `session.id`**, the issuance's included: a route
  hands the generator its logger (`kubeconfig.Logger`), so the name guard's, the
  generator's and the CSR's lines join the request's audit record, where the identity
  is. A `session.id` is accepted only in audit's `session_id` format (audit#32): 1 to 128
  of `[A-Za-z0-9._-]` (`audit.ValidSessionID`, audit v0.11.0, the check audit's own
  `Check` enforces); `auditlog.Middleware` replaces any other
  inbound value with a minted one, so neither a log line nor an audit record's join key
  is a caller's free text.
- CSR lines name the CSR by its UID (`csr.uid`): its name starts with the username, and
  the apiserver truncates a long one before its suffix. The backfill, the step-up
  sweep and the credential strip name a Secret by its UID (`secret.uid`).

The sentinel tests sign in with identities that carry a marker (`internal/logtest`) and
fail if one reaches a line: each login, `/delegate`, the name guard, the generator (CSR
and Secret failures, a username longer than a CSR's name keeps), the backfill and the
step-up sweep, on the success, refusal and failure branches they drive. They cover the
branches they drive, not every line authn can log.

### Login inputs per strategy

- **basic** — HTTP `Authorization: Basic` header; `401` `MissingCredentials` with
  `WWW-Authenticate` if absent. Password compared in constant time (SHA-256 digests, `subtle.ConstantTimeCompare`) against the plaintext in the Secret
  keyed by `User.spec.passwordRef` (`validate`, `basic/login.go`). An unknown user and
  a wrong password are the same refusal, `403` `InvalidCredentials`, with a
  byte-identical body; the real reason is logged only (`status.RefusedPrivately`). The
  password is checked first: the right password of a `User` with `spec.disabled: true`
  is `403` `UserDisabled` (nothing issued, no Secret written), a wrong one stays
  `InvalidCredentials`, so a disabled user can't be told from an enabled one without
  the password. A
  User or Secret authn can't read, or a Secret that is missing or lacks the key, is a
  `500` with its
  cause (`UserLookupFailed`, `PasswordLookupFailed`, `PasswordSecretMissing`). Every
  failure is a `Status` with `details.causes[0].reason` ([api](./api.md)).
- **serviceaccount** — HTTP `Authorization: Bearer <projected SA token>`; `401` with
  `WWW-Authenticate: Bearer` if absent (`serviceaccount/login.go:76-81`). The token
  is validated via the Kubernetes `TokenReview` API: authn submits it with the
  expected audience (default `authn`, `--serviceaccount-audience` /
  `AUTHN_SERVICEACCOUNT_AUDIENCE`) and requires `status.authenticated == true`
  **and** the audience to be echoed back (`serviceaccount/login.go:118-136`). It then
  parses the authenticated `system:serviceaccount:<ns>:<name>` username and looks up
  a `ServiceAccount` mapping whose `spec.serviceAccountRef` matches that SA, **in the
  authn operator namespace** (`resolvers.ServiceAccountForSA`). No mapping → `403`
  (the allowlist); an SA matched by more than one mapping → error (ambiguous). On
  success authn issues the standard kubeconfig + JWT with username = the mapping's
  `metadata.name`, groups = `spec.groups`, and `displayName` from the mapping. A
  refused caller (token not authenticated, wrong audience, not an SA, no or ambiguous
  mapping) gets `403`. A failure on authn's side (TokenReview call, mapping list,
  clientconfig or JWT issuance) gets `500`. Every failure, including the
  missing-bearer `401`, is a JSON `Status` whose `details.causes[0].reason` names the
  cause (`status.FromError`, `internal/status`; [api](./api.md)).
- **ldap** — `?name=<LDAPConfig>` + JSON body `{"username","password"}`
  (`ldap/login.go`). Past the `400`s for a missing `name` or a bad body, every failure
  is a `Status` with `details.causes[0].reason` ([api](./api.md)), classified in `getConfig` and `doLogin` (`ldap/support.go`):
  an unknown LDAPConfig → `404` `LDAPConfigNotFound` (was `417`); several matching
  entries → `300` `AmbiguousUser`; no matching entry, or the user's own bind refused
  (LDAP result 49, 48 or 53, or an empty password) → `403` `InvalidCredentials`, one
  byte-identical body with the real reason logged only.
  authn's side is a `500`: the LDAPConfig or its bind Secret unreadable
  (`LDAPConfigLookupFailed`), dial, StartTLS, a dropped connection or no answer in time
  (`LDAPUnavailable`: 10 seconds to connect, 20 for the whole exchange, so the caller is
  answered before the portal gives up), the `bindDN` bind refused or a user bind failing for another
  reason (`LDAPBindFailed`), the user or group search failing, e.g. `NoSuchObject` for
  a wrong `baseDN` (`LDAPSearchFailed`), and a `spec.groupSearch.filter` that isn't a
  usable template (`LDAPConfigInvalid`).
  After the user's bind, the groups come from a second search configured by
  `spec.groupSearch` (#72; [api](./api.md#ldap-group-search)): under
  `groupSearch.baseDN` (default `spec.baseDN`), with `groupSearch.filter` rendered as a
  Go `text/template` whose `.DN` (the DN the user bound as) and `.Username` (the login
  name) are `ldap.EscapeFilter`-escaped (default
  `(|(member={{.DN}})(uniqueMember={{.DN}}))`), keeping each entry's
  `groupSearch.nameAttribute` (default `cn`, matched case-insensitively; an entry
  without it is skipped). `getConfig` parses the template and checks a sample
  rendering with `ldap.CompileFilter`, so a bad one fails before authn dials the server.
  The user's groups are exactly the names found, in order, each once (`groupNames`),
  through `userinfo.NewDefaultUser`, which drops reserved `krateo:loa:` names; the user
  entry's `ou` is no longer read. The user search asks only for `uid`, `cn` and `mail`,
  the attributes `ldapEntryToUserInfo` reads; it used to ask for `userPassword`,
  `memberof`, `ou` and `o` too, so a bind DN allowed to read password hashes received
  them on every login. Before #72 the filter was hardcoded to
  `(uniquemember=uid=<username>,dc=example,dc=com)`, so outside that one directory
  layout every login got no groups, and a user entry's `ou` values, when it had any,
  were its groups instead.
- **oidc step-up** — `POST /oidc/stepup?name=<OIDCConfig>`, with the same headers as
  the OIDC login (#49). It runs the same flow as `/oidc/login` (`authenticate`,
  `oidc/login.go`), then `checkStepUp` (`oidc/stepup.go`):
  - `spec.stepUp` is set;
  - the ID token's `acr` is listed;
  - `auth_time` is within `maxAge`.

  `acr` and `auth_time` come only from the validated ID token; the RESTAction can't set
  them. The identity gains `krateo:loa:2` and `krateo:principal:human`
  (`userinfo.NewStepUpUser`, with `NewHumanUser` the only ways to get a reserved group), and `GenerateStepUp` stores it as
  `<user>-clientconfig-stepup` with `ttl`. The JWT carries the same groups and ends
  with the certificate. The user's `<user>-clientconfig` is never written, so their
  normal session is unchanged. Expired step-up Secrets are deleted by the leader-only
  sweep (`internal/stepupsweep`): every 5 minutes, 5 minutes after the certificate's
  `notAfter`, read from the certificate itself, with UID and resourceVersion
  preconditions so a step-up that rewrote the Secret keeps it.
- **oauth** — `?name=<OAuthConfig>` + `X-Auth-Code` header (`oauth/login.go`), and
  optionally `X-Code-Verifier`, forwarded as the PKCE `code_verifier`
  (`oauth2.VerifierOption`) exactly as on oidc; before, `/oauth/login` dropped it, so a
  client that sent a `code_challenge` got every exchange refused.
  Code is exchanged via `golang.org/x/oauth2`; token type must be `bearer`, compared
  case-insensitively (RFC 6749 §7.1), when a RESTAction is configured. A failed exchange is classified by `classifyExchange` →
  `codeexchange.Refusal` (`internal/helpers/codeexchange`): the token endpoint's
  `error` `invalid_grant`, or GitHub's `bad_verification_code` (answered with HTTP
  `200`, which `x/oauth2` still reports as a `RetrieveError`), is `403`
  `AuthorizationCodeRejected`; anything else is `500` `TokenExchangeFailed`. The log
  gets the status and the `error` code (a registered one, else a placeholder), never the
  `error_description` or the body (`codeexchange.Refusal`). Every failure is a
  `Status` with a cause ([api](./api.md#oauthlogin-failures)).
- **oidc** — `?name=<OIDCConfig>` + `X-Auth-Code` header (a missing one is `400`
  `MissingAuthorizationCode` before any lookup), and
  `X-Code-Verifier` (required: a missing or empty one is `400` `MissingCodeVerifier`
  before the IdP is called). Code is POSTed to the token endpoint, with the PKCE
  `code_verifier` (RFC 7636). authn doesn't generate PKCE
  itself: the client that builds the authorization request adds the
  `code_challenge`, keeps the verifier, and sends it back in `X-Code-Verifier`; ID-token claims (`preferred_username`, `name`, `picture`, `email`,
  `groups`) are read, and the UserInfo endpoint is called only for the claims the ID
  token omits. `groups` is never sourced from UserInfo. Every claim is read with
  `stringClaim`/`stringListClaim` (`oidc/support.go`): absent or `null` is omitted (and
  asked of UserInfo), any other wrong type is `403` `IDTokenInvalid` from the ID token
  and `500` `UserInfoFailed` from UserInfo. Unchecked type assertions used to panic the
  request, and net/http then dropped the connection without answering.
  Before any claim is read, the ID token is validated (`validateIDToken`,
  `oidc/idtoken.go`, #50): `iss` must equal the expected issuer, `aud` must contain
  `clientID` (and `azp` must equal it when there are several audiences), and `exp`
  must not be more than 1 minute past. The expected issuer is the discovery document's
  `issuer` when `discoveryURL` is set (a different `spec.issuer` is a conflict),
  otherwise `spec.issuer`. With neither, every login is refused with `500`
  `IssuerUnknown`, and authn logs a warning naming the config at startup. The signature
  is **not** checked: the token comes back-channel, directly from the configured token
  endpoint over TLS, which OIDC Core §3.1.3.7 accepts in place of it. A confidential
  client authenticates that exchange with its secret; every login, public or
  confidential, also binds it to the sign-in with the PKCE verifier, which it must send. A non-`200` from the token endpoint is classified like oauth's
  (`codeexchange.Refusal` on its JSON `error`), and `getConfig` (`oidc/support.go`)
  gives every config failure its cause: `404` `OIDCConfigNotFound`, `500`
  `OIDCConfigLookupFailed`, `OIDCDiscoveryFailed` (`resolvers.ErrDiscoveryFailed`),
  `OIDCConfigInvalid` (`resolvers.ErrEndpointsMissing`, `resolvers.ErrCAInvalid`), `ClientSecretLookupFailed`.

## CRDs it reads

authn owns six namespaced CRDs (group `*.authn.krateo.io`, version `v1alpha1`),
rendered under `crds/`. Five configure it, and a request only **reads** them; the sixth is [`Person`](#the-person-object). The leader writes two conditions, for
people to read: `NameAvailable` on a `User` ([api](./api.md#is-a-users-name-its-own)) and
[`ConnectionEncrypted`](#is-the-connection-encrypted). authn resolves the objects **in its operator namespace**
(`POD_NAMESPACE`, `internal/helpers/kube/util/util.go:23-38`).

### Secrets the objects refer to
A Secret reference in a sign-in object (`User` `spec.passwordRef`, `LDAPConfig` `spec.bindSecret` and `spec.tlsCA`,
`OAuthConfig` `spec.clientSecretRef`, `OIDCConfig` `spec.clientSecret` and `spec.tlsCA`) must name authn's own namespace.
With another namespace, or an empty one, the Secret isn't read (`secrets.GetReferenced`) and every sign-in with that object
is a `500`: `PasswordSecretMissing`, `LDAPConfigInvalid`, `ClientSecretLookupFailed` (`OAuthConfig`) or `OIDCConfigInvalid`.
The answer says only that the object can't be used. The log line's `reason` names the field, and the object, except a
`User`: its name is the person's. Other objects aren't affected. `GET /strategies` leaves out an `OIDCConfig` only if
it needs the `tlsCA` in question to read the discovery document. The Secrets named in the chart's values
(`oauthClients`, `pam.credentialsNamespace`) may be in other namespaces.

### `User` (`basic.authn.krateo.io`) — `apis/authn/basic/v1alpha1/types.go`
- `spec.passwordRef` (`SecretKeySelector`, required) — Secret holding the password.
- `spec.displayName`, `spec.avatarURL` (both required by the CRD schema),
  `spec.groups[]` (optional).
- `spec.disabled` (`bool`, optional, default false) — while true, `/basic/login`
  refuses the user's new sign-ins (`403` `UserDisabled`); the password Secret is kept,
  and setting it back to false (or removing it) restores sign-in. It stops **new**
  sign-ins only: credentials already issued stay valid until they expire (revocation
  is tracked in #192). SSO users are disabled at their identity provider, not here.

### `ServiceAccount` (`serviceaccount.authn.krateo.io`) — `apis/authn/serviceaccount/v1alpha1/types.go`
The intra-service-auth exchange allowlist; `metadata.name` is the issued username
(like `User`).
- `spec.serviceAccountRef` (`ObjectRef {namespace,name}`, required) — the Kubernetes
  ServiceAccount allowed to exchange its (audience-bound) token for this identity.
  The CR's existence is the allowlist: an SA with no matching CR cannot exchange.
- `spec.groups[]` (optional) — become the issued cert's `O=`, so standard Kubernetes
  RBAC bound to these groups scopes the identity; authn never authors RBAC.
- `spec.displayName` (optional).
- `spec.delegation` (optional) — `allowed: true` lets the service exchange a person's
  authn JWT at `POST /delegate`, and `maxDepth` (default 3, 1–8) caps the actor chain,
  its own link included. Omitted or `allowed: false`: `403 DelegationNotAllowed`.
  `subjectTokens[]` {`oidcConfig`, `audiences[]`} (#155) lets it exchange an identity
  provider's access token (`subject_token_type` `…:access_token`) from a listed
  OIDCConfig in authn's namespace: the token must verify against that provider's JWKS
  (an RS256 signature naming a `kid`, `iss` exactly, an `iat` not in the future, an unexpired `exp`, an
  `aud` the entry lists, a `sub`) and be an access token (header `typ: at+jwt` per RFC
  9068, or claim `typ: Bearer` as Keycloak marks them; never an ID or refresh token). A
  `kid` the provider's key set lacks is `SubjectTokenInvalid` when the set was read after
  the request arrived (plumbing's `jwtutil.NotPublishedSince`, which trusts no claim) or
  after the token's `iat` (`jwtutil.NotPublished`); a set read before both, which the key
  source's 30-second refresh floor kept from refetching, can't decide it, and neither can
  a provider whose keys can't be fetched: `503 SubjectKeyUnavailable`, retry (Diego,
  2026-11-14), with `Retry-After` set to when the key source may fetch again
  (plumbing's `JWKSKeySource.NextRefresh`). The first listed OIDCConfig whose issuer
  matches is used, and those after it aren't resolved, so list one OIDCConfig per issuer.
  One that can't be resolved before the match is skipped (and logged); only when none
  issued the token does it fail: `503 SubjectKeyUnavailable` with `Retry-After` when every
  such provider is merely unreachable (connection failure, timeout, 5xx or 429 on
  discovery, `resolvers.ErrProviderUnavailable`), as for keys that can't be fetched, so an
  outage answers the same whichever cache is warm; `500 IssuanceFailed` when one is
  misconfigured. An OIDCConfig with `restActionRef` is refused (`500`): an
  exchange doesn't run that RESTAction, so it would map the person differently from their
  sign-in. The OIDCConfig is read on every exchange; its provider's discovery document is
  cached 5 minutes (30 seconds after a failure), fetched once for concurrent exchanges,
  cut off after 10 seconds (sign-ins too) and read up to 1 MiB. The person is mapped as `/oidc/login` maps an ID token (username from
  `preferred_username`, groups from `groups`, claim `["oidc", iss, sub]`). First, the
  subject must be a **person**: the token must carry its user session (`sid`), or it is
  `403 SubjectNotAPerson` (authn#165). A service account's client-credentials token has
  none; the username can't tell them apart (a real user may be named
  `service-account-…`), and neither can `client_id`, which RFC 9068 puts on every access
  token. Then
  `config.VouchForExchange` runs a sign-in's identity checks (no `system:` or `krateo:`
  group, the OIDCConfig's `allowedGroups`, a name that isn't reserved and, with exact
  naming, is issuable) and then the **claim-first rule**: the username's credential
  Secret (the same Secrets the name guard reads) must already carry exactly this claim.
  An exchange never writes a session Secret, so it never claims a name: no Secret is `403
  SubjectNotSignedIn` (sign in to the portal once), another identity's claim or a
  pre-claims Secret is the opaque `403 UsernameUnavailable`. `audiences[]` lists what the
  issued token's `aud` may be, through RFC 8693's `audience` parameter (at most one; a
  malformed one is `400 InvalidRequestBody`, an unlisted one `400 InvalidTarget`). Each
  audience is audit's `token_audience` format, which the CRD's CEL rule mirrors.
  `audienceRequired` refuses an exchange that names none (`400 InvalidTarget`), so the
  service never holds a token every other service accepts. `subjectAudiences[]` are the
  service's own names: an authn token with an `aud` that lists none of them is `403
  SubjectAudienceNotAllowed` (`jwtutil.WithAudience`), so a token one service accepts is
  never turned into one for another by a service it isn't for. A token with no `aud`,
  which every sign-in's is, is exchanged as before. The refusal verified the token, so its
  record names the person (`on_behalf_of`); its denial reason is `audience_mismatch`
  (audit v0.17.0), not `subject_token_invalid`, which is a token that didn't verify.
  The subject token is verified against authn's current and previous keys
  (`delegate.keySet`). The issued token keeps the subject's `username` and `groups`,
  minus reserved ones, and its `principal`, adds `act` (`plumbing/jwtutil.Actor`) with
  this service's `principal`, and lives `min(15m, subject exp)`, and never past its
  credential. It mints no kubeconfig. **Each token is issued with its delegated
  credential** (authn#167, Diego 2026-11-21). snowplow authorizes a delegated token by its
  username and groups and then calls the apiserver with a certificate. The person's
  session certificate carried the groups of their last sign-in (the ID token, after the
  RESTAction) and lived 24h, renewed only by a sign-in, so the two could disagree and an
  agent's calls failed a day after the person's last visit. Now `/delegate` mints, once
  every check has passed and unless the stored one covers the token (below), a certificate for exactly the token's username (CN) and groups
  (O), bound once in the handler so the claim and the certificate can't differ. The
  generator refuses a reserved group rather than dropping it. The certificate is requested
  for the token's lifetime (at least `config.MinCertDuration`, 10 minutes, the CSR API's
  minimum), and the token is clamped to its granted `NotAfter`. It is stored as
  `endpoints.DelegatedSecretName(username, act.sub, groups)`: one Secret per person, actor
  and set of groups, replaced by each new certificate (conditionally on the version read). The
  groups are the certificate's, which the reader's check compares with the token's. With
  one Secret per person and actor, a token a client still held was refused as soon as
  another sign-in of the person, with other groups, was exchanged through the same actor
  (Diego, 2026-11-24). Expired ones are deleted by the sweep, so a person's are bounded by
  the sets used in the last half hour. A Secret under the name that isn't this person's
  and actor's is never replaced. It carries the username, actor,
  strategy, groups, validity and claim annotations, and none of the labels the tenant
  policy selects sign-ins by. For an identity provider's token the strategy is `oidc` and
  the claim the one the claim-first rule vouched for. For an authn token they are read
  from the person's session Secret (`config.SessionIdentity`): no session Secret is `403
  SubjectNotSignedIn`, one recording no strategy `403 UsernameUnavailable`. Either path
  needs the session Secret to exist, never its certificate to be valid: authn never
  deletes a session Secret, and an expired session certificate is exactly what the
  delegated credential stands in for (pinned by
  `TestAnExchangeAdmitsAnExpiredSessionCertificate`). A credential
  that fails is `500 IssuanceFailed`, and no token is issued. Its write is its own audit
  record, `authn.delegate.credential`, next to the `authn.delegate` decision. The sweep
  deletes it once expired (`authn.delegate.expired`), as it does a step-up credential.
  **The stored credential is used again when it covers the token** (authn#321,
  `config.storedDelegated`): no certificate is requested and nothing is written. It must be
  valid now and last at least as long as the token to be issued, not as long as a new
  certificate would. It must be exactly this credential: the username, the actor, the set of
  groups with authn's marker, the strategy, the claim, the CA, the server address and the
  proxy are the same, and the key is the certificate's. And it must say when it was issued
  (`authn.krateo.io/issued-at`), which is not before the person's valid-after. In every other
  case, a read that fails included, a new certificate is requested. The write still never
  shortens a stored credential, with one exception: one that no token may be served by (ended,
  without an issue time, taken out, or with a certificate or key that isn't the token's) is
  replaced however long it lasts. A namespace-scoped identity gets a new certificate at each
  grant. What the caller gets is the same either way: the same groups, and a token that never
  outlives its credential. The saving depends on the subject token's life: tokens of 15 minutes
  or more each end later than the certificate before, so each gets its own, unless
  `delegation.reuseMinRemaining` is set.
  authn's own checks run on every exchange. **A cluster's admission policy on certificate
  requests is met only when a certificate is requested**, and one on Secrets only when the
  Secret is written: a policy that starts to refuse a person doesn't stop exchanges the stored
  credential covers, until its certificate ends. To stop them at once, end the person's sign-in
  or block the person.
  Right before the token is signed, a stored credential is held to the person's valid-after
  again, with its own issue time. If only the credential was ended meanwhile (an "end" with a
  `before` between the two), the exchange asks for another, up to 3 times in all, then answers
  `503 IssuanceFailed`.
  **A token that ends with the stored credential** (`delegation.reuseMinRemaining`, a duration
  such as `5m`; off by default): a stored credential that would do in every other respect, but
  ends before the token would, is used when it has at least this long left. No certificate is
  requested, and the token's `exp` is the certificate's end. With less left, a new certificate is
  requested, for as long as without the setting. Every other condition above is the same, the
  check right before the signing included, and nothing lives longer than without the setting.
  **Tokens can then be shorter than 15 minutes**, down to about this value, also when the subject
  token lasts much longer: a caller goes by `expires_in` (or `exp`) and exchanges again before
  the end, and never assumes a fixed life. The answer doesn't say which case it was. A token
  exchanged on ends no later than the token it was exchanged for, as always. Tokens for
  `tokenOnlyAudiences` have no credential, and namespace-scoped ones never use the stored one:
  neither changes, and nor does `/pam/exchange`. Exchanges at the same moment that find too little
  left each request a certificate, and the write keeps the one that lasts longest. If the
  signing of a token takes so long that it could end after its credential, the token isn't
  answered: `503 IssuanceFailed` with `Retry-After`.
  **Audit:** a stored credential used again writes no `authn.delegate.credential` record, since
  nothing was issued. The exchange has its `authn.delegate` record as always. The person's
  groups are in the record of the credential's issuance.
  **`tokenOnlyAudiences[]`** lists those of `audiences[]` whose tokens are issued without a
  delegated credential, for a target that makes no Kubernetes call for the person: such a
  call may find no certificate. It is no restriction: the same service's credential for the
  same person, issued with another token, serves this one too. No certificate is requested
  and no Secret is written. `config.CheckDelegated` runs the checks that `GenerateDelegated`
  runs before it mints, and an ended sign-in or a blocked person gets no token either. The
  cluster's admission policies don't see the exchange, since there is no certificate request
  and no Secret for them to refuse.
  **A token already issued isn't taken back by a sign-out or a block:** there is no Secret to
  delete. The target compares the token's `iat` with the person's valid-after
  (`endpoints.CheckValidAfter`), or it accepts the token until its `exp`, 15 minutes at most.
  **Audit:** the `authn.delegate` record is the same, with the person, the service and the
  audience. The person's groups are only in `authn.delegate.credential`, which is not
  recorded here. The setting is for a person's exchange, not for a namespace-scoped one,
  whose token always has its credential. The CRD's CEL rule refuses an entry
  that isn't in `audiences[]`, and an entry never allows an audience by itself.
- `spec.principal` (optional, `agent` | `controller` | `service`) — the kind of identity
  this service is, signed into its tokens as the `principal` claim
  (`serviceaccount.Principal`). Omitted: `service`.

  authn looks these up by `serviceAccountRef` in the **operator namespace**
  (`resolvers.ServiceAccountForSA`), not by name — a mapping's name is the issued
  username and need not equal the SA name.

  On every route that takes a ServiceAccount token (`/serviceaccount/login`, `/delegate`,
  `/usernames/*`, `/sessions/*`) a small index in memory (`resolvers.MappingIndex`), kept up to
  date by a watch, gives the mapping's name. The index holds only names and references, and
  it decides nothing: authn reads that mapping by its name and checks that it still
  references the caller. A list of the namespace decides in every other case: the index
  isn't filled yet, its watch is broken, it knows no mapping or several for the caller, or
  the mapping it names is gone or changed. So a mapping that is created, changed or deleted
  counts at the next login, and a broken watch only makes logins slower. One thing follows
  the watch: a second mapping for the same ServiceAccount makes the login ambiguous
  (`403 AmbiguousMapping`) once the watch has delivered it, normally at once; until then the
  login gets the first mapping. authn's start and readiness don't wait for the index. The log
  says `ServiceAccount mapping index ready` or `not ready`.

### `LDAPConfig` (`ldap.authn.krateo.io`) — `apis/authn/ldap/v1alpha1/types.go`
- `spec.dialURL` (required), `spec.baseDN` (required).
- `spec.bindDN` + `spec.bindSecret` (optional; omit **both** for an anonymous bind: the server
  must let anonymous clients search the entries and read `uid`, `cn` and `mail`, and the
  groups). A `bindDN` without a password is refused, `500 LDAPBindFailed`. The person's own
  password is always checked with a bind of their own.
- `spec.tls` (optional bool): `StartTLS` before any bind. The server's certificate is
  verified (#160; Diego, 2026-11-14) for the host in `spec.dialURL`, against `spec.tlsCA`
  when set, otherwise the system roots, TLS 1.2 or later. An `ldaps://` `dialURL` is
  verified the same way. Before #160, StartTLS skipped verification.
- `spec.tlsCA` (optional Secret key selector, #160): PEM certificate(s) of the CA that
  signs the server's certificate, trusted instead of the system roots. An unreadable
  Secret is `500 LDAPConfigLookupFailed`; a key holding no certificate is
  `500 LDAPConfigInvalid`. Both are found before any connection. A server whose
  certificate doesn't verify fails the handshake: `500 LDAPUnavailable`.
- `spec.groupSearch` (optional, #72) — the search for the user's groups: `baseDN`
  (default `spec.baseDN`), `filter` (a `text/template` over the escaped `.DN` and
  `.Username`; default `(|(member={{.DN}})(uniqueMember={{.DN}}))`), `nameAttribute`
  (default `cn`). An invalid `filter` fails every login with `500`
  `LDAPConfigInvalid`.
- `spec.groupPrefix` (optional; authn#258) — put in front of every group name the group
  search returns, **before any check**, so the certificate's `O`, the token's `groups`, the
  audit record and every refusal see the prefixed name: `/ldap/` turns `ops` into
  `/ldap/ops`. It must start and end with `/` and hold one or more segments of letters,
  digits, `.`, `_`, `:` and `-` (CRD pattern `^/([A-Za-z0-9._:-]+/)+$`, at most 63
  characters); one that doesn't fails every login `500 LDAPConfigInvalid`, as an apiserver
  that predates the pattern would let it through. A prefixed name can't equal a name the
  cluster binds for itself (those have no `/`), nor a reserved exact name
  (`groups.reserved`), so an LDAP directory can't hand a person one by coincidence. The
  RoleBindings that named the bare LDAP groups must be rewritten to the prefixed ones in the
  same change. Omitted: groups keep the name the search returned.
- `spec.graphics` (optional).
- `spec.listed` (optional boolean, default `true`; #186) — whether `GET /strategies`
  advertises the config. `false` leaves it out, step-up extensions included, so the
  portal shows no sign-in button for it (a test client, a service, a step-up-only
  client). `/oidc/login?name=` and `/oidc/stepup?name=` still serve it by name, and
  `allowedGroups`, `stepUp`, the RESTAction and the audit record apply as ever. Unset
  (an object stored before the field) reads as `true`. **Not a security control:** the
  config is only not advertised; a client that knows its name and the IdP's
  authorization URL can still use it. Admission is `allowedGroups`' job.

### `OIDCConfig` (`oidc.authn.krateo.io`) — `apis/authn/oidc/v1alpha1/types.go`
- `spec.clientID`, `spec.redirectURI`.
- `spec.clientSecret` (optional `SecretKeySelector`). Set, the client is confidential:
  the Secret must hold a non-empty value under the key, or every login fails `500`
  `ClientSecretLookupFailed`, and the token exchange sends it as `client_secret`.
  Omitted, the client is public (`oidcConfig.Public`, `oidc/support.go`): no
  `client_secret` is sent. Public or confidential, a login without `X-Code-Verifier` is
  refused `400` `MissingCodeVerifier` before the IdP is called (`doLogin`), for
  `/oidc/stepup` too.
- `spec.discoveryURL`, `spec.authorizationURL`, `spec.tokenURL`, `spec.userInfoURL`,
  `spec.additionalScopes`. With `discoveryURL` the document is read on every login
  (it supplies the issuer); its endpoints are applied only when some endpoint is unset.
- `spec.tlsCA` (optional Secret key selector, #296): PEM certificate(s) of the CA that signs the
  provider's certificate, trusted **instead of** the system roots for every call authn makes to it:
  discovery (sign-in, `/strategies`, `/delegate`), token, UserInfo, signing keys and end-session. Omitted, the system
  roots verify it. The certificate is always verified; there is no switch to turn that off. The Secret is
  read on every sign-in, so a new CA counts from the next one. A Secret that can't be read fails with
  `500 OIDCConfigLookupFailed`, a key without a certificate with `500 OIDCConfigInvalid`, never with a
  fall-back to the system roots. With `tlsCA` set, link-local and cloud-metadata addresses are refused as
  the provider's address (plumbing `dialguard`). `OAuthConfig` has no such field. An `authn-crds` older
  than the field drops it, and the sign-in then fails with `500 OIDCDiscoveryFailed`.
- `spec.allowedGroups` (optional) — when non-empty, a user is admitted only if their
  final groups (ID token or RESTAction, reserved `krateo:loa:` groups already stripped)
  include at least one entry. Anyone else gets `403 GroupNotAllowed` at `/oidc/login` and
  `/oidc/stepup`, and nothing is minted. Empty: everyone the IdP authenticates is
  admitted and RBAC alone decides. It's defence in depth on top of the IdP's own gate,
  e.g. a per-child Keycloak client admitting `child:<name>:member`.
  Entries match exactly, as the groups are sent: with Keycloak's group mapper at full path,
  list `/admins`, not `admins` (see the gotcha "Full-path groups").
- `spec.onlyAllowedGroups` (optional, default `false`) — issue only the admitted groups. `true`
  gives the identity those of the person's final groups (ID token, then RESTAction) that are in
  `spec.allowedGroups`, compared exactly and in the person's order, and no others. One function does it
  for `/oidc/login`, `/oidc/stepup` and `/delegate` with the provider's access token, **before every
  other check**: system groups, `groups.reserved`, `groups.requireFullPath` and
  `secondFactor.requiredGroups` see only what is issued, so a group that isn't issued isn't judged. If
  nothing is left, the person is refused `403 GroupNotAllowed` as ever. The Secret's groups annotation,
  the certificate's `O=`, the token, the answer's groups and the audit record all show the filtered
  list; authn's own marks (`krateo:principal:human`, `krateo:principal:delegated`, `krateo:loa:2`) are added after
  it and stay. The log says how many groups were left out (`groupsLeftOut`), never which. It needs at
  least one `allowedGroups` entry: the CRD refuses `true` without one, and an object that bypassed the
  schema fails every sign-in with `500 OIDCConfigInvalid`. Not affected: `/delegate` with authn's own token
  (it carries the filtered list already), basic, LDAP and OAuth.
- `spec.stepUp` (optional) — enables `POST /oidc/stepup` (#49): `acrValues` (≥1, the
  `acr` values that prove LoA2; each non-empty and without whitespace), `maxAge` (default 5m, how recent `auth_time` must be), `sendMaxAge` (default `true`; `false` leaves `max_age` out of the step-up request only),
  `ttl` (default 15m, ≥10m, the step-up credential's requested lifetime, never
  renewed).
- `spec.issuer` (optional) — the ID token's expected `iss`. Required without
  `discoveryURL`; with it, must equal the discovered issuer or be left empty.
- `spec.secondFactor` (optional, authn#255) — `stepUp` (`Require` by default, or `Record`), `claim` (default `amr`) and `methods`, a list (1 to 16 entries, at least one of them `otp`, `security_key` or `external_second_factor`: a block that can never prove a factor is refused by the CRD and is `OIDCConfigInvalid` in code) of `{value, method}`: `value` is what the provider sends
  (unique, 1 to 256 characters, no whitespace: some providers send URNs), `method` one of `password`, `otp`, `security_key`, `external_idp`, `external_second_factor`. Without it the
  OIDCConfig proves nothing; with it step-up also needs a proving value. See [the second factor](#the-second-factor-secondfactorrequiredgroups-authn255).
- `spec.restActionRef` (optional `ObjectRef` — enrich the identity via snowplow).
- `spec.graphics` (optional).

### `OAuthConfig` (`oauth.authn.krateo.io`) — `apis/authn/oauth/v1alpha1/types.go`
- Inlines the base `ConfigSpec` (`apis/authn/oauth/types.go`): `spec.clientID`,
  `spec.clientSecretRef`, `spec.authURL`, `spec.tokenURL`, `spec.redirectURL`,
  `spec.scopes[]`, `spec.authStyle` (optional int; `0` = auto-detect how creds are
  sent).
- Adds `spec.restActionRef` (functionally required — OAuth2 returns no user info, the
  RESTAction compiles the identity) and `spec.graphics` (optional)
  (`v1alpha1/types.go:9-14`).

### Is the connection encrypted?

`OIDCConfig`, `OAuthConfig` and `LDAPConfig` say in their status whether the addresses in the spec that authn itself
calls are encrypted (`internal/connectionstatus`):

```
kubectl get oidcconfigs.oidc.authn.krateo.io,oauthconfigs.oauth.authn.krateo.io,ldapconfigs.ldap.authn.krateo.io -o wide
```

**It is information only. Nothing is refused because of it, and no sign-in reads it.**

| `ConnectionEncrypted` | Reason | Meaning |
|---|---|---|
| `True` | `Encrypted` | Every address below that is set uses TLS |
| `False` | `NotEncrypted` | At least one doesn't: `http://`, or `ldap://` without `spec.tls: true`. The message names the fields |
| `Unknown` | `AddressNotRecognized` | An address has no host or another scheme (`ldapi://` for example), or isn't a URL |
| `Unknown` | `NoAddress` | None of the addresses is set |
| absent | | Not known yet, or `authn-crds` is older than the condition |

| Kind | Addresses that count |
|---|---|
| `OIDCConfig` | `discoveryURL`, `tokenURL`, `userInfoURL`, and with `providerSignOut` also `endSessionURL`, which authn then calls |
| `OAuthConfig` | `tokenURL` |
| `LDAPConfig` | `dialURL`; with `spec.tls: true` an `ldap://` address counts as encrypted, because StartTLS comes before any bind |

- An address that only the browser opens doesn't count: `authorizationURL`, `authURL`, the redirect addresses, and
  `endSessionURL` without `providerSignOut`.
- Only what the object holds is looked at, and nobody is called. **The endpoints that come from the discovery document,
  the signing keys' address among them, are not checked**: `True` says nothing about them. Nor is the API that a
  `restActionRef` calls, or whether the server's certificate can be verified.
- The message names fields and never repeats an address, which may hold a user name and password.
- The replica that holds the renewal Lease looks once a minute, in authn's namespace: one list per kind, and a write only
  when the condition or the object's generation changed. An `authn-crds` without the status subresource costs one refused
  request per kind and minute. The log line `sign-in configurations checked for encryption` has the numbers, only when they change.

Shared types (`Graphics`, `ObjectRef`, `SecretKeySelector`) — `apis/core/core.go`; the status of the
three kinds — `apis/core/connection.go`.

## Integration contracts

### Kubernetes CSR API (the cluster)
On every successful login (and step-up) the generator creates a `CertificateSigningRequest`, named `<username>-<random>` and deleted once its certificate is read, with
signer `kubernetes.io/kube-apiserver-client` and **self-approves it**
(`config/gen.go:36-68`, `certs.go:171-173`). This requires the broad CSR RBAC the
chart installs (create / get / list / watch / approve / delete / update on
`certificatesigningrequests`, plus `approve` on the signer — see
`helm/authn/templates/clusterrole.yaml`; `manifests/rbac.csr.yaml` is the dev-cluster
equivalent). authn then watches the CSR, so the login continues as soon as the signer
issues the certificate; a denied or failed CSR ends it at once. The wait ends 10 seconds
before the listener that took the request stops accepting its answer (`internal/answerby`):
40 seconds after the request arrived on the public and edge listeners, 10 on the internal
one. The caller is then answered `503 SignerTimeout` with `Retry-After`, the CSR is deleted
and nothing is stored ([below](#no-certificate-in-time)). The minted cert's CN = username and O = groups become the caller's
Kubernetes identity.

### No certificate in time

When the wait for a certificate ends, authn reads the CSR once more, for 2 seconds at most (`internal/helpers/kube/certs.go`):

- It still waits for its signer: the answer is `503` with the cause `SignerTimeout` and `Retry-After: 5`, on every route that
  issues a certificate: the logins, `/oidc/stepup`, `/serviceaccount/login`, `/delegate`, `/delegate/token` and `/pam/exchange`.
  `/token` answers `503 temporarily_unavailable`, in RFC 6749's format, with the same `Retry-After`. A redirect sign-in starts over,
  since its code is used up.
- It has its certificate by now: the request goes on with it.
- It was denied, failed, deleted or replaced, or the apiserver doesn't answer: `500 IssuanceFailed`
  (`exchange_failed` on `/pam/exchange`), as without a timeout.

A request that has no time left before a CSR is created is `500 IssuanceFailed` too: the signer was never asked. The audit
record of a `SignerTimeout` is a `failure`, as for every issuance that fails, with `error.type` `signer_timeout`, which no
other record of authn has ([audit records](#audit-records)).

Two counters say how often it happens. They are exported with the other metrics (`OTEL_METRICS_ENABLED`), have the unit
`{request}` and one attribute, `listener`: `public` (the public and the edge listener, with or without TLS) or `internal`. Both
start at 0 for both listeners.

| Metric | Counts |
|---|---|
| `authn.certificate.issued` | Certificates the signer issued for a request |
| `authn.certificate.wait.timed_out` | Requests answered for want of a certificate in time (`SignerTimeout`) |

authn's own certificate, which no request waits for, is in neither. The log has a line for it too (`internal/issuance`):

```json
{"level":"warn","service":"authn","cause":"SignerTimeout","waited_seconds":40,"count":3,"issued_last_minute":12,"time":1798300800,"message":"certificate not issued in time"}
```

- `count` is the number of timeouts since the last such line, and `waited_seconds` the longest wait among them.
- `issued_last_minute` is how many certificates this process got for requests in the last 60 seconds: any number but 0
  means that the signer works and is behind. 0 says so of this process only: with several copies of authn, look at all of them.
- A process writes one line in 10 seconds at most. The timeouts of these 10 seconds are written when they end, or when the process
  stops.
- The line names nobody. Each request also has its own error line, with its `session.id`.
- The message and the names of the fields don't change without a note in the [log](./log.md).

### Too many sign-ins at a time

`signInLimit` (off by default) bounds how many sign-ins one pod works on at a time (`internal/signinlimit`). One more is
answered at once: `503` with the cause `SignInLimitReached` and `Retry-After: 5` (`/token`: `temporarily_unavailable`). Nothing
is checked, asked of an identity provider, or stored for it, and the code of a redirect sign-in is not used up.

- People (`/basic/login`, `/ldap/login`, `/oauth/login`, `/oidc/login`, `/oidc/stepup`) and services (`/serviceaccount/login`,
  `/delegate`, `/delegate/token`, `/token`) have a limit each, so neither takes the other's places. All listeners of a pod share them.
- Never limited: `/health`, `/strategies`, the keys, every sign-out and ending of a session, the `/usernames` routes,
  `/exchange` and `/pam/exchange`. The sign-in and the step-up before a break-glass exchange do count.
- A sign-in holds its place until it is answered, also while authn waits for the identity provider or the cluster's signer. Its
  body is read before it takes one (up to 1 MiB).
- The limit doesn't tell callers apart: whoever sends many requests, also with wrong passwords, takes places from others.
  Limit requests per client in front of authn.

To choose it, multiply the sign-ins a second one pod should take by the seconds a slow one lasts: 20 a second at 2 seconds are
40 places. A limit that is reached in ordinary use turns people away for nothing.

A refused sign-in has no audit record: authn doesn't know who asked. The counter `authn.signin.limit.refused` (unit `{request}`,
attribute `kind`: `people` or `services`) counts them, and the log has one line in 10 seconds at most, with how many it stands for:

```json
{"level":"warn","service":"authn","cause":"SignInLimitReached","people":12,"services":0,"time":1798300800,"message":"sign-ins refused: the limit at a time is reached"}
```

### One authn per cluster

`oneInstallation.mode` (`off` by default) says what authn does when the cluster has another authn installation
(`internal/installations`). One authn per cluster: a second installation reports it and doesn't issue.

- **An installation is a namespace.** Its replicas, the old and the new pod of an update, and a release under another name in the
  same namespace are one installation.
- **The first is the oldest.** authn reads the ClusterRoleBindings that the authn chart creates (label `helm.sh/chart`, of any
  version, also where this check is off) and compares their dates; at the same second, the namespace that sorts first is the first.
  It writes nothing, and needs no more rights than it has.
- **`report`:** a second installation says so and issues. **`refuse`:** it exits at start, before it issues anything. Its pod isn't
  Ready, `kubectl describe pod` shows the reason, and an update keeps the old pods. It starts by itself once it is the only one or the first.
- **An authn that runs is never stopped.** It checks again every 5 minutes, and only reports.
- **When it can't be told, authn starts**, and says so: the ClusterRoleBindings can't be read (3 tries), or its own isn't there. The
  check is never the reason why nobody can sign in.
- An installation younger than 10 seconds waits until it is that old, and reads again, so that of two installed at once one starts.

The log has a line at the start and whenever something changes; its field `installation` is the state, `first` the namespace of the
first one and `others` those of the others. The gauge `authn.installation.state` (attribute `state`) is 1 for the state of now and 0
for the others. A second one that doesn't start with `refuse` sends no metric.

| State | Meaning | Level |
|---|---|---|
| `only` | No other installation | info |
| `first` | There is another one; this is the first | warn |
| `second` | Another one is the first | error |
| `unknown` | It can't be told | warn |

**Turning it on.** Set `report` and read the log line. Set `refuse` once it says `only` or `first`: with `second`, the update doesn't
complete, and the old pods stay until something else stops them.

**Handing over.** Install the new one with `oneInstallation.takeOverFrom: <namespace of the old one>`, then scale the old one to zero or
uninstall it: it isn't stopped by itself, and with `refuse` it doesn't start again. Remove the setting once the old one is uninstalled. If the old one
is uninstalled first, the new one needs no setting. Two that name each other don't take over: the older one is the first.

**Limits.** A second installation with the mode `off` issues; the first one reports it, if its own mode isn't `off`. An authn installed
without this chart isn't seen. The date is the ClusterRoleBinding's: while a second installation is still there, renaming or reinstalling the
first one, or restoring both from a backup, can make the other one the older. Uninstall it, or set `takeOverFrom` on the one that is
to be the first.

### Kubernetes TokenReview API (intra-service auth)
The `/serviceaccount/login` strategy validates the caller's projected ServiceAccount
token by creating a `TokenReview` (`authentication.k8s.io`) with the expected
audience and reading back `status.authenticated` / `status.user.username` /
`status.audiences` (`serviceaccount/login.go:118-136`). This requires authn's
ServiceAccount to be granted `create` on `tokenreviews.authentication.k8s.io` (in
addition to the CSR RBAC above); without it every intra-service login fails at the
TokenReview call.

### Outbound calls refuse redirects
Every call authn makes to another service goes through `outbound.Client()`
(`internal/helpers/outbound`): the IdP's token endpoint (the code, the PKCE verifier and a
confidential client's secret in the body), UserInfo (the user's token), discovery, and snowplow
(authn's JWT, plus the user's token in the body). It refuses every redirect
(`ErrRedirectRefused`). net/http alone isn't enough: it keeps `Authorization` on a hop to
a subdomain or another port, and a 307/308 resends the body to wherever `Location`
points. A refusal fails the call with its existing cause (`TokenExchangeFailed`,
`UserInfoFailed`, `OIDCDiscoveryFailed`, `RESTActionFailed`), and the redirect's target
host is logged. The client is built fresh on each call, so `http.DefaultClient` is never
changed.

### snowplow (identity enrichment)
When an `OIDCConfig`/`OAuthConfig` has a `restActionRef`, authn enriches the identity
by asking snowplow to resolve that RESTAction (`internal/helpers/restaction/resolver.go`),
authenticating with the long-lived `authn` service JWT. Two resolution paths:
- **`Resolve`** — `POST /call/read?apiVersion=templates.krateo.io/v1&resource=restactions&name=…&namespace=…`
  (query escaped) with body `{"extras":{"token":"<the user's IdP access token>"}}`.
  **Requires snowplow ≥ 1.12.28**, the first with `/call/read`. Before 0.35.2 the token
  went in the URL (`GET /call?…&extras={"token":…}`, unescaped), where any URL-logging
  gateway, and authn's own trace spans when tracing is on, recorded it. A RESTAction
  reads the token as `${ .token }`. Put it in a stage **header**
  (`"${ \"Authorization: Bearer \" + .token }"`), never in a stage **path**: snowplow
  logs a failing stage's path unredacted (snowplow #1143). A non-`200` from snowplow is
  a `SnowplowError` (its code, `reason` and `message`). The caller gets `500`
  `RESTActionFailed` with the code and reason; the message stays in authn's log
  (`restaction.Failed`).
- **No fallback.** Through 0.37, `LegacyResolve` served RESTActions without a
  `${ .token }` header: it copied the RESTAction and its endpoint Secrets per user, with
  the user's token written in. krateo-saas#44 gave its `github-oauth-restaction` the
  header, and one installation's hand-applied copy got it on 2026-11-08; GitHub sign-ins there then
  logged no fallback, so the path was deleted. A RESTAction must now read the token as
  `${ .token }`, or sign-in fails with `500` `RESTActionFailed`. The namespaced Role lost its
  `restactions` write rule with it. snowplow's cluster-wide `get` on `restactions` for
  group `authn` stays: snowplow resolves the RESTAction as authn.

The returned `status` map may set `subject`, `name`, `email`, `preferredUsername`,
`groups`, `avatarURL` (`updateConfig`); a wrong type for one of them is
`RESTActionIdentityInvalid` (an answer that can't identify anyone, for an administrator
to fix, unlike `RESTActionFailed`, a RESTAction that couldn't be resolved), and any other
key is ignored. On OAuth, `name` and `subject` are
required: `subject` is the provider's stable user id, the identity the name guard
checks (below). On OIDC, `subject` is ignored: the identity is the ID token's `iss` and
`sub`, which no RESTAction can change.

The snowplow base URL comes from `SNOWPLOW_SERVICE_HOST`/`SNOWPLOW_SERVICE_PORT` or
`URL_SNOWPLOW` (default `http://snowplow.krateo-system.svc.cluster.local:8081`,
`main.go:63-72`).

### Stored AuthInfo
Each `Generate` persists an `AuthInfo` (cert/key/CA/server) via the storage layer:
a Secret per identity (`config/build.go`, `config/storage/storage.go`). authn only
writes it; in-cluster consumers such as snowplow read it under RBAC. No HTTP route
returns it (`GET /info` was removed in 0.31.0).

### Identity annotations on `<username>-clientconfig`
Every clientconfig Secret authn writes carries, besides the certificate's granted window
(`authn.krateo.io/certificate-not-{before,after}`), the identity facts policy can decide
from ([#42](https://github.com/krateo-platformops/authn/issues/42),
`config/storage/identity.go`):

| Annotation | Value |
|---|---|
| `authn.krateo.io/strategy` | `basic`, `ldap`, `oauth`, `oidc`, `serviceaccount`; `self` for authn's own identity (`authn-clientconfig`); `unknown` only from the backfill below |
| `authn.krateo.io/groups` | the certificate's `O=` groups, **newline-separated**, in order; empty for none. A person's credential records `krateo:principal:human` too (see [the human marker](#the-human-marker)); one issued before the marker existed lacks it |
| `authn.krateo.io/claim` | the identity the username was issued to, as a JSON array `[strategy, issuer, id]` (see [the name guard](#the-name-guard)); since 0.41.0 |

- **Why newlines:** group names can contain commas (OIDC passes IdP names verbatim).
- **CEL membership test:** `annotations['authn.krateo.io/groups'].split('\n').exists(g, g == 'admins')`.
- **Newline in a group name:** the login is refused before any certificate is minted
  (`ValidateGroups`), because that group could not be recorded faithfully.

**Backfill.** At startup, `internal/identitybackfill` stamps clientconfigs that predate these
annotations, and never overwrites existing ones:
- groups come from the stored certificate;
- strategy is `self`, `serviceaccount` (a mapping with that username exists) or `basic`
  (a basic `User` exists);
- otherwise strategy is `unknown`, including when both a mapping and a basic `User`
  exist. Policy should fail closed on `unknown`.

A Secret whose certificate can't be read, or whose lookup fails, is skipped and logged,
never stamped with a guess. The next start retries it.

### Exact session-Secret names (`exactUsernames`)
Behind a flag: chart value `exactUsernames.enabled`, rendered as `AUTHN_EXACT_USERNAMES`,
**off by default** ([#140](https://github.com/krateo-platformops/authn/issues/140); the
identity keys are [#144](https://github.com/krateo-platformops/authn/issues/144)). Off, authn
behaves as before: a session Secret is the username made DNS-1123 compatible plus
`-clientconfig` (`endpoints.SecretName`), so `john.doe` and `johndoe` share
`johndoe-clientconfig`, and no key below is written. Turn it on for a cluster only once
snowplow's exact-then-legacy reader (snowplow#1382) runs there **and** the Kyverno tenant
handover is done (acmp's tenant-policy design, §3.2 step 3: `tenant-namespace-on-login`
deleted), because the backfill's updates would fire the legacy policy.

With it on (`storage.Naming`, `config/storage/naming.go`; the naming helpers are plumbing's
`endpoints` and `usernames` packages, never re-derived):

- **The name.** A session Secret is `endpoints.ExactSecretName(u)`: `u + "-clientconfig"`
  exactly, when `u` is a DNS-1123 subdomain of at most 233 characters
  (`endpoints.MaxExactUsernameLength`); a step-up Secret is `u + "-clientconfig-stepup"`.
  `john.doe` gets `john.doe-clientconfig`.
- **A name that can't be exact.** An identity source's (LDAP, OAuth, OIDC) is refused by
  the name guard before any read: `403` `UsernameUnavailable`, refusal and denial reason
  `name_not_issued`, and its record names no Secret, since its legacy name may be another
  user's. An administrator-provisioned name (a basic User, a ServiceAccount mapping) keeps
  its legacy name. That case doesn't occur on live clusters: a User's or a mapping's name is
  an object name, a DNS-1123 subdomain, so only one longer than 233 characters would hit it.
- **The identity keys** ([#144](https://github.com/krateo-platformops/authn/issues/144)),
  on every Secret authn writes, next to the strategy, groups, claim and validity annotations,
  which stay. acmp's tenant-policy design (§2.5) selects and names tenants by them:

  | Key | Kind | Value |
  |---|---|---|
  | `authn.krateo.io/username` | annotation | the exact username, from the authenticated identity (never parsed from a Secret name) |
  | `authn.krateo.io/principal` | label | `human` for basic, LDAP, OAuth, OIDC; for a ServiceAccount mapping its `spec.principal` (`agent`, `controller`), `service` by default, never `human`, even with the `tenants` group; `service` for authn's own Secret |
  | `authn.krateo.io/username-label` | label | `usernames.Bounded(u, 56)`: `johndoe` → `johndoe`, `john.doe` → `john-doe--30f69670bba2`. 56 is frozen (`tenant-` + 56 = 63) |

  A label with no provable value is left off, never guessed, so a policy selecting on it
  fails closed: `Bounded` gives no valid label value (a name starting with an uppercase
  letter, which only a provisioned legacy name can), or the principal isn't known (below).
- **Reads.** Every reader inside authn (the name guard, `/usernames/check`, the certificate
  renewer) tries `endpoints.SessionSecretNames(u)`, exact first, then legacy when it
  differs, and uses a Secret only when `endpoints.OwnsSecret(sec, u)` proves it is `u`'s: its
  `authn.krateo.io/username` equals `u`, or, without it, its certificate's CN does.
- **Migration, and claim continuity.** A user whose legacy Secret is their own keeps their
  name: the guard reads both names, and a claim on either decides (another identity's
  refuses, theirs admits; with no claim the pre-claims adoption rules apply to each). Their
  next sign-in writes the exact Secret with the same claim. **The legacy Secret is never
  written, changed or deleted by a sign-in**: with Kyverno's `synchronize: true` deleting it
  deletes the tenant. Cleaning legacy Secrets up is a per-cluster operator step (acmp's
  design, §3.4).
- **The X/Y rule.** `john.doe`'s legacy name, `johndoe-clientconfig`, is `johndoe`'s name.
  A Secret found under a name that isn't `u`'s neither admits nor refuses `u` by its claim:
  - under the **legacy** name (johndoe's Secret, when `john.doe` signs in) it is passed over:
    `john.doe` is judged on its own exact name only, and johndoe's Secret is untouched;
  - under the name authn would **write** (john.doe's legacy Secret at
    `johndoe-clientconfig`, when `johndoe` signs in) writing would replace another user's
    credential, so `johndoe` is refused: `name_claimed` when that Secret carries a claim,
    `name_held_legacy` when it carries none. The same holds for a Secret with neither a
    certificate nor the annotation (one authn didn't write, such as a synthetic
    tenant fixture): it is nobody's, so it refuses, as it does with the flag off (rule 3 of
    [the name guard](#the-name-guard)). The difference from the flag off: there, a claimed
    Secret is decided by its claim alone; here, a Secret must be `u`'s to count, claimed or
    not. The store re-checks at write time: it never replaces a Secret that isn't `u`'s
    (`storage.ErrClaimedByAnother`, or `storage.ErrHeldByAnother` when it carries no claim;
    both `UsernameUnavailable`), and its update names the
    `resourceVersion` it checked, so a Secret deleted and re-created by another identity in
    between is a conflict, never overwritten. A legacy-named target (a provisioned name
    that can't be exact) is checked the same way;
  - `/usernames/check` is stricter: a Secret under **either** name makes the name
    unavailable, johndoe's included when `john.doe` is checked.

  **Unblocking a refused name.** authn never deletes anything:
  - *the reverse X/Y* (`johndoe` refused because `johndoe-clientconfig` is john.doe's legacy
    Secret): once `john.doe` has signed in and holds `john.doe-clientconfig`, the operator
    deletes john.doe's legacy `johndoe-clientconfig` (after the tenant handover, acmp's
    design §3.4), and `johndoe` can sign in;
  - *a synthetic fixture* (a demo installation's two tenant Secrets, which authn didn't write and
    which carry no certificate): if a real identity needs that name, an administrator writes
    **both** that identity's claim and the username onto it, in one command, and **never
    deletes it**, since a Kyverno policy may generate a tenant from it:

    ```sh
    kubectl annotate secret <username>-clientconfig -n <authn namespace> \
      'authn.krateo.io/claim=["oidc","https://keycloak.example/realms/krateo","<subject>"]' \
      'authn.krateo.io/username=<username>'
    ```

    - **Why both.** With the flag off the claim alone decides. With the flag on a Secret
      counts only once it is the username's (`endpoints.OwnsSecret`), and a Secret with no
      certificate is the username's only through `authn.krateo.io/username`; then the claim
      decides. With the claim alone, the name stays refused with the flag on.
    - **The claim is an exact string.** It is compared byte for byte with what authn renders
      (`storage.EncodeClaim`, Go's `json.Marshal` of `[strategy, issuer, id]`): compact JSON,
      no spaces, for OIDC the issuer exactly as the ID token's `iss` and the id as its `sub`
      (the other strategies' issuer and id are in [the name guard](#the-name-guard)'s subject
      table). Go escapes `<`, `>` and `&` as `\u003c`, `\u003e` and
      `\u0026`, so an issuer or id containing one must carry the escape; a hand-typed claim
      with a space, or with a literal `&`, never matches.
- **Nobody has signed in yet and rights are already bound.** An administrator prepared a person
  (the account at the identity provider, a namespace, a RoleBinding naming them) and the first
  sign-in is refused `403 UsernameUnavailable` (`name_bound`): a name that already holds rights is
  not given to an identity authn has never seen. To say in advance whose name it is,
  [**reserve it**](#reserving-a-username-for-an-identity): `POST /usernames/reserve` (a service that
  opted in with `spec.usernameReserve.allowed`) writes the Secret below for you, checks the same
  rules a first sign-in does, and `POST /usernames/release` takes it back while nobody has signed in.
  The operator's order is: the account, the reservation, the rights (the binding), the first sign-in.
  The reservation can also be made by hand, once, **before** the first sign-in (flag on). A reservation
  is told by its shape (a claim, no credential, no strategy), not by its `reserved-at` annotation, so a
  hand-made one behaves exactly like one from the endpoint: no exchange rests on it until the person
  signs in, the identity backfill leaves it alone, and `POST /usernames/release` deletes it:

  ```sh
  kubectl create -n <authn namespace> -f - <<'EOF'
  apiVersion: v1
  kind: Secret
  type: Opaque
  metadata:
    name: <username>-clientconfig
    annotations:
      authn.krateo.io/username: <username>
      authn.krateo.io/claim: '["oidc","https://keycloak.example/realms/krateo","<subject>"]'
  EOF
  ```

  The first sign-in of that person is admitted (their claim matches), and authn fills the Secret in
  (certificate, key, the principal and username labels, the groups and strategy annotations, the
  claim in authn's own form). A second identity with the same username, such as the account deleted and
  created again at the provider, has another subject: it is refused `403 UsernameUnavailable`
  (`name_claimed`) and the Secret is not touched. Proven end to end against a real Keycloak
  (`hack/e2e/keycloak/guard.sh`, scenarios r0-r8). The warnings:
  - **`create`, not `apply`.** `apply` leaves a `last-applied-configuration` annotation holding the
    whole manifest on a Secret authn then updates; `create` also fails if the Secret already exists,
    which is what you want: never overwrite another identity's.
  - **No labels, no data.** Only the annotations. A label such as `authn.krateo.io/principal`
    written by hand is authn's to write; the credential comes at the first sign-in.
  - **Before the first sign-in.** Once the person has signed in, the Secret exists (a refused
    sign-in creates none); this case is for a name with no Secret at all.
  - **The id comes from the identity provider** (for Keycloak the user's id, which it issues as
    `sub`), never from the person. authn compares the claim as the three strings it holds: a JSON
    array of exactly three strings (strategy, issuer exactly as the ID token's `iss`, id). Spacing
    and escaping don't matter (`["oidc", "<iss>", "<sub>"]` is the same identity), the order does,
    and anything else (four elements, a number, text that isn't JSON) is never the same as any
    identity: the person is refused `UsernameUnavailable`. authn writes its own compact form back
    at the first sign-in.
- **authn's own Secret.** plumbing's `signup` writes it under `endpoints.SecretName`, the
  legacy derivation, so with the flag on authn **refuses to start** unless `AUTHN_USERNAME`
  names its Secret exactly and the two names agree (lowercase `[-a-z0-9]`, at most 63
  characters; the default, `authn`, does), with a fatal line saying so. The renewer reads
  the Secret with the ownership check and never issues over one that isn't authn's (a
  `failure` record, retried a minute later). It stamps the three keys
  (`principal: service`) and, unlike the backfill, **overwrites a present value** that
  differs: authn's own identity is known, and the renewer is that Secret's writer, as a
  login is a user's.
- **Backfill.** At startup, on the leader, `internal/identitybackfill` stamps the three keys
  on every parseable `-clientconfig` Secret in authn's namespaces, legacy-named ones
  included, taking `u` from the certificate's CN, never the Secret's name:
  - only **absent** keys are stamped. A key present with another value is never
    overwritten (rewriting a label a tenant was generated from would point the policy at a
    second namespace): it is logged as `identity key differs from the certificate; left as
    found`, one line per key, with its kind (`annotation` or `label`), the key and the
    Secret's uid, never a value. Each such key is also one audit record,
    `authn.identity.inconsistent`: verb `update`, outcome `denied`,
    `krateo.audit.denial_reason` `kept_existing_value`, and the key in
    `krateo.audit.authorization_key` as `<kind>:<key>` (audit v0.14.0), naming the Secret
    and never the value. Nothing was sent, so it carries no HTTP method and no status code;
  - the principal follows the strategy annotation; a `serviceaccount` Secret takes its
    mapping's `spec.principal`, and gets no principal when the mapping is gone, nor does
    one whose strategy is `unknown`;
  - a Secret whose certificate can't be read is skipped and logged, never failed on; nothing
    is deleted; Secrets not named `-clientconfig` are ignored.

### A service identity's Secret is owned by its mapping
`/serviceaccount/login` stores the identity's `<username>-clientconfig` Secret with one
ownerReference: its `ServiceAccount` mapping (`serviceaccount.authn.krateo.io/v1alpha1`,
by name and **UID**; not a controller reference, not blocking). When the mapping is
deleted, for example by core-provider retiring a composition controller, the Kubernetes
garbage collector deletes the Secret. Nobody else needs delete rights on Secrets, and
authn runs no pruning loop (`config.OwnedBy`, `storage.AuthInfo.Owner`).

- **Re-created mapping:** a mapping deleted and created again has a new UID, so the
  collector removes the old Secret, and the next login writes a new one owned by the new
  mapping. A mapping updated in place keeps its UID and its Secret.
- **Backfill:** at startup, in the operator namespace, a `serviceaccount` Secret with **no
  owner** gets its mapping as owner. A Secret that already has an owner is left alone, so
  a credential issued under an earlier mapping of the same name is never re-attached to a
  newer one. A `serviceaccount` Secret whose mapping is gone is logged as `service
  clientconfig has no ServiceAccount mapping; left in place` (with its `notAfter`) and
  counted as `orphaned`. Deleting it is an operator's decision.
- People's Secrets (basic, LDAP, OAuth, OIDC, step-up) and authn's own have no owner.

### The name guard
A certificate's CN is a Kubernetes username, and the cluster grants that name whatever
its RoleBindings and ClusterRoleBindings grant it. An identity source (LDAP, an OAuth
RESTAction, an OIDC IdP) chooses the name. So before anything is minted, on every login
and step-up, authn checks that the name may go to this identity
(`config/guard.go`). Since 0.41.0.

**The subject.** Every login names the identity it proved, stably across logins and
renames (`userinfo.Subject`):

| Strategy | Issuer | ID |
|---|---|---|
| basic | the User's namespace | the User's name |
| ldap | the LDAPConfig's name | the entry's DN |
| oauth | the OAuthConfig's name | the RESTAction's `subject` (required) |
| oidc | the ID token's `iss` | its `sub` (required) |
| serviceaccount | the ServiceAccount's namespace | its name (a re-created mapping keeps it) |

The claim recorded on the Secret is `[strategy, issuer, id]`. The same person through two
strategies is two identities.

**The rules**, in order. A refusal is `403` `UsernameUnavailable`, logged as the warn line
`username refused` with the strategy, the `refusal` and the reason, none naming the user or
the claim; the response says only that the name isn't available. A failed read is `500`
`IssuanceFailed`; a `Person` object that can't be read (rule 4) is `503`.
With exact names on, the guard also refuses an identity source's name that can't be exact
(`name_not_issued`, right after rule 1), and reads the name's Secrets under both names with
the ownership rules of [Exact session-Secret names](#exact-session-secret-names-exactusernames).

1. An identity source may not take a **reserved** name: `admin`, `administrator`,
   `root`, `masterclient`, `nodeclient`, `aksservice`, or one starting with `system`,
   `kube-`, `kubelet`, `cluster-`, `gke-`, `eks-` or `aks-`. The names the platforms give
   their own components, which the cluster may grant rights to before any binding names
   them.
2. If the name's session Secret has a **claim**, the name goes only to that identity.
3. A Secret written **before claims existed** goes only to the username its client
   certificate was issued to (plumbing's `endpoints.OwnsSecret`: the certificate's CN is
   the username). The Secret's name is derived from the username by a rewrite
   (`kubeutil.MakeDNS1123Compatible`: lowercase, every character outside `[-a-z0-9]`
   dropped, cut at 63), so `john.doe`'s pre-claim Secret is `johndoe-clientconfig`, which
   `johndoe` would otherwise adopt and overwrite. Given that, it is adopted by the first
   login of the strategy that wrote it (`authn.krateo.io/strategy`), or by a basic User
   or a mapping when its strategy is `unknown` or missing, since an administrator chose
   its name; an identity source never adopts one of unknown origin. A pre-claim Secret
   with no certificate authn can read, such as a synthetic fixture, is no one's. If a
   real identity needs that name, an administrator writes that identity's claim onto
   the Secret ([Moving a name to a new identity](#moving-a-name-to-a-new-identity)),
   never deletes it, since a policy may generate a tenant from it. The write re-checks
   all of this (`storage.ErrHeldByAnother`).
4. With no Secret of its own, and with `people.keepOwner` on, a name whose [`Person` object](#the-person-object) says whose it is
   (`status.ownerHash`) goes only to that identity; another is refused `name_claimed`. A Secret that is there decides, and the
   object isn't asked. For the owner the next rules aren't asked, and the new Secret takes over the object's `validAfter`. If the
   object can't be read, the answer is `503` and nobody gets the name.
5. With neither, a person's name that the installation refuses is refused as reserved, on every sign-in method
   ([Usernames given to nobody new](#usernames-given-to-nobody-new)). A mapping isn't asked.
6. Otherwise a basic User or a mapping gets its name: an administrator chose it.
   An identity source doesn't if an administrator **provisioned** the name as a basic
   User or a ServiceAccount mapping, or if any RoleBinding or ClusterRoleBinding in the
   cluster names it as a **User subject**. That covers users the platform binds for its
   own components, and names bindings were written for before anyone signed in.
   Bindings written for a person after their first login belong to their claim.

#### Usernames given to nobody new
`usernames.refusedPrefixes` and `usernames.refusedParts` (both empty by default) are for an installation that keeps names of a
certain form for itself: beginnings such as `team-`, and parts such as `-ops-`. They are plain text, not patterns.

- **The lists apply to names nobody holds. Finish or withdraw open invitations with such names before you set them.**
  A name is held by a session Secret: a person's who signed in, also after their credential expired or was stripped, or a
  reservation's (`POST /usernames/reserve`). Whoever holds a name keeps it: sign-in, step-up and `/delegate` go on. So does an
  open reservation: its first sign-in is admitted. A name whose Secret is deleted, or whose reservation is released, is held by nobody again. With `people.keepOwner` on, a
  `Person` object that says whose the name is holds it too, without a Secret.
- **For people only:** basic, ldap, oauth and oidc. A `ServiceAccount` mapping or an OAuth client may have such a name.
- **What is compared** is the name's shortened form, the value of the label `authn.krateo.io/username-label`
  (`usernames.Bounded`, 56 characters), because other components derive their names from it. A name of at most 56 characters
  of `a-z`, `0-9` and `-`, without `--` and with no `-` at an end, is its own shortened form. Any other becomes at most its first 42 characters,
  each character outside that set replaced by `-`, then `--` and 12 hex digits. So with `team-` in the first list:

  | Name | Shortened form | Refused |
  |---|---|---|
  | `team-a` | `team-a` | yes |
  | `team.a` | `team-a--<hash>` | yes |
  | `my-team-a`, `teammate` | the same | no |

  The whole form counts for the parts, the `--` and the digits included: a short part of only `0-9` and `a-f` can match digits by
  chance, and what was cut off can't match. `-ops-` doesn't match `a-ops`, which has nothing after it: list `-ops` too if you mean both.
- **The entries** are compared as they are, not shortened: `team-` is no name itself. One that is empty, longer than 56 characters, has a
  character other than `a-z`, `0-9` and `-`, or, in the first list, starts with `-`, can match no name: the chart's schema refuses it,
  and authn doesn't start and names the list and the entry's position.
- **The answer** is that of any reserved name: `403 UsernameUnavailable` with the audit reason `name_reserved` at a sign-in,
  `reserved` from `/usernames/check`, `409 NameReserved` from `/usernames/reserve`. The warn line `username refused` says that
  one of the two lists matched. A basic `User` shows it too: `NameAvailable` is `False` with the reason `Reserved`.
- **Set the same lists on every component that hands out names**, or one offers a name that another refuses.
- **At start** authn logs `username rules` with the number of entries of each list, never the entries; with both empty there is no line.

**Groups.** No login may issue a `system:` group, from any source: `403`
`SystemGroupNotAllowed`. Kubernetes' CertificateSubjectRestriction admission only blocks
`system:masters`; other `system:` groups (`system:nodes`, `system:bootstrappers`) would
otherwise pass.

**Operating it.**
- The RBAC check lists every RoleBinding and ClusterRoleBinding, so the chart grants
  authn `list` on both. It runs only on an identity source's first claim of a name; a
  claimed name is decided from its Secret.
- Deleting a person's clientconfig Secret releases the claim. If a binding still names
  them, their next login is then refused until an administrator removes or rewrites that
  binding.
- Two first logins of different identities with the same new name, at the same moment,
  can both pass the check. The write settles it: storing over a Secret claimed by
  another identity is refused (`UsernameUnavailable`), and the certificate just minted
  is neither stored nor returned (`storage.ErrClaimedByAnother`).

### Many sign-ins of one identity at once
All sign-ins of one identity write the same Secret, `<username>-clientconfig`, and each write replaces exactly the version it read. When several meet,
one is stored and the others read the Secret again, check it again and repeat, for up to 5 seconds, with a random pause that grows from 10 to 250 ms
(`storage/contention.go`). Every one of them gets its own certificate and token; the Secret holds the credential written last. The same goes for the
delegated credential of one person and actor. If the Secret still changes after 5 seconds, the sign-in fails with `500 IssuanceFailed`, and a repeat may
succeed.

### Audit records
With `OTEL_LOGS_ENABLED` on (default `OTEL_ENABLED`, which the chart turns on), authn writes one audit record (audit
library schema v1, AUDIT-4) per credential it writes for a verified caller, one per
`/delegate` decision about an authenticated actor, and one per `/usernames/check` decision
about a verified caller. Records go to the OTLP logs pipeline
and nowhere else: their attributes carry identity on purpose, so they never reach a span
or a log line.

| Emit site | `krateo.action` | Target | Verb |
|---|---|---|---|
| basic, LDAP, OAuth, OIDC, ServiceAccount login | `authn.login.<strategy>` | the `<username>-clientconfig` Secret | `create` or `update`, as sent |
| OIDC step-up | `authn.stepup.oidc` | the `<username>-clientconfig-stepup` Secret | `create` or `update` |
| `/delegate` | `authn.delegate` | the actor's `serviceaccount.authn.krateo.io` mapping, subresource `token` | `create` (the issuance; no status code) |
| `/delegate`'s credential (authn#167) | `authn.delegate.credential` | the `delegated-<sha256>` Secret of the person and the actor | `create` or `update`, as sent; `kept` when a certificate was issued and the stored one, which ends later, stays. No record when the stored credential is used without a new certificate |
| `/usernames/check` | `authn.username.check` | the Secret resource in authn's namespace, without the name that was checked | `get` (a read; no status code unless a failed lookup was answered) |
| `/usernames/lookup` | `authn.username.lookup` | the Secrets of authn's namespace, no name | `list` (a read; no status code unless a failed one was answered) |
| `/usernames/reserve` | `authn.username.reserve` | the name's `<username>-clientconfig` Secret | `create`, method `POST` (a write carries the status and the Secret's uid and resourceVersion; a name already held by the same identity is a `success` with `krateo.audit.no_change` and none of them) |
| `/usernames/release` | `authn.username.release` | the same Secret | `delete`, method `DELETE` (same) |
| step-up sweep (background) | `authn.stepup.expired` | the expired step-up Secret | `delete` |
| sweep (background) | `authn.delegate.expired` | the expired delegated Secret | `delete` |
| credential strip (background, `expiredCredentials.strip`) | `authn.credential.stripped` | a person's `<username>-clientconfig` Secret whose expired credential it removed | `update` (a refusal, a conflict or a failure is a `failure` with the apiserver's status) |
| authn's own certificate (background) | `authn.servicecert.issued` | authn's `<authn-username>-clientconfig` Secret | `create` or `update`, as sent |
| identity backfill at startup (background) | `authn.identity.backfilled` | a user's `-clientconfig` Secret it stamped | `update` |
| identity backfill at startup, exact naming on (background) | `authn.identity.inconsistent` | a `-clientconfig` Secret holding an identity key with another value, left as found | `update` (denied, `kept_existing_value`, one per key; no method, no status code) |
| authn's own identity annotations (background) | `authn.servicecert.annotated` | authn's `-clientconfig` Secret | `update` |

**A certificate that didn't come in time** (`SignerTimeout`, authn#328). The `failure` record of that issuance
(`authn.login.*`, `authn.stepup.oidc`, `authn.delegate.credential`, `grant.exchange`) has `error.type` `signer_timeout`;
the `authn.delegate` record next to a delegated credential's has none. An audit library older than v0.38.0 doesn't know
the value for authn: its schema check reports the key on such a record.

**Is a record complete?** Some records name no person or no object on purpose. For a reader that counts gaps:

- **A target is one of three things:** an object (`krateo.audit.object_ref.resource`), a server (`server.address`) or the path of the
  call (`url.path`). A call that isn't about one object has the path: `token.exchange`, `authn.logout`, `authn.session.end` and
  `.unblock`, a refused sign-in (its account, when one is known, is `krateo.audit.affected_user.name`).
- **A summary of repeated attempts** (`krateo.audit.repeated.count`) names no person and no target: it stands for many.
- **Nobody is known** when a sign-in is refused with `bad_credentials`, `unknown_account`, `ambiguous_account`, `code_rejected` or
  `id_token_rejected`, and an exchange with `subject_token_invalid` or `subject_token_expired`.
- **Everything else that is missing is named in `krateo.audit.incomplete`, and is a gap**, with two exceptions. Set aside
  `value_length` and `source_ips_cut` first: they say that details were shortened, and nothing is missing. Then a call refused with
  `no_mapping`, `ambiguous_mapping` or `not_a_service_account` whose value is exactly `actor_class,verb,method`: only the
  mapping says the caller's class, and authn refused before it knew what it would have done.

**Every value of a record has a size limit** (the audit library's, v0.33.0), and the record says what was shortened. `value_length` and
`source_ips_cut` mean that details were shortened. `name_cut`, `roles_cut` and `value_left_out` are gaps: a name isn't complete, the
list of groups isn't (`krateo.audit.user.roles_count` has the number), or a value isn't in the record. Of a query, `krateo.request.uri`
has only the first `name`, the one the route reads.

**Where the client was (`krateo.request.client_address`, authn#252).** Every record of a received request
(the table's request rows, never the background ones) says where the request came from in
`krateo.request.source_ips`: the `X-Forwarded-For` entries it carried, from any hop or from the client itself, then
the TCP peer. That does not establish the client, and `source_ips` stays exactly that. Before authn#252 nothing in
a record established the client's address. With `edge.clientAddress.enabled` a record may carry one more field,
`krateo.request.client_address`: one IP address in canonical form (an IPv4-mapped IPv6 address as plain IPv4, IPv6 in
its short form), which authn records only when a trusted edge proxy established it. Its rules:

- Only the **edge listener** (`edge.port`, default `8092`) reads it, and only with the switch on. The proxy's route to
  authn points at `<release>-edge:8092`; the NetworkPolicy admits only the proxy there, which is what makes the header
  believable. On the public and internal listeners the header is ignored, whatever the settings: the listener is the
  only thing in a request's path that marks it as edge-received, never the request itself.
- The value counts only when the header (`edge.clientAddress.header`, default `X-Krateo-Client-Address`, any letter
  case) has exactly **one** value and that is one bare IP address (`audit.NormalizeClientAddress`). A repeated header
  (also in different letter case), a list, a port, a zone, brackets, a host name, spaces, an empty or invalid value:
  the field is left out. The request is served as usual, with no error and no refusal; a debug line says a value was
  not recorded, without the value.
- `X-Forwarded-For` never sets it, and the header name may not be `X-Forwarded-For`.
- A record without `client_address` means **not established**: the request came through the public port, the switch
  was off, or the proxy had no address to give. It is not an error and says nothing about the client.
- The address decides nothing in authn. It is recorded in the audit record only, never in an ordinary log line or a
  span (it is personal data).
- All six request records (login and step-up issuance, `/delegate`, the audience exchange, the break-glass exchange,
  `/usernames/check`, and the unmapped-caller refusal) take it from the one place `auditlog.request` copies the
  request's facts.

- **Refused sign-ins (authn#254).** A sign-in authn refuses leaves a `denied` record, also when nobody is identified
  yet, so repeated wrong passwords are visible. The record names no object, only the endpoint's path (like
  `token.exchange`), and carries `source_ips` and, on the edge listener, `client_address`, from the same one place
  as every other record.

  | Path | `krateo.action` | `denial_reason` | Names |
  |---|---|---|---|
  | basic: no such `User` (or a name no `User` can have) | `authn.login.basic` | `unknown_account` | nothing |
  | basic: wrong password | `authn.login.basic` | `bad_credentials` | `affected_user.name` and `.uid`: the `User` as stored |
  | basic: the right password of a disabled `User` | `authn.login.basic` | `account_disabled` | the caller (`user.name`, `human`), `authentication.methods` `[password]` |
  | LDAP: no entry | `authn.login.ldap` | `unknown_account` | nothing |
  | LDAP: more than one entry | `authn.login.ldap` | `ambiguous_account` | nothing |
  | LDAP: the user's bind is refused | `authn.login.ldap` | `bad_credentials` | `affected_user.name`: the username this entry's sign-in would give (never the DN, no uid) |
  | OIDC, OAuth, OIDC step-up: the provider refuses the code or the PKCE verifier | `authn.login.oidc`, `authn.login.oauth`, `authn.stepup.oidc` | `code_rejected` | nothing |
  | OIDC, OIDC step-up: the ID token is invalid, expired, or of another issuer or audience | `authn.login.oidc`, `authn.stepup.oidc` | `id_token_rejected` | nothing |
  | `/exchange`, `/pam/exchange`: the token does not verify, or has expired | `token.exchange`, `grant.exchange` | `subject_token_invalid`, `subject_token_expired` | nothing |
  | an admission policy refuses the write of the credential Secret, and declared a code | the login's, step-up's or delegated credential's action | `policy_refused` | the caller, and `krateo.audit.policy_code` |

  Where the caller is unknown the record has no `user.name` and no actor class; that holds on the two exchanges
  too, with no gap marker: a token that did not verify names no one.
  What was typed is never written: not the username, not a hash or a length of it, not the password, the code, the
  verifier or the token; the query of a basic login is not kept at all. The answer is the same as before, byte for
  byte, whether or not a record is written and whether the account exists: the handler builds the same event on
  every path, and hands the flood limit and the write to a goroutine that runs independently of the handler (sometimes before it returns), on a
  context that survives the caller's disconnect, so the answer never waits for either. A graceful shutdown waits for those
  hand-offs (at most 5 seconds) before it writes the summaries. An admission policy's refusal is a refusal only when the
  policy declared a valid code (`[krateo:<code>]` in its message); the policy's text never reaches the record, and
  without a declared code the record stays a `failure` with the apiserver's status, since a missing permission of
  authn's own looks the same. The delegated credential's action (`authn.delegate.credential`) carries `policy_refused`
  and the code too.

  **Verb and method.** A refused sign-in sent no request to another authority, so its `krateo.audit.verb` is the lowercase
  method of the request authn served and `http.request.method` that method (`get` / `GET` on `/basic/login`, `post` /
  `POST` on the others); `account_disabled` too (no write was made); a record of a Secret write (issuance, `policy_refused`) keeps the verb
  and method of the write it sent. A summary carries a verb and no method.

  **Not recorded here:** a malformed request (`400`: no name, code, verifier or header; a missing bearer), a `404`
  for an unknown config, authn's or a provider's own failures (`5xx`), and a ServiceAccount token that fails its
  TokenReview.

  **The flood limit.** One process counts the refusals of a caller nobody identified in groups of action, reason and
  account: all unknown callers of one action and reason share one group, a wrong password adds the account.
  The first **5** of a group in a window of **one minute** (it starts at the group's first attempt) are written one by
  one; the rest are counted, and when the window ends one **summary** record is written: `krateo.audit.repeated.count`
  (the attempts without a record of their own), `.first_time_unix_nano`, `.last_time_unix_nano`, with the action, the
  reason and the account, and none of a request's facts (no address, agent, path or session). A group is dropped when
  its window ends, so memory holds one group per account attacked in the last minute; at **4096** groups an attempt
  against a further account joins the group of its action and reason with no account (its record and its summary name
  none), so nothing is lost and memory stays bounded. Pending summaries are written on a graceful shutdown, before the
  audit pipeline is flushed; a crash loses the count not yet written. The count is per process: a reader adds the
  summaries of every replica to the single records. **A summary makes a flood visible, it doesn't stop one.** A
  successful sign-in always has its own record and never enters the limit; neither does `account_disabled`, which
  is unlimited because the caller proved the password, or `policy_refused`, whose caller is a verified identity.

  **Equal work for known and unknown users (LDAP).** A known user costs a second bind with the typed password; an
  unknown user now makes one too, as an entry that cannot exist under `baseDN` (a random RDN, never derived from the
  request), and ignores the result, so both paths make the same LDAP operations in the same order. An empty password
  is refused by the library before any network call, alike in both cases.

- **Login, step-up.** A record is written right after the credential is issued, whatever
  the outcome (a policy's refusal with a declared code is `policy_refused`, above):
  - `success`, with the apiserver's status for the request that stored the Secret (201 or
    200) and the stored uid;
  - `denied` when authn refused the verified identity: no username, the name guard, a
    `system:` or `krateo:` group, an OIDCConfig's `allowedGroups`, or a step-up the ID
    token doesn't prove (not enabled, too low an `acr`, a stale or missing `auth_time`).
    The target is the
    Secret it would have written, with the verb it would have sent, and no status code,
    since authn refused before asking the apiserver. The Secret is named only when that
    name is the username's own: with legacy naming, when deriving it leaves the username
    unchanged (`storage.OwnsDerivedName`; #138), so
    `Alice@Example`, `alice:example` or `john.doe` never name `aliceexample-clientconfig`
    or `johndoe-clientconfig`, which may be another user's; with exact naming, when the
    name can be exact. Otherwise, and for an identity with no username, the record names
    the Secret resource in authn's namespace, without a name or a verb, including a refusal
    at the write itself (another identity's claim, or an unclaimed Secret holding another
    name's certificate), though authn read the Secret there. A success, and a failure after
    a request was sent, name the Secret actually written to. `krateo.audit.denial_reason` says why, from a
    closed set: `name_missing`, `name_reserved`, `name_not_issued` (exact names only, with
    no Secret named), `name_claimed`, `name_held_legacy`,
    `name_provisioned`, `name_bound`, `system_group`, `platform_group`, `reserved_group`,
    `group_not_allowed`, `stepup_not_enabled`, `insufficient_assurance`,
    `stale_authentication`. The HTTP answer stays opaque;
  - `failure` when the issuance failed after verification, a misconfigured
    `spec.stepUp` included (no status code: no authority was asked).

  Every login and step-up record, whatever its outcome, carries the verified identity's
  claim as `krateo.audit.identity.claim` (audit v0.15.0): `["<strategy>", "<issuer>",
  "<subject>"]`, the `storage.EncodeClaim` value the name guard compares and the Secret
  carries, so a refusal says whose sign-in it was even when no Secret is named. It is the
  identity verified on that record and nothing else (snowplow's ruling as audit schema
  lead): no other record carries it, not `/usernames/check` (the claim held on a checked
  name is another identity's) and not `/delegate` (its person is `on_behalf_of`, its actor
  `user.name`). An identity without a subject has no claim, and none is issued. A
  ServiceAccount login the TokenReview verified but authn refused or failed at the mapping
  lookup (`no_mapping`, `ambiguous_mapping`, a failed lookup) carries the claim too:
  `["serviceaccount", "<SA namespace>", "<SA name>"]`, from the token's verified
  `system:serviceaccount:<ns>:<name>`, exactly what the same ServiceAccount's successful login
  records (the subject is the ServiceAccount's own namespace and name, never its mapping's).
  A verified token that isn't a ServiceAccount's (`not_a_service_account`) has no claim
  (snowplow's ruling, audit#45).

  **The provider's own record of the same sign-in** (authn#292, audit v0.32.0). Once the provider has vouched for the
  person, whatever the outcome, `authn.login.oidc`, `authn.stepup.oidc` and `authn.login.oauth` carry the client authn
  signed the person in with, `krateo.audit.identity_provider.client_id`. The two OIDC ones also carry
  `krateo.audit.identity_provider.session_sha256`, the lowercase hex SHA-256 of the verified ID token's `sid`, never the
  `sid` itself; it's left out when the token has none or one that isn't a string, and the sign-in goes on. Both are the
  same for every sign-in in one provider session: they say "same session, same client", so match by them and then take
  the closest time. `authn.logout` has neither.

  **ServiceAccount login** is verified once the TokenReview authenticates the token for
  authn's audience. From then on, a refusal at the mapping lookup is `denied`: `no_mapping`
  (the allowlist doesn't name the ServiceAccount), `ambiguous_mapping` (more than one
  mapping does), or `not_a_service_account` (the token's user isn't one). A failed lookup is
  a `failure` that carries the apiserver's code when it answered, and none when nothing
  answered. No mapping can be named, so the actor is the TokenReview's username and the
  target is the mapping resource (`serviceaccounts.serviceaccount.authn.krateo.io`) in
  authn's namespace, without a name or a verb.

  A caller refused before verification (wrong password, invalid token, a ServiceAccount
  token addressed to another audience) gets no record. On
  an OAuth or OIDC callback the record keeps the path only, because the query carries the
  authorization code and state.
- **`/delegate`.** The actor is the mapping's name, of the class its `spec.principal`
  declares. A record carries `on_behalf_of` and the delegation chain once the subject token
  is read. It's `denied` for `DelegationNotAllowed` and `DelegationTooDeep`, with
  `krateo.audit.denial_reason` `delegation_not_allowed` or `delegation_too_deep`, and for a
  refused subject token: `subject_token_expired` when it verified but has lapsed or is
  about to, `subject_token_invalid` when it didn't verify (a bad signature, a kid authn
  has no key for, including a retired one, or malformed). Both answer `401`
  `SubjectTokenInvalid`. A token that verified but is for another audience answers `403`
  `SubjectAudienceNotAllowed`, with reason `audience_mismatch` (audit v0.17.0). For an identity provider's access token (#155) the same two
  reasons apply (a wrong `iss`, `aud` or `alg` is `subject_token_invalid`); once it
  verified, a refusal names the person (`on_behalf_of`) and records the sign-in's
  reason: `subject_not_signed_in`, `name_claimed`, `name_held_legacy`,
  `group_not_allowed`, `platform_group`, `system_group`. An audience refusal is
  `audience_not_allowed`, carrying the requested audience in `krateo.audit.token.audience`,
  or `invalid_request` for a malformed one or several, without the value. A namespace-scoped
  request (authn#218, audit v0.18.0) refused for its namespace is `namespace_not_allowed` (the
  policy doesn't allow it) or `namespace_unavailable` (it doesn't exist or is terminating): the
  caller gets one identical answer for both. A ttl longer than the policy's is `ttl_exceeds_policy`;
  a success that
  issued an audience carries it too. It's `failure` when signing fails, or when no listed
  OIDCConfig issued the token and one is misconfigured or unreachable, its
  OIDCConfig sets `restActionRef`, or its key can't be decided (`SubjectKeyUnavailable`). An actor refused or failed at
  its mapping lookup is recorded as on ServiceAccount login (above), under
  `authn.delegate`.
- **`/usernames/check`** (audit v0.10.0). The actor is the caller's mapping, of its declared
  class, as on `/delegate`. The target is the Secret resource in authn's namespace, with the verb `get` on every record,
  **without the name that was checked**: whoever fills in a form hasn't asked for anything yet. The name is recorded when it is
  reserved (`/usernames/reserve`), and a sign-in's refusal names its own.
  - `success` whenever the check completed, available or not, with
    `krateo.audit.check_result`: `available`, `reserved`, `name_claimed`,
    `name_held_legacy`, `name_provisioned`, `name_bound` or `invalid`. That isn't a denial,
    since the caller wasn't refused;
  - `denied` for a mapping without `spec.usernameCheck.allowed`
    (`username_check_not_allowed`), and for a body
    that names no username or isn't JSON (`invalid_request`, audit v0.10.0). No check ran,
    so there's no `check_result`;
  - `failure` when a lookup fails (the caller gets `503`), with the apiserver's code only
    when it answered.

  A caller refused or failed at its mapping lookup is recorded as on ServiceAccount login
  (above), under `authn.username.check`. A caller refused before verification gets no record.
- **`/usernames/lookup`** (authn#279). The actor is the caller's mapping, as on `/usernames/check`. `success` when every
  Secret was read, with the identity asked about in `krateo.audit.lookup.identity_claim` and the number of its usernames in
  `krateo.audit.lookup.names_found`, 0 included; `denied` for a mapping without `spec.usernameLookup.allowed`
  (`username_lookup_not_allowed`) and for a body that names no identity or an unknown issuer (`invalid_request`); `failure` when the read failed. No record names a username.
- **`/usernames/reserve` and `/usernames/release`** (authn#261). The actor is the caller's mapping,
  as on `/usernames/check`; the target is the name's Secret, named as there (only when its name derives
  from the username unchanged). `success` when the request completed, a no-op included (no status code,
  no uid); `denied` with the schema's reason: the name guard's (`name_reserved`, `name_not_issued`,
  `name_claimed`, `name_held_legacy`, `name_provisioned`, `name_bound`), `name_in_use` for a release
  of a name an account has signed in under, `username_reserve_not_allowed` for a mapping
  without `spec.usernameReserve.allowed` and `invalid_request` for a body authn can't read; `failure`
  when the apiserver failed, with its status when it answered. The actions are the audit library's own
  (v0.27.0). `krateo.audit.reserved_for.claim` is the account the request names, in authn's claim form: on
  a reserve, the account the name was reserved for; on a release, the account the release was **asked
  for**, never the one that holds the name, so a record of a name that belongs to somebody else or to
  nobody does not say who holds it. It is on every `success` and every `name_*` refusal, and on the
  others only when the body was read. `krateo.audit.no_change: true` says a `success` wrote nothing (the
  same account reserves again; nothing to release, another's name included): then there is no status code and
  no uid, and the verb and the method are still those of the Secret's write (`create`/`POST`,
  `delete`/`DELETE`).
- **Background.** The sweep's deletes and the writes of authn's own certificate (its first
  issue and every renewal) are `controller` rows from a second scope
  (`github.com/krateo-platformops/authn/audit/controller`), with authn's own
  ServiceAccount (`POD_SERVICE_ACCOUNT`) as actor and the status the apiserver answered.
  The certificate's write is reported by plumbing's `signup.DoWritten`
  (`endpoints.StoreWritten`). A renewal that fails before the Secret write (at the CSR)
  sends nothing for the Secret, so there is nothing to record. Its failure shows in authn's
  log (`issuing a client certificate`), and the renewer retries a minute later.
- **The CSR is a step, not a record.** Every login and renewal creates, approves and
  deletes a `certificates.k8s.io` CertificateSigningRequest. Those are steps of one
  issuance (#119's scope), and the record names the credential Secret they produce. A
  login whose CSR step fails still has its record, a `failure` naming the Secret it would
  have written, so a failed issuance is never silent. The annotation updates that follow (the validity
  window) change no data; they are recorded only when they change an
  authorization-bearing annotation (below).
- **Authorization-bearing annotations are content.** Policy decides from a credential's
  `authn.krateo.io/strategy` and `authn.krateo.io/groups` (tenant onboarding, for one),
  so a write that changes one changes what the identity may do. The audit schema declares
  them, once (`audit.AuthorizationAnnotations()`, schema v1's `content_annotations`). The startup backfill writes only to stamp one of them or an owner,
  so every backfill write is a record. The renewer's annotation sync is recorded when it
  changes one of them, not for the validity window alone. With exact names on, the
  `authn.krateo.io/username` annotation and the `authn.krateo.io/principal` and
  `authn.krateo.io/username-label` labels count too (#144), compared through plumbing's
  `content.DiffersWith` (`storage.ContentKeys`, which is audit v0.13.0's declared lists:
  `audit.AuthorizationAnnotations()`, which includes `authn.krateo.io/username`, and
  `audit.AuthorizationLabels()`).
- **Every record** carries the request's `session.id` (inbound W3C baggage when it has
  audit's `session_id` format, otherwise minted per request; `audit.ValidSessionID`), the
  source IPs, the user agent and whether the target's namespace is a preview sandbox
  (from the Namespace's labels, read and cached for 5 minutes; the chart grants `get` on
  authn's own Namespace only). Its body is a closed set of texts, never an
  error's. A request that wrote a record marks its Server span
  `krateo.audit.recorded=true`. A failed export never blocks a login: the records wait
  in memory and the delivery is repeated until the collector takes them. `krateo.audit.queue.not_sent` counts the
  records given up on, by `reason` (`queue_full`, `refused`, `too_large`, `shutdown`), and a record with the action
  `audit.gap` says how many were missing, from when to when. `krateo.audit.queue.waiting` is how many records wait now, and
  `krateo.audit.queue.waiting.oldest_age` the age of the oldest in seconds; both are 0 when none waits. A failed export of
  audit records, metrics or traces is also a line of authn's own JSON log
  ([gotchas](./gotchas.md#how-to-tell-from-authns-log-whether-telemetry-leaves-it)).

### Request metrics and traces

With `OTEL_METRICS_ENABLED`, every request is in `http.server.request.count` and `http.server.request.duration`, and one answered
with `5xx` also in `http.server.error.count` (`internal/telemetry/metrics_middleware.go`). Their attributes:

| Attribute | Value |
|---|---|
| `http.route` | The address, when it is one of authn's own (`/oidc/login` for example); absent for any other path |
| `http.request.method` | The method; `_OTHER` for one that HTTP doesn't define |
| `http.response.status_code` | The status answered. `499` when the caller closed the connection before a `5xx` answer: nobody received it, and it isn't in `http.server.error.count` |

With `OTEL_TRACING_ENABLED`, a request's server span has the same `http.route` and status code, and `499` is no error there. The span is named
after the address, or after the method when the path isn't one of authn's own; `url.path` has the path as it was sent. `/health` has no span. A server span doesn't carry the caller's address from
`X-Forwarded-For`: its `client.address`, like `network.peer.address`, is the nearest hop (the last proxy, when there is one).

`authn.signin.previous_credential` (unit `{request}`) counts each successful sign-in of a person, with a password, LDAP, OAuth or OIDC,
by what had become of the session credential the person had before (`internal/signinmetrics`). It adds no call to the API server: the
sign-in reads that Secret before it replaces it. A step-up, a delegated token, a service and a sign-in that is refused or fails are not in it.

| `state` | The credential before this sign-in |
|---|---|
| `none` | There was none: a first sign-in, also to a reserved name |
| `ended` | It had expired or was removed, or the sign-in it came from was ended after it was issued |
| `changed` | It was still valid, and isn't what this sign-in gets: another username, other groups (their order doesn't count), another sign-in method, claim, CA, server or proxy |
| `valid` | It was still valid, and the same but for its key and its end |
| `unknown` | The Secret doesn't say: no time of issue, or a certificate or key that can't be read or used |

With `valid`, and only then, `remaining` says how long it had left: `under_15m`, `15m_to_1h`, `1h_to_12h` or `12h_or_more`, each from its
lower bound on. There is no other attribute, so nobody is named. Every series starts at 0.

### Checking a username for a new identity

`POST /usernames/check`, on the internal listener only, answers whether a username could be
given to an identity that doesn't exist yet. An access-request controller asks it before
creating an IdP user, instead of reading `<username>-clientconfig` Secrets itself, so it needs
no RBAC on Secrets. It reads exactly what the name guard reads (`config.NewNameLookup`), in the
guard's order, and writes nothing:

1. `reserved`: a reserved name or prefix (`usernames.Reserved`; the installation's own lists come after step 3);
2. `invalid`: not a name authn issues (`usernames.Check`: empty, longer than 63, or not in the
   DNS-1123 form);
3. `name_claimed` or `name_held_legacy`: a `<username>-clientconfig` Secret exists, with or
   without a claim. With no identity to compare, **any** existing Secret makes the name
   unavailable, even where a sign-in would admit the identity whose claim it carries or let the
   strategy that wrote it adopt it. Neither is a new person, and an access request must never
   hand an existing user's name to someone else. With `people.keepOwner` on, a name without a Secret of its own whose
   `Person` object says whose it is is `name_claimed` too, and `claimedBy` compares with that;
4. `reserved` again, for a name nobody holds that the installation refuses
   ([Usernames given to nobody new](#usernames-given-to-nobody-new));
5. `name_provisioned`: a basic `User` or a `ServiceAccount` mapping has the name;
6. `name_bound`: a RoleBinding or ClusterRoleBinding names it as a User.

With exact names on, `invalid` is a name that can't be exact (`endpoints.ExactSecretName`),
so `john.doe` is available when nothing holds it; step 3 reads the exact name, then the legacy
one, and a Secret under either makes the name unavailable (`name_claimed` when it carries a
claim and is the name's own or sits under its exact name, `name_held_legacy` otherwise), and
the record names the exact Secret, or none for an invalid name.

A lookup that fails is `503` `UsernameCheckFailed`, never an answer: the caller treats the name
as unavailable and retries. Only a mapping with `spec.usernameCheck.allowed` may ask, and a
refused caller learns nothing, since the guard isn't read for it. Decisions about a
verified caller are audited (`authn.username.check`, [Audit records](#audit-records)).

**Whose claim (`claimant`).** An access-request controller that created an identity (a Keycloak
user) needs to know when *that* person has signed in, which is a `name_claimed` answer whose
claim is theirs, not anyone's, and (see `signedIn` below) a session and not only a reservation. So the request may name the identity it expects: `claimant`
`{strategy, issuer, subject}`, which authn encodes as a claim (`storage.EncodeClaim`) and
compares with the Secret's (`config.CheckUsernameFor`). The answer adds `claimedBy`: `you`
when they're equal, `another` otherwise. It never returns who holds a name, so the endpoint
discloses no more than before (Diego, 2026-11-12). Without a claimant, or for any answer
other than `name_claimed`, there's no `claimedBy`. A claimant without all three fields, or
with a strategy that records no claim (`self`, `unknown`), is a bad request.

A name that authn wouldn't issue today can still be somebody's: LDAP's `uid` is issued as it is with legacy names, and exact
names or a longer reserved list can come after the sign-in. So before `reserved` or `invalid` is answered, a request with a
claimant reads the name's Secret: when it carries that claim **and** was issued to exactly this username, the answer is
`name_claimed` with `claimedBy: you`, and agrees with [`/usernames/lookup`](#which-usernames-an-identity-has). Any other
caller gets `reserved` or `invalid` as before, whoever holds the name.

**Has the person signed in (`signedIn`).** A claimed name alone doesn't mean signed in: a name
reserved for the person (`POST /usernames/reserve`, or by hand) carries their claim before they ever
sign in. So with `claimedBy: you` the answer adds `signedIn`, `true` or `false`, always written (a
`false` is not omitted): `true` when a Secret under one of the username's names (with exact naming,
all of them, as the guard and `SessionIdentity` read them) carries the claimant's claim and is no
reservation (`storage.IsReservation`, by shape; a session whose credential was stripped counts as
signed in), `false` when there is only a reservation. With `claimedBy: another`, with no claimant or
for any other answer there is no `signedIn`, and nothing in the answer or the log hints at it.
`available`, `reason`, `claimedBy` and the audit `check_result` are as they were.

**Who may reach it (NetworkPolicy).** The chart's `internal.networkPolicy` (on by default)
admits ingress to the internal port only from the configured peers (identity-lifecycle's
controller by default, never its public intake) and leaves the public port open, as without a
policy.

**The edge listener's NetworkPolicy (authn#252).** With `edge.clientAddress.enabled` the chart adds a second policy,
`<release>-edge`, that admits ingress to the edge port only from `edge.networkPolicy.from`. Policies on the same pods
add up, so the internal policy then no longer lists the edge port at all (with the switch off it lists it open, like
the public one), and when the internal policy is off the edge policy also lists the public and internal ports open, so
selecting the pods does not close them. `from` is required with the switch on: an empty one makes the render fail.
`edge.networkPolicy.managedExternally: true` renders no edge rule for the case where it can not be made here.

**TLS (#145; Diego, 2026-11-14).** Off by default: the internal listener is plain HTTP inside
the cluster, as before. With `internal.tls.issuerRef` set to a cert-manager CA `Issuer` or
`ClusterIssuer` (the platform's CA; ACME can't issue for in-cluster names), the chart requests
a `Certificate` for `<release>-internal`, `.<namespace>`, `.<namespace>.svc` and
`.<namespace>.svc.cluster.local` (ECDSA P-256, a new key at each renewal), mounts its Secret
`<release>-internal-tls`, and sets `AUTHN_INTERNAL_TLS_CERT_FILE`/`_KEY_FILE`. authn then serves
the internal port over TLS 1.2 or later only: a plain-HTTP request is answered `400` by the TLS
server and never reaches a route. Go's TLS server writes that `400` (body `Client sent an HTTP
request to an HTTPS server.`) and closes the connection at once, so a client can see the answer
cut short or the read fail part-way. A caller that wants to name the misconfiguration should
match the status line or that fixed body on whatever it read, not require a complete response
(identity-lifecycle 0.4.2 does). When cert-manager renews the Secret and the kubelet swaps the
files, the next handshake loads the new pair, with no restart. A pair read mid-swap keeps the
previous certificate in service until it loads. authn refuses to start with only one of the
two files set, or with a pair that doesn't load, so it never serves the internal port without
the TLS it was configured for, and the pod waits for the Secret before it starts. Callers trust
the issuer's CA through a trust-manager `Bundle` (a ConfigMap of the public CA certificate in
their namespace), never by reading `<release>-internal-tls`, which holds the private key.

### TLS on the public surface

Off by default. With `tls.issuerRef` set, authn serves two more ports, over TLS 1.2 or later only: `tls.port` has the
routes of the public port and `tls.edgePort` those of the edge port. Each is built from its plain twin's own handler
(`publicTLSServers`), so the two never differ, and only the edge's reads the client's address. The internal listener is
not part of it; it has `internal.tls`.

They are extra ports and not a switch, so callers move one at a time:

1. Set `tls.issuerRef`. The pod waits for the Secret `<release>-tls`; nothing changes for anybody. If it keeps waiting, see
   [gotchas](./gotchas.md#a-pod-that-waits-for-its-certificate-ignored-and-refused-are-not-the-same).
2. Move each caller to `https://<release>.<namespace>.svc:8443`, with the issuer's CA from a trust-manager `Bundle`. The proxy in
   front of authn moves from `<release>-edge:8092` to `<release>-edge.<namespace>.svc:8444`.

The network policies treat each TLS port as its plain twin. With `edge.networkPolicy.managedExternally`, add `tls.edgePort` to the
rule made outside. A rotated certificate is served from the next handshake on, as on the internal listener.

**Going back:** first the callers, to their old address, then the setting. A caller still on a TLS port fails.
Before going back to a version below 0.95.0, remove the `tls` block from the values: an older chart refuses values it doesn't know. The Secret
`<release>-tls` stays behind and does no harm.

### Which usernames an identity has

`POST /usernames/lookup` (authn#279), on the internal listener only, answers the reverse of `/usernames/check`: the caller
names an identity (`strategy`, `issuer`, `subject`) and gets the usernames that are its own. An identity-lifecycle
controller asks when somebody leaves, because the name the provider shows can have changed since the sign-in: the old
username then still holds the rights bound to it. It needs an opt-in of its own, `spec.usernameLookup.allowed`, because it
tells more than the check, which only answers about a name the caller already knows.

- **The source** is the claim on the session Secrets, which outlives the credential: a stripped or ended session and a
  reservation count. The username is the Secret's annotation, else its certificate's CommonName, never the Secret's name,
  which is a lossy rewrite. Step-up and delegated credentials are copies of a session and are skipped.
  With `people.keepOwner` on, a username without a Secret counts when its `Person` object says that it is the identity's.
- **`signedIn`** is `false` for a name that is only reserved for the identity.
- **`complete`** is `false` when some Secret could be this identity's and doesn't say so: it has no readable claim and the
  strategy that wrote it is the one asked about, or isn't recorded; or it is the identity's and says no username. The
  usernames of the first kind are listed in `unassigned`. The next sign-in of the strategy that wrote it adds the
  claim; one with no recorded strategy stays unassigned until an administrator writes the claim.
- **An unknown issuer is refused, not answered with "none".** When no username is found and no configuration of the strategy
  has the issuer (`spec.issuer`, else the discovered one; for `ldap` and `oauth` the config's name), the answer is `400`
  `IssuerUnknown`: a caller with a wrong or old issuer would otherwise read "never signed in". Usernames that are found are
  answered also when the issuer was taken out of the configuration.
- **When a claim goes.** authn writes the claim with the credential, before the token is answered, and reads the Secrets from
  the API server, not from a cache. It never removes a person's claim: an expired, stripped, ended or blocked session keeps it.
  Only a released reservation goes, and what an administrator deletes by hand.
- **Every page is read before anything is answered.** A failed read is `503` `UsernameLookupFailed`, never a shorter list.

### Reserving a username for an identity

`POST /usernames/reserve` and `POST /usernames/release`, on the internal listener only beside
`/usernames/check`, let an access-request controller say whose a name is **before** that person
has ever signed in, so the rights it binds to the name (a RoleBinding naming them) can't be taken
by anyone else. A service may call them only if its `ServiceAccount` mapping sets
`spec.usernameReserve.allowed: true` (absent means no, and the check's opt-in is not this one);
it authenticates exactly as on `/usernames/check`.

Both take `{"username": "<name>", "claimant": {"strategy": "oidc", "issuer": "<iss>", "subject": "<id>"}}`;
the strategies are `oidc`, `ldap` and `oauth`, the identity sources whose names come from outside.

- **Reserve** applies the rules of a first sign-in of an identity source, from the one name guard
  (`nameGuard.admit`, never a copy of it): a reserved name, one
  the installation [gives to nobody new](#usernames-given-to-nobody-new), a name exact naming can't issue, a
  provisioned name, a name another claim holds, a legacy Secret of somebody else, and **a name a
  RoleBinding or ClusterRoleBinding already names**, each a `409` with a cause of its own (`NameReserved`,
  `NameProvisioned`, `NameClaimed`, `NameHeldLegacy`, `NameBound`; `422 NameInvalid` for a name that is not issuable). There is no
  override for the last one: giving away a name that is already bound stays a deliberate manual act (the
  case above). When the name is free it writes the session Secret's shell, **create only**: the name per
  the naming, type `Opaque`, no data, no labels, the annotations `authn.krateo.io/username`,
  `authn.krateo.io/claim` (authn's own compact form) and `authn.krateo.io/reserved-at` (RFC 3339, UTC),
  and answers `200 {"reserved": true, "changed": true}`. The **same identity again** writes nothing and answers
  `"changed": false`, also after the account signed in or a binding was added (the name is already theirs) and when two callers
  race (the Secret that appears first is read again and decided). A name held by someone else, or by a
  pre-claims Secret, is never adopted by a reservation.
- **First sign-in.** The reservation's claim is the identity's, so the first sign-in is admitted even
  with a binding on the name; its write replaces the Secret's annotations, so `reserved-at` is gone and
  the claim is authn's form. Another identity is refused `name_claimed`, as before.
- **Release** deletes the shell only if it carries **this** claimant's claim **and** was never used
  (`reserved-at` present, no certificate or other data, no stripped marker, no strategy), with the
  Secret's uid and resourceVersion as preconditions: a sign-in that wrote it in between wins. The
  answer is `200 {"released": true}`; nothing there, or a claim of another account or none, is `200
  {"released": false}` (nothing is touched or revealed); the identity's own session is `409
  NameInUse`; a race lost is `503`. A person's session Secret is never
  deleted by it.
- **With `people.keepOwner` on** the `Person` object holds the name as well. A release deletes the Secret first, then the
  object; if the second fails the answer is `503`, the name is still held, and a repeat finishes it. A reserve for the
  owner of a name whose Secret is gone writes the Secret again. A name its owner has signed in under is `409 NameInUse` for a release,
  also without its Secret.
- **What else touches the shell.** It has no strategy and no credential, so: the identity backfill counts
  it (`reserved`) and stamps nothing; the credential strip never scans it (no strategy, so no stripped
  marker); the step-up sweep reads step-up and delegated names only; certificate renewal reads authn's own
  Secret only; a person's login times are a ConfigMap the first sign-in writes. `/usernames/check` answers
  `name_claimed` (`claimedBy: you` for the claimant, however the claim is spaced); `/delegate` of that
  person's token and an exchange rest on a credential, so a reservation is `SubjectNotSignedIn` until the
  person signs in.

Decisions about an authenticated caller are audited, one record each (`authn.username.reserve`, verb `create`;
`authn.username.release`, verb `delete`; actor the caller's mapping, target the name's Secret with its uid
and resourceVersion when one was written or deleted). No log line names the caller, the name or the claimant.

### Platform names and groups
The `krateo:` prefix is the platform's. A username starting with it is reserved
(plumbing's `usernames.Reserved`, the list authn's guard, an access-request form
and an approval controller share): it names platform identities authn never issues,
such as snowplow's `krateo:public` for token-less public widgets. That matters for a
source that issues names as-is, like LDAP's `uid`. An identity source (ldap, oauth,
oidc) also may not assert a `krateo:` group: `403 PlatformGroupNotAllowed`, before
anything is minted, and a `denied` audit record. Those groups (`krateo:services`,
`krateo:cdc:*`) carry platform rights, and only identities an administrator
provisions (basic Users, ServiceAccount mappings) may carry them. authn's own
step-up group, `krateo:loa:2`, and the human marker below are authn's and don't count.

### The second factor (`secondFactor.requiredGroups`, authn#255)
A person with a group in `secondFactor.requiredGroups` gets a credential only when the sign-in **proved** a second factor.
One check, `GroupNames.checkSecondFactor`, beside `refuseGroups`, on the final groups (after a RESTAction), on every path that issues a credential from a
sign-in, and only once the password or token was verified. Order: the group-name rules, then the OIDCConfig's `allowedGroups`, then the second factor,
then the name guard: a person who may not sign in at all isn't sent off for a factor first.

- **Entries** are compared verbatim, as `groups.reserved` is: `/admins` covers `/admins` and `/admins/x` (the groups below it, by whole segment), not
  `/admins2` and not `admins`. authn refuses to start with an empty entry, whitespace at either end, a control character, `/` alone, a trailing `/`, or a
  `system:` / `krateo:` start. authn's own markers (`krateo:loa:`, the human marker) never count as a listed group.
- **The proof** is the claim of the **validated** token (the ID token on `/oidc/login` and `/oidc/stepup`, the access token on `/delegate`), named by
  the OIDCConfig's `spec.secondFactor.claim` (default `amr`) and read as a **set** of strings: order and duplicates don't matter (a step-up can list a value
  twice). `spec.secondFactor.methods` maps each value the provider sends to `password`, `otp`, `security_key`, `external_idp` or `external_second_factor`;
  only `otp`, `security_key` and `external_second_factor` prove one. A claim that is missing, null, empty, one string, a list holding a non-string, or
  holds only unmapped values proves nothing; it never fails the sign-in by itself. A RESTAction can't supply it.
- **Without `spec.secondFactor`** an OIDCConfig proves nothing: listed groups are refused there, `SignInMethodNotAllowed`. Basic, LDAP and OAuth can't prove
  one either, so a listed person is refused `SignInMethodNotAllowed` there too (the audit record of a basic or LDAP refusal carries `password`).
  A ServiceAccount mapping is a machine identity, not a sign-in, and is not checked.
- **Answers**: `SecondFactorRequired` where the provider could prove it and didn't (an OIDC sign-in with the block), `SignInMethodNotAllowed` otherwise.
  `GET /strategies` offers `extensions.secondFactorAuthCodeURL` where an OIDCConfig has both `spec.secondFactor` and `spec.stepUp`: the sign-in address with the
  step-up's `acr_values` and no `max_age`; the code goes to `/oidc/login` as for any sign-in, and authn reads the claim again.
- **Step-up**: where the OIDCConfig has `spec.secondFactor`, `POST /oidc/stepup` also requires a proving value, for everybody (after `acr` and `auth_time`).
  Without the block step-up is as it was. With `spec.secondFactor.stepUp: Record` (default `Require`) a step-up without a proving value is granted
  all the same and only recorded: the line `step-up granted` in authn's log has `secondFactorProven` and `methods` (the mapping's names, never what the
  provider sent), and the audit record has the methods. The level and its age are still required, and listed groups still need the proof.
- **`POST /delegate`** with an identity provider's access token is checked the same way (the OIDCConfig of the actor's subject-token source supplies the
  mapping). authn's **own** session token on `/delegate`, `/exchange` and `/pam/exchange` carries no proof and is **not** checked again: the check happened
  when its session was issued. Sessions issued before the list was set live to their end (`docs/certificate-renewal.md`).
- **Audit**: `krateo.audit.authentication.methods` on `authn.login.*` and `authn.stepup.oidc` from the mapping (each method once, in the mapping's order;
  `password` for basic and LDAP); left out when the provider says nothing the mapping knows. A value the mapping doesn't list is never recorded or logged.
  Reasons: `insufficient_assurance` (a provider that could prove it and didn't; on `/delegate` for both refusals) and `sign_in_method_not_allowed`.
- **At start** authn logs a warning when the list is set and no OIDCConfig can prove a factor (none has a valid `spec.secondFactor`, which always names a proving method).

### Group names the installation reserves
A group name goes into the certificate's `O=` and the token as it is, and a cluster grants
whatever its bindings name. Some clusters bind names of their own (`kubeadm:cluster-admins`, a
distribution's or provider's groups), so an identity source that sends one, or that someone who
manages groups there names by chance, would give its people those rights. Three rules, decided
in one place (`GroupNames.check`, beside `checkSystemGroups` and `checkPlatformGroups`, run by
every issuance and by the `/delegate` exchange before anything is minted):

| Rule | Applies to | Refused |
|---|---|---|
| `groups.reserved`: an exact name, or a prefix ending in `:` | every sign-in method and `/delegate` | `403 GroupNameNotAllowed` |
| `kubeadm:` groups and the exact name `authn`, built in | identity sources (ldap, oauth, oidc); a basic User, a ServiceAccount mapping or an OAuth client may still carry one unless `groups.reserved` lists it. `authn` is the group of authn's own identity, which the chart lets read RESTActions: no identity source may assert it | `403 GroupNameNotAllowed` |
| `groups.requireFullPath`: a group must start with `/` | identity sources, after a RESTAction has added its groups | `403 GroupNameNotAllowed` |

Which method can carry what, when nothing is listed and the switch is off (default); `/delegate`
applies the rules of the strategy that signed the person in:

| Method | `system:` | other `krateo:` | `kubeadm:` | any other name |
|---|---|---|---|---|
| basic, ServiceAccount mapping, OAuth client | refused | allowed | allowed | allowed |
| ldap, oauth, oidc (and a RESTAction's groups) | refused | refused (`PlatformGroupNotAllowed`) | refused (also the name `authn`) | allowed |

- **Example.** With `groups.reserved: ["viewers", "ops:"]`: `viewers` is refused (exact name);
  `ops:` and `ops:team` are refused (prefix); `/viewers`, `/ops:team`, `Viewers`, `xviewers`,
  `/team/viewers`, `/team/ops:x` and `operations` pass (to refuse the full-path forms too, list
  `/viewers` and `/ops:`). The built-in names behave the same without
  a list: `kubeadm:cluster-admins`, `/kubeadm:x` (one slash trimmed, as for `system:` and `krateo:`) and `authn` (verbatim) are refused from an
  identity source, while `authn-ops`, `/authn` and `/team/authn` pass.
- **Comparison.** `groups.reserved` entries are compared **verbatim** with the group: no slash is
  trimmed on either side, because Kubernetes compares names exactly and a full-path group `/viewers`
  never matches a binding for `viewers`; refusing it would lock people out for a harmless name. An
  operator who wants `/ops:x` refused lists `/ops:`. The comparison is **case-sensitive** (`Viewers`
  is not `viewers`), and a name that merely contains an entry (`xviewers`, `/team/ops:x`) passes.
  The built-in `kubeadm:` prefix is matched with one leading slash trimmed, as `system:` and
  `krateo:` are; the built-in name `authn` is verbatim (`/authn` passes: the chart binds `authn`).
- **Markers are exempt.** `krateo:loa:2`, `krateo:principal:human` and `krateo:principal:delegated`
  (`userinfo.IsReserved`) are authn's own, added after the identity source spoke: no entry and no
  switch counts them.
- **`/delegate`.** An exchange of authn's own token is checked when the delegated credential is
  issued (`GenerateDelegated`, or `CheckDelegated` for a token without one), an identity provider's token before any credential is asked for
  (`VouchForExchange`), both with the rule of the sign-in strategy that recorded the person. A
  namespace-scoped delegation's own group (`delegation.policies`) is vetted by its prefix and
  never by the list.
- **The answer** is `403 GroupNameNotAllowed`: it names no group and neither do the ordinary logs
  (the group is the person's data); the audit record's `user.roles` already lists them. The audit
  record is `denied`, denial reason `reserved_group`.
  `ReservedGroupNotAllowed` keeps its narrower meaning (a delegation policy's prefix, or the
  built-in `krateo:pam:`): this cause is the installation's own rule about the cluster's names,
  and an administrator reading it looks at `groups`, not at `delegation`.
- **Start.** `AUTHN_RESERVED_GROUPS` must be a JSON array of strings; an invalid entry (empty,
  whitespace at an end, a control character, only `:` or `/`) stops authn, naming its position.
  Entries under `system:`, `krateo:loa:`, `krateo:pam:`, `krateo:principal:human` and
  `krateo:principal:delegated` are
  pointless (already refused or exempt) but harmless.
- **Full paths without a path.** LDAP groups carry none: set `spec.groupPrefix` (`/ldap/`) on the
  LDAPConfig before turning `requireFullPath` on, or its sign-ins are all refused.
- **One line at start says the settings arrived.** authn writes `group name rules` with the number of
  `groups.reserved` entries (`reservedGroups`), whether `requireFullPath` is on, and the number of
  `secondFactor.requiredGroups` entries (`secondFactorRequiredGroups`): numbers and a switch, never a
  name. All zero and off is the default; if you set a list and read 0, the setting did not reach the pod.

### The human marker
`krateo:principal:human` (`userinfo.HumanGroup`) tells admission policies that a credential
was issued for a person's interactive sign-in, so a ValidatingAdmissionPolicy can require
`krateo:loa:2` of it:
`request.userInfo.groups.exists(g, g == 'krateo:principal:human')`. The match is positive,
so the marker is present on every person's credential and nothing else can carry it:

- **Added** by `userinfo.NewHumanUser` to the session credential of every basic, ldap,
  oauth and oidc sign-in (the certificate's `O=`, the JWT's `groups` and the
  `authn.krateo.io/groups` annotation are the same list), and by `NewStepUpUser` to the
  step-up credential, which carries it with `krateo:loa:2`.
- **Never added** to a serviceaccount login, to a delegated token or its delegated
  credential, or to anything an administrator provisions.
- **Stripped from every source,** like `krateo:loa:`: every `userinfo` constructor drops
  it (an IdP groups claim, an LDAP group, a RESTAction's answer, a basic User's
  `spec.groups`, a ServiceAccount mapping's `spec.groups`). A source's assertion is
  warned about as a dropped reserved group, never issued; the sign-in goes on without it.
  Basic and serviceaccount identities may still carry other `krateo:` groups.
- **Delegation strips it.** A person's token carries it, so `/delegate` removes it, and
  `krateo:loa:`, from the groups it derives (`withoutReserved`): the delegated token and
  credential carry neither, and the exchange of an ordinary person works as before. A
  delegated token's own marker (`krateo:principal:delegated`) is stripped the same way, and the
  [delegated marker](#the-delegated-marker) is added once.
- **Refused loudly** if it still reaches the generator on a serviceaccount, self or
  delegated identity (`checkGroups`), the way a session credential carrying `krateo:loa:`
  is.
- Hard-coded, not configurable. Credentials issued before this version lack it until the
  person signs in again, so a policy matching it does not gate them until they expire.

### The delegated marker
`krateo:principal:delegated` (`userinfo.DelegatedGroup`) lets admission policies select delegated
credentials, as `krateo:principal:human` selects a person's:
`request.userInfo.groups.exists(g, g == 'krateo:principal:delegated')`. The match is positive, so
every credential `POST /delegate` and `POST /delegate/token` issue carries it and nothing else can:

- **Added** once, to the token's `groups` and the certificate's `O=` alike (and so the
  `authn.krateo.io/groups` annotation), for every kind of subject: authn's own session token, an
  identity provider's access token, a client-assertion caller's, a delegated token delegated
  again (the subject's marker is stripped, then added once), and the namespace-scoped delegated
  identity (the policy's one group, and the marker).
- **Never added** to a person's sign-in or step-up, to `/exchange`, to pam, or to a ServiceAccount
  login; `checkGroups` refuses it on every credential that isn't a delegated one, and the
  generator refuses a delegated one that doesn't carry it exactly once.
- **Stripped from every source,** like `krateo:principal:human`: a groups claim, an LDAP group, a
  RESTAction's answer, a basic User's or a mapping's `spec.groups`, an OAuth client's groups, and
  the groups of a subject token a delegation reads. A delegation policy's `groupPrefix` may not
  overlap it.
- **authn's, never counted** by `groups.reserved`, `groups.requireFullPath` or an OIDCConfig's
  `allowedGroups`.
- **The credential Secret** is named by the person, the actor and the groups
  (`endpoints.DelegatedSecretName`), the marker among them: a credential issued before the marker
  existed stays under its own name, serving the tokens issued with it, and the first exchange
  after the upgrade writes a second Secret beside it. The reader's check (the certificate's `O=`
  equals the token's groups) therefore never meets a token with the marker and a certificate
  without it. The audit records list the groups as issued, the marker among them.
- Hard-coded, not configurable.

### Kubernetes system identities
No strategy, in either naming mode, is issued a Kubernetes system identity, in a JWT or a
client certificate. A `system:` group (`system:masters`, `system:authenticated`,
`system:unauthenticated`, …) is `403 SystemGroupNotAllowed` for every strategy, on login,
step-up and the `/delegate` exchange, before anything is minted. A `system:` username
(`system:anonymous`, `system:serviceaccount:…`) is refused by the name guard for every
strategy too (`name_reserved`). An identity source's names are already refused more broadly
by `usernames.Reserved` (the prefix `system`, without the colon). A basic or ServiceAccount
name is a Kubernetes object name, which can't contain a colon, so for those the guard is the
explicit form of what the apiserver rules out. snowplow relies on this: it adds
`system:authenticated` to a token's groups unless they hold `system:unauthenticated` or the
username is `system:anonymous` (snowplow#1342). `TestNoStrategyIsIssuedASystemIdentity` pins it.

### Moving a name to a new identity
An existing username can move to a new identity, for example a person's sign-in
moving from a retired GitHub OAuthConfig to a Keycloak OIDC login with the same
username, or an account that was created again at the identity provider.

**Only for the same person.** Whoever signs in with the new identity gets everything the username has. authn can't check
that it is the same person: the administrator does.

**The new account has to sign in with the same username** (OIDC: its `preferred_username`). Moving a name says which account may use it;
it doesn't map an account to a name.

There are two ways: `POST /usernames/move`, and by hand. The first needs `usernames.move.enabled` and a Secret that has a claim.

#### With `POST /usernames/move` (authn#330)

Off by default (`usernames.move.enabled`), on the public listener. An administrator calls it with their own step-up token:

```sh
curl -X POST https://<authn>/usernames/move -H "Authorization: Bearer <step-up token>" -H 'Content-Type: application/json' -d '{
  "username": "jane.doe",
  "from": {"strategy": "oidc", "issuer": "https://keycloak.example/realms/krateo", "subject": "<old sub>"},
  "to":   {"strategy": "oidc", "issuer": "https://keycloak.example/realms/krateo", "subject": "<new sub>"},
  "reason": "account_recreated",
  "reference": "OPS-1234",
  "dryRun": true
}'
```

- `from` is the identity that holds the name today, `to` the person's new one (oidc, ldap or oauth). `reason` is `account_recreated`,
  `provider_changed` or `other`. `reference` is optional: your own ticket number, 1 to 64 of `A-Z a-z 0-9 . _ / # -`. There is no field for a text.
  Control and format characters (zero width, writing direction) are refused, and so are blanks at either end. `dryRun` is `true` or `false`, never `null`.
- **Start with `dryRun: true`.** It makes every check, writes nothing and says what comes with the name: the RoleBindings and
  ClusterRoleBindings that name it (how many, and the first 100), and whether a sign-in is open. Rights given to a group don't come along: the
  new account has the groups its identity provider gives it. What the platform ties to the name, such as a workspace, stays with it; authn can't list that.
- **Who may:** a person with a step-up no older than `usernames.move.stepUpMaxAge`, whom Kubernetes gives the verb `move` on this person's
  `people.person.authn.krateo.io` ([RBAC](./rbac.md#who-may-move-a-username)). authn asks with a SubjectAccessReview before it looks anything
  up about the name, so nobody without the right learns whether it exists. No answer refuses. Nobody moves their own name, or a name to their own identity.
- **Refused, with nothing written:** `from` isn't the identity on the name's Secrets; a Secret has no claim; nobody holds the name or it is only reserved;
  `to` has another name, or authn can't tell; authn has no configuration with `to`'s issuer; the person is blocked (a move never lifts a block); the name is a
  service identity's, a reserved or a `system:` one ([causes](./api.md#usernamesmove-failures)).
- **What it does:** each session Secret of the name (exact and legacy) gets the new claim and a new `authn.krateo.io/valid-after` in the same update that takes the
  credential out, with the resourceVersion that was read; then the step-up Secret the same way; then the delegated Secrets are deleted. Tokens of
  the old identity count for nothing from the first update on. The new account signs in from one to two seconds later.
  **A client certificate the old account already has works until it expires**, as after a sign-out: the Kubernetes API server can't take one back.
- **The `Person` object comes last.** With `people.keepOwner` on, `status.ownerHash` becomes the new identity's after the Secrets. A name
  without a session Secret is moved on the object alone, when it says that the name is `from`'s and the person has signed in; its
  `validAfter` is set first. With the setting off, only an `ownerHash` that is there already is changed.
- **`200 {"moved": true}`** is a finished move. **`503` means that it may have stopped part of the way: repeat the same call.** Between two session Secrets the name
  guard lets neither identity in. The repeat finishes what is left and never ends a sign-in the new identity has made since; `{"moved": false}` says that the name
  was the new identity's already.
- **`"otherName": true` in the answer:** the move is done, and the new account has another username too, because something else gave it one at the same time (a
  second move, a first sign-in). `note` says so. Decide which one it keeps; a repeat is refused with `MoveToHasName` until then.
- **Back again:** the same call with `from` and `to` exchanged. A name that came from a local account (`basic`) can't go back this way, because `to` can't be a
  local account: do it [by hand](#by-hand).
- It happens only with this call, never as part of another one. Every call is recorded: who, for whom, the result, the reason and the reference.
  A log line names nobody. A pod that is killed between the writes and the record leaves no record, only the log line `username move starts` with no line about the
  result after it: repeat the call, which finishes the move and records that.

The record is `authn.username.move` (audit library 0.38.0): the administrator is `user.name`, the username `krateo.audit.affected_user.name`, the account
authn found on it `krateo.audit.affected_user.claim`, and the one the administrator named `krateo.audit.moved_to.claim`. `krateo.audit.dry_run` says whether
it was only a check. A call whose token isn't valid is recorded without a name. An older audit reader reports the action as unknown.

#### By hand

For a Secret without a claim, or with the call off, an administrator writes the **claim on the existing Secret**:

1. Create the new identity first, so its stable id is known: for OIDC, the `sub`
   (Keycloak: the user's id) and the issuer (`iss`, the realm URL exactly as the ID
   token carries it).
2. Write that identity's claim onto the existing `<username>-clientconfig` Secret, as
   the annotation `authn.krateo.io/claim`, a JSON array in `storage.EncodeClaim`'s
   form: `["oidc","<iss>","<sub>"]`.
3. The new identity's first sign-in finds its own claim, is admitted, and rewrites the
   Secret in place. It is admitted even though bindings already name the user: a name's
   claim is checked before anything else, and a matching claim is the identity the name
   was given to.

Any other identity with the same username is refused (`name_claimed`), and so is the
new one when no claim was written (`name_held_legacy`). The Secret is never deleted,
so anything generated from it survives (a tenant namespace that a policy creates from
the Secret, for one), and the user's bindings stay. Whoever writes the claim records
that write in its own audit trail: it decides who may sign in as that name.

**Don't delete the Secret to free the name** where a policy generates from it. With
Kyverno's `synchronize: true`, deleting the trigger deletes everything it generated
(one installation's `tenant-namespace-on-login` generates the user's tenant namespace this way).
Deleting it also doesn't free a name that bindings grant rights to (`name_bound`).

### Sign-in times (`previousLogin` and `lastLogin`)
**Prefer `previousLogin` in the [login's answer](#the-login-response-contract).** The objects described here give every person a RoleBinding of
their own, and a service that shares answers between people with the same bindings can't share any more. They'll be removed in a later version.

With `loginTimes.namespace` set (`AUTHN_LOGIN_TIMES_NAMESPACE`; off by default), every successful sign-in of a
person through basic, oidc, ldap or oauth, all of which end in the one issuance path, records two RFC 3339 UTC
times in the ConfigMap `login-times-<h>` of that namespace, `<h>` being the first 16 lowercase hex characters of
the SHA-256 of the username:

- `data.lastLogin`: this sign-in.
- `data.previousLogin`: the `lastLogin` before it; `""` at a person's first sign-in.

Only a person's sign-in counts (the credential carries the human marker): a service identity's, a step-up and a
delegated credential don't. A sign-in that is refused or fails records nothing: the times are written once the token is signed, before the answer.

authn writes the ConfigMap as itself and, at the same sign-in, makes sure the person holds a Role and a RoleBinding of
the same name in that namespace: `get` on that one ConfigMap (`resourceNames`), nothing else. They can read their own
times as themselves and can't change them. The Role and RoleBinding are created if missing and put right if they
drifted; a later sign-in never duplicates them. A concurrent sign-in of the same person that loses the write is
retried against the new version, up to 5 attempts.

A failed write is logged (`sign-in times not recorded`, naming no one) and **never fails the sign-in**.

### The Person object

With `people.namespace` set (`AUTHN_PEOPLE_NAMESPACE`; off by default), authn keeps one `Person`
(`person.authn.krateo.io/v1alpha1`, namespaced) per username in that namespace. It is what authn knows about the
name, in one place that a reader can list: `kubectl get people -n <namespace> -l authn.krateo.io/state=Blocked`.

- Name: `person-<h>`, `<h>` being the first 16 lowercase hex characters of the SHA-256 of the exact username.
- Labels: `authn.krateo.io/username-label` (the username, when it is a valid label value) and
  `authn.krateo.io/state`.
- `spec.username`: required, 1 to 1024 characters, **immutable**.
- `status.state`: `Reserved` (the name is held for an identity that has not signed in), `Active` (the person has
  signed in) or `Blocked` (written by a later step, never by a sign-in). `status.strategy`, `status.principal`,
  `status.credentialUntil` (when the credential of the last sign-in ends), `status.stepUpUntil` (when the last
  step-up's credential ends), `status.validAfter` (reserved for the removal process).
- `status.signInEnded`: `true` when the last sign-in was ended (a sign-out or `POST /sessions/end`) and nobody has signed
  in with the name since, `false` when it was not. **Missing means unknown** (an object that an older authn wrote and the
  leader hasn't gone through yet, or a name nobody has signed in with). `credentialUntil` stays as it is, because the
  certificate is accepted until then. A rule that prepares something for a person who is signed in needs both:
  `signInEnded` there and `false`, and `credentialUntil` in the future.
- `status.issuedGroups`, **only with `people.includeGroups: true`** (default false): exactly the groups issued with
  the last session credential, after `onlyAllowedGroups` and every check, without authn's own `krateo:principal:*` and
  `krateo:loa:*` marks. **They are as issued at the last sign-in, valid at most until `credentialUntil`, and not what
  the identity provider says today.** Only a sign-in renews them, a step-up never changes them, and the object doesn't
  say when the sign-in was. `[]` means that there was no group. **Missing means unknown**: the option is off, the
  object is `Reserved`, `Blocked` or retired, an older authn wrote it and nothing has written it since, or the session
  Secret doesn't say when its credential ends and its certificate can't be read (a list that is there then stays as it
  is). With the option off a value that is there is removed at the next write.
- `status.issuedGroupsIncomplete`, only beside `issuedGroups`: `true` when a group of the person is not in the list. The
  list has at most 256 groups of at most 256 characters: a longer group is left out, the 257th and later are cut. With
  `[]` it means that the person had groups and none fits. authn's own marks don't count. It is never `false`: when it is
  missing the list is complete, except on an object that an authn without this field wrote last.
- `status.account`, **only with `people.includeAccount: true`** (default false): `issuer` and `id`, the account at the
  identity provider that last signed in with this name, for oidc sign-ins only. A rule that prepares something for a new
  person can compare it to notice a different account with the same username. A sign-in with another strategy removes it,
  a step-up never changes it, and an id that is too long (issuer 1024, id 255 characters) or has control characters is
  left out, never cut. With the option off a value that is there is removed at the next write.
- `status.ownerHash`, **written with `people.keepOwner: true`** (default false): whose the username is. The SHA-256 in lowercase hex of the
  username and the identity's strategy, issuer and id, each with its length in bytes in front (8 bytes, big-endian). authn uses it when the
  sign-in Secret is missing ([below](#whose-the-username-is-peoplekeepowner)). Unlike `account` it is there for every sign-in method, and for
  a reserved and a blocked name.
- `status.retiredAt`: since when the username is [retired](#retiring-a-username). Such an object is `Blocked`, has nothing
  else in its status, and authn never changes it again. The labels stay: `authn.krateo.io/username-label`, by which a rule
  finds what belongs to the name, and the one with the state.
- A `Blocked` object has neither `issuedGroups` (nor `issuedGroupsIncomplete`) nor `account`: they go with the block,
  and come back with the next sign-in, or the next reconcile, after an unblock.
- No last sign-in (that is the [sign-in times](#sign-in-times-previouslogin-and-lastlogin)' job), no credential, no
  address.
- There is **no status subresource**: the label and the status are written in one update, so a reader never sees a
  label that says one thing and a status another.

What writes it, all as authn's own ServiceAccount:

| Event | Effect |
|---|---|
| A successful sign-in of a person (basic, oidc, ldap, oauth) | `Active`, with `strategy`, `principal`, `credentialUntil`, `signInEnded: false`. Created if missing; a `Reserved` object becomes `Active`. |
| A successful step-up | `stepUpUntil`; created `Active` if missing; `Reserved` becomes `Active`. |
| `POST /usernames/reserve` | `Reserved`, only if there is no object. A repeat of the same reserve creates it if a write failed earlier. A person who has signed in is never turned back into a reservation. |
| `POST /usernames/release` that deleted the reservation | the object is **deleted**, with the uid and resourceVersion it read as preconditions, and only when it is `Reserved`. A person who signs in between the read and the delete wins. |

A sign-in never overwrites a `Blocked` state or `validAfter`. A service identity's credential, a delegated token and a
refused or failed issuance write nothing.

**A failed write never fails or delays a sign-in beyond two seconds.** The write runs inside the sign-in, with a total
deadline of two seconds and up to 5 attempts on a conflict. A failure is logged (`person not recorded`, naming no
one), at most once a minute.

**A failed write is not forgotten.** Consumers act on a change of the object (they create things for a new person), so:
- The process retries it after about 5, 15 and 45 seconds, in the background, never in the way of the sign-in. Each
  retry carries the newest state of that person: a later sign-in replaces an older pending one, a pending step-up is
  kept beside it, a release replaces everything. **A retry never goes back behind what is stored**: if the person signed
  in (or stepped up) again at another replica meanwhile, the older `credentialUntil`, strategy and groups are not put
  back. The first write, inside the sign-in, is written as it is. At most 1024 people wait at once; after the last retry the write is
  dropped with a log line (`person not recorded: the retries failed`).
- The leader reconciles from the truth at start and about every 5 minutes (`people reconcile done` on the first pass and
  whenever it wrote). It compares the session Secrets with the objects, reading only their annotations (username,
  strategy, groups, `certificate-not-after`, `issued-at`, `valid-after`, claim) and, for a reservation, its shape. It creates or corrects what is
  missing or wrong, **writes only a real difference, never touches a `Blocked` state or `validAfter`, never moves
  `credentialUntil` back, and deletes nothing except a `Reserved` object without `ownerHash` whose reservation is gone.** The Secrets are
  listed page by page and the objects once per pass, page by page, and compared in memory: only what differs goes
  through a write, so a pass over unchanged people reads and writes nothing. The reconcile has a client of its own, so
  it does not use up the rate limit of the sign-ins. A session's username is its annotation, or else its certificate's
  CommonName; **never the Secret's name** (john.doe's Secret is `johndoe-clientconfig`). A session that names nobody
  (no annotation, no readable certificate: a stripped one without the annotation) is skipped and counted as `unnamed`
  in the log line. A reservation is read from its annotation only. An object without a Secret is left as it is, except a
  `Reserved` one without `ownerHash` whose reservation is gone. That also gives an object to every person who signed in **before** `people.namespace` was set
  or before the upgrade, within one pass of the leader starting, and it heals a write that was lost with the process.

**Every sign-in changes the object**, because `credentialUntil` is the new credential's end: a consumer that watches
the objects sees each sign-in.

**A rule may act on the object, but it is no answer to whether somebody may do something now** (the token and the certificate are; only authn writes the object, so it can be trusted for what it says). **A missing object means "unknown", not "has not signed in".** It is
written after the credential was issued, and until the leader's next pass a person may have none (the first pass runs
when the leader starts).

#### Whose the username is (`people.keepOwner`)

With `people.keepOwner: true` (`AUTHN_PEOPLE_KEEP_OWNER`; off by default, needs `people.namespace`), authn keeps on the
`Person` object whose username it is, and uses it when the sign-in Secret is missing.

1. Where the username has a session Secret or a reservation, it decides, and the object isn't asked.
2. Without one, a name whose object has `ownerHash` goes only to that identity, at a sign-in, a step-up, an exchange, a check, a reserve,
   a release, a move and a retirement. Anybody else gets `name_claimed`.
3. Without either, the name is judged as a new one.
4. If the object can't be read, or the `Person` kind isn't installed, nobody gets a name that has no Secret: `503`.
5. The Secret that is made for the owner again takes over `validAfter`, and until then authn refuses a token from before it:
   what was ended stays ended.
6. When a Secret and the object differ, authn corrects neither. The leader counts them on every pass and logs one
   warning with the number (`names`), naming nobody, when the number changes.

`ownerHash` is written by a first sign-in or a reserve where there is none, and by the leader from a Secret that says whose the name is;
only a move changes it. A release and a retirement take it away. The order of the writes:

| Event | First | Then |
|---|---|---|
| Sign-in, reserve | the Secret | the object |
| Release | the Secret is deleted | the object is deleted |
| Move | the Secrets | `ownerHash` |
| Retire | the object, without `ownerHash` | the Secrets are deleted |

- After an unblock the object of a person without a Secret stays, when it has an `ownerHash`.
- **With the setting off** nothing writes a first `ownerHash` and nothing decides by it. One that is there stays, and a move, a release and a
  retirement keep it right.
- Install the `authn-crds` chart of the same version first: with an older one the API server drops the field, and authn logs a
  warning at every pass of the leader.

The chart (see [configuration](./configuration.md)) renders a ValidatingAdmissionPolicy that lets only authn's
ServiceAccount create or update a Person, and delete one only when it is `Reserved`. A delete by anybody else is left
to RBAC (the removal process, the namespace controller and the garbage collector need it); a process that removes a
person needs the `delete` verb on `people` in that namespace from its own Role. **Nobody deletes a `Blocked` object, an
administrator with every right and authn included**: a second rule of the policy refuses it with "unblock the person
first", because for a person who has no session Secret the object is the only record of the block. The one exception
is the namespace controller (`system:serviceaccount:kube-system:namespace-controller`), so that deleting the whole
namespace does not hang.

Every credential Secret authn writes for a session, a step-up or a delegated token carries the annotation
`authn.krateo.io/issued-at`: when the stored credential was issued, RFC 3339 UTC in whole seconds. A delegated
credential that authn keeps (the stored one is still usable) keeps its own `issued-at`. It is not authorization
content and is not one of the audit's content keys.

**Leaving.** The RoleBinding is a grant and the ConfigMap is personal data, so the three objects are tied together:

- All three carry the label `identity.krateo.io/user=<usernames.Bounded(username, 56)>` (plumbing's frozen scheme, the
  one `authn.krateo.io/username-label` uses), so identity lifecycle finds the person's grant, and always the annotation
  `identity.krateo.io/username=<the exact username>`. The label is stamped only when that is a valid label value: an
  LDAP `uid` such as `John.Smith` (an uppercase first letter) bounds to a value starting with `-`, so the label is left
  off, one line is logged (`sign-in times kept without the user label`, naming no one) and the annotation still says
  whose it is. authn does not normalise LDAP usernames. Identity lifecycle is a consumer of this scheme, like the
  tenant policy (the algorithm and the bound 56 are frozen, see plumbing's `usernames.Bounded`).
- The RoleBinding is written first; the ConfigMap and the Role carry an `ownerReference` to it with
  `blockOwnerDeletion: true`. Deleting the RoleBinding with foreground propagation therefore removes both, and authn
  has no deprovision logic of its own. When the RoleBinding can't be written, nothing personal is, and a Role this sign-in created is deleted again. A RoleBinding that
  was deleted and made again has a new UID: the next sign-in points the dependents at it.
- A person's ConfigMap records a digest (`authn.krateo.io/claim-sha256`) of the verified identity's claim (issuer and
  subject). A different identity signing in under the same username (the old account was removed without its objects)
  does not inherit the previous holder's `lastLogin`: its `previousLogin` is empty.

The chart gives authn, in that namespace only, `get`, `create` and `update` on ConfigMaps, Roles and RoleBindings, and
`delete` on Roles only (to take back a Role a sign-in made when it could not write the person's RoleBinding), and `update` on `rolebindings/finalizers` (what the API server asks for an owner reference with `blockOwnerDeletion` when
`OwnerReferencesPermissionEnforcement` is on); `TestChartLoginTimesGrantsAuthnExactlyThat` fails on anything wider.
If a person is removed some other way than by deleting their RoleBinding, their objects stay: they are tiny, and authn
has no event for a removal.

### Accounts that may read credential Secrets (`credentialReaders`)

With `credentialReaders` set, the chart creates 16 Roles without rules and binds the listed accounts to all of them, and authn
writes into them the names of persons' credential Secrets (`internal/credentialreaders`): one rule, `get` on exactly these names.
All names of one person are in one Role, chosen by the username. What the accounts may do is in [RBAC](./rbac.md#accounts-that-may-read-credential-secrets).

- **When a name goes in.** After a sign-in, a step-up or a delegated credential has stored its Secret, and before it is answered. A
  sign-in puts the name of the step-up Secret in as well. This takes 2 seconds at most, and a failure never fails or changes the
  answer. The leader compares the Roles with the Secrets at its start and every 5 minutes, and adds what is missing.
- **Which Secrets.** Only a person's credential that authn wrote: the name is the one authn gives to the username on the Secret, and the
  Secret carries authn's marks (strategy, groups with the [human](#the-human-marker) or the [delegated](#the-delegated-marker) marker, and for a
  delegated one the actor). Never authn's own, a service identity's, a reserved name's or any other Secret. A Secret that doesn't say
  whose it is, such as one stored before the human marker existed, is left out and counted (`unclear`) until the person's next sign-in.
- **When a name goes.** At the leader's second pass in a row that finds no such Secret, so 5 to 10 minutes after it is gone, and only if it
  still isn't there when it is read right before the write. The same goes for a Secret that is no person's credential any more. The step-up
  name stays as long as the session Secret is there. An ended or expired sign-in keeps its Secret, and so its name. While names leave, the
  Role has the annotation `authn.krateo.io/credential-names-leaving` for a moment.
- **Anything else in these Roles** is replaced by that one rule at the next write or pass. Don't edit them.
- **Size.** A Role takes names up to about 1 MB, more than 10,000. A full one takes no more, and keeps what it has.
- **Switched off again,** Helm removes the Roles and the bindings, and with them the access, at once.

**A program that uses this** must expect that a new name works a moment later: the API server takes a changed Role over a little after
the write. Repeat a `403` for a few seconds before you treat it as an answer. It can't list or watch; it must know the name
([names](#exact-session-secret-names-exactusernames)). A `404` means that there is no such Secret (any more).

**What an operator sees.** The counter `authn.credential_readers.writes` (unit `{write}`, attribute `result`): `written`, a Role was written;
`failed`, a Role couldn't be read or brought up to date; `full`, a name didn't fit. `failed` or `full` going up means that some readers get a
`403` until the next pass, or until somebody acts. The log says it once a minute at most, with how many it stands for, and names nobody:

```json
{"level":"warn","service":"authn","error":"writing a Role of the credential readers: Forbidden (403)","count":3,"time":1798300800,"message":"credential readers: a Role was not brought up to date"}
```

A pass of the leader that changed something, or found another number of unclear Secrets, logs its numbers:

```json
{"level":"info","service":"authn","credentials":120,"unclear":2,"added":3,"removed":1,"failed":0,"time":1798300800,"message":"credential readers compared"}
```

These writes have no audit record of their own, like those of the sign-in times; the API server's audit log has them.

### Ending a sign-in and blocking a person (authn#260)

A service that opted in (`spec.sessionEnd.allowed` on its ServiceAccount mapping, default no) calls two routes on
the **internal listener**: `POST /sessions/end` and `POST /sessions/unblock`. They are for an identity-lifecycle
process that removes a person; neither is on the public listener.

**What "end" does**, for the person's Secrets only: the session Secret under each of its names (exact and legacy), the
step-up Secret, the delegated Secrets issued for the person, and a reservation of the name.

- It writes `authn.krateo.io/valid-after` (RFC 3339, whole seconds, UTC; rounded up) on the session and step-up Secrets,
  and **a token or a sign-in issued before it counts for nothing** at `/delegate` (an authn token, a delegated one
  included, and an identity provider's token), `/exchange` and `/pam/exchange`: `401 SessionEnded`. A Secret whose
  valid-after can't be read refuses too. Without `before`, the moment is one second from the write, rounded up (a token is
  signed a moment after its last check, and must not get past the limit); `before` (RFC 3339, at most a minute
  ahead of authn's clock, else `400`) ends only what was issued before it: a credential issued at or after it is kept,
  but valid-after is `before` all the same, and it never moves backwards. No `issued-at` counts as issued before.
  With `block: true`, `before` is not used: a block ends everything issued until now.
- **An identity provider's token counts from the sign-in at the provider** (`auth_time`, or `iat` when that is earlier), not from its last renewal. An agent
  connected before the person's sign-in was ended is refused also with a renewed or an offline token. The person signs in at the provider
  again and connects the agent again; while the provider still has an older session in that browser, it has to ask for the password
  (`prompt=login`). A token without a usable `auth_time` is refused once the person has a valid-after: the provider must include `auth_time` in its access
  tokens, as Keycloak's `basic` client scope does. Without a valid-after nothing is asked of `auth_time`.
- It takes the credential out of those Secrets with the same strip the expiry job uses (the claim, the username, the CA
  and the server stay, the credential keys go) and deletes the delegated Secrets, each with its uid and
  resourceVersion as preconditions. A Secret is written once, with the resourceVersion it read, and read again after a
  conflict. A Secret that is not the person's (neither its username annotation nor its certificate's CommonName is
  exactly the username, or, with a `claimant`, its claim is another's) is **left alone**; a claim that differs is
  `409 NameClaimed` and nothing is written. When the strip would leave a Secret known only by its certificate, the
  username annotation is added first. A reserved or prefixed username (`krateo:pam:`, `krateo:delegated:`, `system:`)
  or a service identity's Secret is `409 NotAPerson`.
- A sign-in that was under way when "end" ran (its request arrived before valid-after) stores nothing and is answered
  `401 SessionEnded`; nothing sleeps or waits, and a request within the next two seconds is refused once. "End" looks for the
  person's Secrets a second time at the end, for one a sign-in created meanwhile. A person's very first sign-in that
  is under way and writes after that has no Secret with a limit to read: with `block: false` it completes, and
  `block: true` refuses it.
- A sign-in or step-up that was ended while it was running gets no token, also when its credential was stored already: the
  person's block and Secrets are read again after the write, right before the token is signed. The answer is the same `401 SessionEnded`
  (`403 AccountBlocked` for a block), and no credential stays. If they can't be read it is `503`, and the credential is taken out.
- An exchange that was under way is checked again once its credential is issued, before a token is answered: at
  `/delegate` the delegated Secret just written is deleted (`401 SessionEnded`, or `403 AccountBlocked`; a stored one that was
  used again is deleted too, unless it was issued after the "end", for a newer sign-in), at
  `/pam/exchange` no token is answered (the Secret is the Grant's and ends with it).
- A person can have two session Secrets, a legacy and an exact one. The later valid-after of both counts, and a block
  on either; the first write under the exact name takes both over. Only Secrets that are provably the person's count
  (`endpoints.OwnsSecret`), so a credential that is taken out leaves the username annotation behind.
- `block` is **required**. With `block: true` the person is blocked, in two places: the `Person` object is written
  `Blocked` first, and every Secret above gets `authn.krateo.io/blocked` (the time), in the same update that strips it.
  Each Secret keeps the annotation at every later write, as it keeps valid-after. A blocked person's sign-in, step-up
  and identity provider token exchange are refused: `403 AccountBlocked`; if the person cannot be looked up the answer
  is `503` (it fails closed, after 2 seconds and one retry). **Either home says blocked and only an unblock lifts it**:
  the reconcile makes an object `Blocked` from a blocked Secret and gives a Secret the annotation its `Blocked` object
  has and it lacks, for a session with a valid-after of that moment, never the other way round; a blocked reservation is no plain reservation any more (release leaves it). With
  no Secret and no `people.namespace` there is nowhere to record the block: `409 PeopleNamespaceNotSet`.
- The answer is `200 {"ended": …, "blocked": …, "held": …}` (`held`: a reservation still holds the name). With `block: true`
  it also has `alreadyBlocked`: whether the person was blocked before this call, by whomever. Of two calls at the same moment
  exactly one gets `false`, and a repeat after a lost answer gets `true`. A failure
  after the first write is `503` and **repeating the call finishes the job**. Repeat until `200`, and report a person as
  ended or blocked only then: after a `503` the block can be recorded while a Secret still has its credential and its
  old valid-after, so a consumer still serves the person.
- **Don't delete a session Secret by hand** to end someone's access: valid-after goes with it. A request that needs the
  credential is refused, but a consumer that checks only the token (an open live connection, for example) accepts it
  until it expires. Use `/sessions/end`.

**`POST /sessions/unblock`** (`username`, optional `claimant`, optional `cause`) removes the annotation from the Secrets
first (each one changes, `authn.krateo.io/unblocked-at`, also one without the block), then the object, then the Secrets
once more, so that a reconcile under way can't write the block back. The object becomes what it was (`Active` when a session Secret exists, `Reserved` for only a reservation, deleted for a name
nobody used: it is made `Reserved` and then deleted, the one deletion the policy allows). It restores nothing:
valid-after stays and a credential taken out stays out. `200 {"changed": …}`; a failure is `503` and repeatable.

**The list of blocked people.** With `AUTHN_PEOPLE_BLOCKED_LIST` set to `report` or `refuse` (default `off`: the list is neither read nor
written), authn keeps the usernames of all blocked people in one object too, so that an admission policy can read it by a fixed name: the
`BlockedPeople` (`person.authn.krateo.io/v1alpha1`) named `blocked`, in `people.namespace`. `spec.usernames` has one entry for each: the exact
username, and when it was blocked (RFC 3339; for an entry the comparison below adds, the person's `validAfter`). It is a copy: the `Person` objects
say who is blocked. Any other value, or no `people.namespace`, stops the start.
- A block writes the `Person`, then the list, then the Secrets. An unblock takes the name off the list last.
- With `refuse` a list that can't be read or written is `503 SessionEndFailed`: repeat the call, as for every other step. The sign-in is ended all the
  same. With `report` the call goes on, and the log says so.
- The leader compares the list with the `Person` objects at start and about every 5 minutes, after its reconcile, and corrects it in both
  directions. When that is complete the log says `list of blocked people compared`, with `entries`, `added` and `removed`, and never a name.
  After switching the list on it can be old, or empty, until that line. After a reconcile that wasn't complete it only adds.
- **The list holds at most 1 MiB**, about 15,000 names of 40 characters. When a block finds it full, the person is blocked and the sign-in
  ended, but the name isn't in the list: with `refuse` the answer is `507 BlockedListFull` (a repeat doesn't help until somebody is unblocked), with
  `report` the log says so. The leader's log has an error with the number `leftOut` as long as somebody is missing.
- Two gauges, from the leader's comparison: `authn.people.blocked.entries` (unit `{person}`), the names in the list, and
  `authn.people.blocked.compared` (unit `s`), the Unix time of the last complete comparison. A replica that was the leader before goes on
  sending its last values: the one with the latest time counts.

**`POST /logout`** is the same end, asked by the person, on the public listener (authn#192): their own token says whose sign-ins end, all of them, and
nobody is blocked.
- The token must be the person's own (`principal` `human`, no `act`, no `aud`) and unexpired. A step-up token is one.
- **A token older than the person's valid-after was signed out already.** With it the call finishes what was issued before that moment (the repeat
  after a `503`) and leaves a newer sign-in alone, so it is not refused `SessionEnded` as elsewhere.
- **The answer waits until valid-after has passed**, one to two seconds, so that whoever signs in after it is let in. The access ends at the write,
  before the wait. A failure is answered at once. The wait is at most 3 seconds, also when an earlier end with `before` lies further ahead.
- The work is bounded to 2 seconds and goes on when the caller goes away: a page that signs out is often closed right after.

**Before `spec.sessionEnd.allowed` is set for any service:**
- `people.namespace` is set: a person who never signed in has no Secret, and the block is then on the `Person` object only.
- Every component that uses a person's credential from the session Secret compares the token's `iat` with
  `authn.krateo.io/valid-after` first (`endpoints.CheckValidAfter`, plumbing 1.147.0). Without that, `block: false` is not
  safe: a token from before the end works again there as soon as the person signs in anew and the Secret holds a credential
  once more. Krateo's API checks it from snowplow 1.12.98 on. A Secret without a credential is refused by snowplow 1.12.96 and later, so with `block: true`, where no
  new credential comes, an older token gets nothing there.
- The portal version knows the causes `SessionEnded` and `AccountBlocked`.

Going back to an authn without these calls lifts every block and every valid-after: it doesn't know them, and the next
sign-in's write drops the annotations.

**Three words that are not the same.** The `UserLifecycle` object of the identity-lifecycle process says what is supposed
to be; it is the one truth. The label `identity.krateo.io/access=none` on a namespace means "this namespace gives no
access"; rules about namespaces read it. A `Person` that is `Blocked` means "this account may not sign in on this
installation"; rules about signing in read it. Neither of the two is derived from the other.

**What is recorded.** Calls of a verified service are audited, one record each: `authn.session.end` or
`authn.session.unblock`, whether it succeeded, was refused or failed. The service is `user.name`, the person is
`krateo.audit.affected_user.name` (missing only when the request named none that can be read), and the identity is the one
on the person's Secret, never what the caller typed. An end says how many credentials it removed
(`krateo.audit.session.credentials_removed`; a call that failed part of the way also how many are left), whether it blocked the
person, and the moment before which nothing counts. The caller's `cause` is recorded as its statement
(`krateo.audit.asserted.cause_ref.*`); authn doesn't check it.

A `POST /logout` is one record too, `authn.logout`: the person is `user.name`, and nobody is an affected user. It says how many
credentials were removed and the moment before which nothing counts, `krateo.audit.no_change` when there was nothing left to end, and on a
failure how many credentials are left. A verified token that isn't a person's own sign-in is recorded as refused
(`subject_not_a_person`); a token that doesn't verify has no record.

**Local accounts.** Both calls work for a basic `User`'s person too; the `claimant` is then `{"strategy": "basic",
"issuer": "<the User's namespace>", "subject": "<the User's name>"}`. Always send it: a local account can have the same
name as a person of an identity provider, and without it the call ends whoever holds the name. The block and the
`User`'s `spec.disabled` are two things, and neither changes the other: `disabled` only refuses that account's
password sign-in and ends nothing; the block refuses the username, whichever way it signs in, and ends what is open.
The block stays when the `User` is deleted, so an account created again under the name can't sign in until an unblock.

**If `people.namespace` is emptied later**, authn no longer reads the Person objects: a person who has a session Secret
stays blocked by its annotation, and blocked people who have none (the object was the only record) can sign in. **A
missing Person kind** (the CRD is not installed) counts as "nobody is blocked", with a warning in the log (at most one a
minute).

### Retiring a username

`POST /usernames/retire`, on the internal listener, comes after a block: **authn keeps only the name, and a retired name isn't
given to anybody again.** A service may call it only if its `ServiceAccount` mapping sets
`spec.usernameRetire.allowed: true`; no mapping has it by default.

- **What it needs.** The person is blocked (`POST /sessions/end` with `block: true`), every Secret of the username carries the
  `claimant`'s claim, and everything issued to the person has ended: the latest valid-after plus the longest lifetime authn gives
  a token or a credential now, and the end of every stored credential. Before that it is `409 NotEndedYet`, usually with
  `notBefore`. Anything that can't be read is `503`, and nothing is written. A username nobody signed in with can be retired
  too; then there is no Secret that says whose it is, and the `claimant` isn't compared with anything. With `people.keepOwner` on and
  no session Secret it is compared with the object's `ownerHash`, here and at `/sessions/end` and `/sessions/unblock`: another
  identity's is `409 NameClaimed`.
- **What it does.** It writes the `Person` object first (`state: Blocked`, `retiredAt`, nothing else), takes the name off the list of
  blocked people, and deletes the session Secret under each of its names, the step-up Secret, a reservation and the delegated
  Secrets, each with its uid and resourceVersion as preconditions. What is not the person's is left alone. After a `503` a
  repeat finishes it, and a username that is retired already is answered `200` again.
- **From then on** every sign-in with the name is refused, whichever way: a person's with `403 AccountBlocked`, a service's with
  `403 UsernameUnavailable`. `/usernames/check` answers `name_claimed` with `"retired": true`, `/usernames/reserve` is `409
  NameClaimed`, and release and unblock are `409 NameRetired`. A move is refused as for any blocked person. authn's reconcile leaves the
  object as it is, and the admission policy lets nobody delete it, as for every `Blocked` one.
- **A blocked name is taken** too: when no Secret says whose it is, `/usernames/check` and `/usernames/reserve` answer as for a name
  another identity holds. Where a Secret says whose it is, the block changes nothing in their answers.

**What is recorded.** Each call of a verified service is one record, `authn.username.retire`: the service is `user.name`, the
`Person` is the object, and the username is `krateo.audit.affected_user.name`. The identity is the one authn read on a Secret, or the
`claimant` when the object's `ownerHash` is the claimant's, never an unconfirmed one; a username without one has `krateo.audit.affected_user.no_claim`. It says how many credentials were removed, and
`krateo.audit.no_change` when the username was retired already. An older audit reader reports the action as unknown.

**Taking back a retired name** is an administrator's work by hand: delete the ValidatingAdmissionPolicyBinding
`<release>-people-writers`, delete the `Person` object, and run `helm upgrade` so that the binding is there again. In between the
policy protects no object of that namespace.

**Restoring the people namespace from a backup**, in this order: the CRDs (`authn-crds`), the namespace and its `Person` objects
as they were saved, then the `authn` chart, whose policy lets nobody but authn write them. This holds for blocked people as
well: for one without a session Secret the object is the only record of the block.

### Expired credentials are stripped, never deleted
A person's session Secret, `<username>-clientconfig`, holds the credential (the client
certificate and key, which die with the certificate) and the person's **name claim**. The
claim has to outlive the credential: deleting the Secret releases it, the person's next
sign-in is then a *first* claim, and the name guard refuses it as `name_bound`, because
their tenant RoleBindings already name them (rules 2-6 of [the name guard](#the-name-guard);
"Don't delete the Secret to free the name" above). So authn **never deletes** an expired
session Secret. With `expiredCredentials.strip` on (`AUTHN_STRIP_EXPIRED_CREDENTIALS`, off
by default), the leader replica (the one holding the renewal Lease) runs a pass every 5
minutes (`internal/credentialstrip`) that removes the credential from it and keeps the rest:

- **Removed:** the data keys `client-certificate-data` and `client-key-data`, and any
  other data key (a `kubeconfig` or a token, say) except the three that grant nothing,
  `certificate-authority-data`, `server-url` and `proxy-url`.
- **Kept:** the claim, every annotation (strategy, groups, claim, username, certificate
  validity) and label (principal, username-label), and the `ownerReferences`.
- **Added:** the annotation `authn.krateo.io/credential-stripped-at`, the strip time in
  RFC3339 UTC. It marks an *intentional* strip, so a consumer (snowplow) can tell it from
  a Secret that lost its data by format drift. A sign-in rewrites the whole Secret and so
  removes it; a Secret that carries it and holds no credential is `done` (no write).
- **Added when missing:** the annotation `authn.krateo.io/username`, taken from the certificate before it goes. With `exactUsernames` off a sign-in
  doesn't write it, and once the certificate is gone nothing else would say whose the Secret is: after `exactUsernames` was switched on, the
  person would be refused their own name. An existing value is never changed, and an unreadable certificate records nothing. `POST /sessions/end`
  does the same. A credential stripped by 0.88.0 or earlier with `exactUsernames` off lacks it: before switching on, an administrator adds the
  annotation, with the username the claim belongs to.

A Secret is stripped only when **all** hold; otherwise it is left as it is:

1. Its name ends in `-clientconfig`: step-up and delegated credentials are the step-up
   sweep's, and are deleted there.
2. Its strategy annotation is `basic`, `ldap`, `oauth` or `oidc`. A `serviceaccount`,
   authn's own (`self`), `unknown` or missing strategy is never touched.
3. Its certificate, read from the Secret itself, has been expired for 5 minutes. One that
   can't be read is kept, logged (`kept`).
4. Its owner is still provable without the certificate: it carries a claim, and with
   `exactUsernames` also the `authn.krateo.io/username` annotation (`endpoints.OwnsSecret`
   reads the certificate's CN only when the annotation is absent). Otherwise it is `kept`,
   logged by `secret.uid`.
5. The write carries the resourceVersion it listed: a login that rewrote the Secret since
   wins with a `409`, which is a skip (`conflicts`), never an error.

An admission policy may refuse the update (a trial-expiry policy on clientconfig writes,
say): the pass counts it as `refused`, logs its class, and carries on. A Secret already
stripped is not written again. Writes are audited,
`authn.credential.stripped` (see [Audit records](#audit-records)). Each pass logs one line,
`credential strip done`, with `scanned`, `stripped`, `kept`, `refused` and `conflicts`
(whole-pass counts), and a warn line per Secret kept or refused, by `secret.uid` only. A
Secret that stays kept or refused warns once per process (again if its outcome changes or
authn restarts), and the summary is printed on the first pass after start, whenever
something was stripped or conflicted, and when a kept or refused Secret is reported for the
first time: not when a pass only repeats outcomes already reported.

What a stripped Secret does elsewhere in authn:

- **The name guard** decides from the claim, as it always has, and never reads the
  certificate for a claimed Secret: the person's own identity is admitted (even while a
  RoleBinding names them), another is refused `name_claimed`. With exact names,
  ownership is the username annotation, which rule 4 required.
- **`/usernames/check`** reads the claim only: the name stays `claimed`, `claimed_by: you`
  for its holder.
- **The next sign-in** writes as every sign-in does (`storage.Put`): a CREATE first, which
  storage answers AlreadyExists, then a GET, the ownership and claim checks, and an UPDATE
  (conditional on the resourceVersion with exact names). The claim matches, so the Secret is
  rewritten with a fresh certificate and key and the marker is gone (its owners are left to
  the login as before). Admission sees both the CREATE and the UPDATE, each carrying the new
  certificate; the strip itself is one UPDATE carrying none.
- **The startup identity backfill** recognises a stripped Secret by the marker, checks it
  against the shape (a claim and a strategy, no credential), and counts it `stripped`, not
  `skipped`: no certificate to read is not an error there. A marker on a Secret that
  isn't shaped so is warned about by `secret.uid`, counted `skipped` and not written.
  Its line at start, `identity annotation backfill done`, carries `stripped` and `strippedUnnamed`: how many of them
  don't record their username. **Before switching `exactUsernames` on, `strippedUnnamed` must be 0**; each one is a person
  who would be refused their own name until an administrator adds `authn.krateo.io/username`.
- **Readers** (snowplow, core-provider) find a Secret with no certificate where they
  expect an expired one; either way the person has no valid credential until they sign in.

### Frontend
The frontend consumes `/strategies` to render the login page and the login response
(`data` + `accessToken`) to authenticate the user. CORS is enabled by default and
lets a page at any address read the answers; `cors.allowedOrigins` limits that to the addresses listed. From a page at any other
address a browser then can't sign in. authn still answers such a request, without the CORS headers, and programs aren't affected:
only browsers check them. `Access-Control-Allow-Credentials` is never sent, because authn reads no cookie. The allowed headers
include the custom `X-Auth-Code` and `X-Code-Verifier` plus the W3C trace-context headers `traceparent`/`tracestate`/`baggage`
(`listeners.go`).

Every answer, errors included, carries `X-Content-Type-Options: nosniff`: a browser takes it for the type it says it is.

### Logout
`POST /logout` ends the person's access to Krateo, and never the session at the identity
provider. authn holds no OIDC session: it exchanges the authorization code server-side, so the
browser never holds an `id_token`. Without `spec.providerSignOut` (below) the portal
does RP-initiated logout (OpenID Connect RP-Initiated Logout 1.0) itself: it redirects
to `extensions.endSessionURL` from `/strategies` with `client_id` (`extensions.clientID`)
and its own `post_logout_redirect_uri`, with no `id_token_hint`. Without the hint Keycloak
asks the person to confirm, and ends its session only after that click; someone who closes
the page stays signed in at Keycloak, and no other client gets its back-channel logout.
The IdP client must register the post-logout URI the portal sends (`https://portal.example.com/login`),
or the IdP refuses the request. An OIDCConfig with no
`end_session_endpoint` (discovery) and no `spec.endSessionURL` has no `endSessionURL`
key, and the portal can only drop its own state. authn JWTs and credentials are not
revoked by a logout at the IdP: they stay valid until they expire or `POST /logout` ends them.

**Without a question (`spec.providerSignOut`, authn#284).** `/strategies` then carries
`extensions.signOutAuthCodeURL`, the authorization request with `prompt=none` and without `acr_values` and
`max_age`, and `extensions.signOutPath`. After `POST /logout` the portal goes there, and the provider sends
the browser straight back with a code, or with `login_required` when it has no session. The portal posts the
code to `/oidc/logout` with the token `POST /logout` ended. authn exchanges it, validates the ID token as at a
sign-in, and compares its `iss` and `sub` with the identity the person's own Secrets carry
(`authn.krateo.io/claim`): if somebody else has signed in at the provider in that browser since, their session stays
and the answer is `none`. Otherwise authn posts the refresh token to the end-session endpoint and discards all
tokens. Only a `204` counts as ended; anything else, and more than five seconds, is `unconfirmed`.
This call goes from authn's pod to the provider, so the pod must reach the end-session address (as it must the token endpoint at
a sign-in). If only browsers can reach it, the answer is `unconfirmed`, or `500 OIDCDiscoveryFailed` when authn can't read the discovery
document either. The portal treats both alike: people end on the provider's own sign-out page.
`sessions: Current` ends the session of that browser, for every application that shares it at the provider, and no other
device's. The provider must accept a refresh token at its end-session endpoint, which RP-Initiated Logout doesn't
define: Keycloak does. Use it only where the client gets refresh tokens. `hack/e2e/keycloak/signout.sh` runs it on a real Keycloak.
