---
type: API
title: authn — API
description: The six *.authn.krateo.io CRDs authn owns, the HTTP surface it serves publicly, and its internal listener.
resource: serviceaccounts.serviceaccount.authn.krateo.io
tags: [crd, http, login, strategies]
timestamp: 2026-08-07T00:00:00Z
---

# API

authn exposes two contracts: the **six CRDs** it owns (five are its configuration, `Person` is what it knows)
and the **HTTP surface** it serves. The exhaustive, code-traced version of this page
is [behavior.md](./behavior.md); field-level pitfalls are in
[gotchas.md](./gotchas.md).

## The CRDs

Six namespaced CRD groups under `*.authn.krateo.io`, version `v1alpha1`, generated
from the Go types under [`go/authn/apis/`](../go/authn/apis/) (drift-gated in CI) and
shipped by the [`authn-crds` chart](../helm/authn-crds/templates/). authn only
**reads** the five that configure it, at request time and only **in its operator namespace** (`POD_NAMESPACE`). It writes
nothing of those but the conditions in the status of `User`, `LDAPConfig`, `OAuthConfig` and `OIDCConfig`.
A Secret they refer to must be in that namespace too ([behavior](./behavior.md#secrets-the-objects-refer-to)).

| CRD | Kind | Configures |
|---|---|---|
| `users.basic.authn.krateo.io` | `User` | A basic-auth user: `spec.passwordRef` (Secret selector, required), `displayName`, `avatarURL`, `groups[]`, `disabled` (optional, see below). `metadata.name` is the username. `status.conditions` has `NameAvailable` ([below](#is-a-users-name-its-own)). |
| `serviceaccounts.serviceaccount.authn.krateo.io` | `ServiceAccount` | The intra-service exchange **allowlist**: `spec.serviceAccountRef {namespace,name}` (required — the k8s SA allowed to exchange its token), `groups[]` (→ issued cert `O=`), `displayName`, optional `delegation` {`allowed`, `maxDepth` (3, 1–8), `subjectTokens[]` {`oidcConfig`, `audiences[]`}, `audiences[]`, `audienceRequired`, `tokenOnlyAudiences[]`, `subjectAudiences[]`} lets the service use `POST /delegate`, exchange an identity provider's access tokens from the listed OIDCConfigs (#155), ask for the listed token audiences (and, with `audienceRequired`, for nothing else), get the tokens for its `tokenOnlyAudiences` without a delegated credential, and exchange authn tokens that are for one of its own `subjectAudiences`, optional `clientAssertion` {`certificateSecretName`} lets it authenticate at the internal `POST /delegate/token` with a JWT it signs (RFC 7523), optional `principal` (`agent`, `controller` or `service`, the default) is signed into its tokens as the `principal` claim, optional `usernameCheck` {`allowed`} lets the service use the internal `POST /usernames/check`, optional `usernameLookup` {`allowed`} lets it use the internal `POST /usernames/lookup` (which usernames an identity has, authn#279), optional `usernameReserve` {`allowed`} lets it use the internal `POST /usernames/reserve` and `POST /usernames/release` (a name held for one identity before its first sign-in, #261), optional `sessionEnd` {`allowed`} lets it use the internal `POST /sessions/end` and `POST /sessions/unblock` (authn#260), optional `usernameRetire` {`allowed`} lets it use the internal `POST /usernames/retire`. `metadata.name` is the issued username. |
| `ldapconfigs.ldap.authn.krateo.io` | `LDAPConfig` | An LDAP server: `dialURL` + `baseDN` (required), optional `bindDN`/`bindSecret` (anonymous bind if omitted), `tls` (StartTLS) and `tlsCA` (a Secret key with the server's CA; the server's certificate is always verified, #160), `graphics`; optional `groupSearch` {`baseDN` (`spec.baseDN`), `filter` (`(\|(member={{.DN}})(uniqueMember={{.DN}}))`), `nameAttribute` (`cn`)} finds the user's groups (#72, [below](#ldap-group-search)). |
| `oauthconfigs.oauth.authn.krateo.io` | `OAuthConfig` | An OAuth2 provider: `clientID`, `clientSecretRef`, `authURL`, `tokenURL`, `redirectURL`, `scopes[]` (all required), optional `authStyle`, `restActionRef`, `graphics`. Sign-in needs `restActionRef`: its answer names the user, and must carry `subject`, the provider's stable user id (since 0.41.0). |
| `oidcconfigs.oidc.authn.krateo.io` | `OIDCConfig` | An OIDC provider: `clientID`, `redirectURI`, optional `clientSecret` (omitted: a public client, which sends no `client_secret`; every OIDC login must send a PKCE verifier, public or confidential), plus `discoveryURL` and/or explicit `authorizationURL`/`tokenURL`/`userInfoURL` (discovery fills the endpoints when any is unset), optional `tlsCA` (a Secret key with the PEM certificate(s) of the provider's private CA, trusted instead of the system roots for every call to the provider), optional `endSessionURL` (the provider's `end_session_endpoint` for RP-initiated logout; wins over the discovered one; with neither, `/strategies` omits `endSessionURL`), and `issuer` when there is no `discoveryURL` (#50); optional `stepUp` {`acrValues`, `maxAge` (5m), `sendMaxAge` (`true`; `false` leaves `max_age` out of the step-up request and `stepUpMaxAge` out of `/strategies`, while `auth_time` is still checked against `maxAge`), `ttl` (15m)} enables `/oidc/stepup` (#49); optional `allowedGroups[]` admits only users holding at least one of those groups (others get `403 GroupNotAllowed`); optional `onlyAllowedGroups` (default `false`; `true` issues only the admitted groups and needs at least one `allowedGroups` entry, else `OIDCConfigInvalid`); optional `listed` (default `true`; `false` leaves the config out of `GET /strategies`, step-up hints included, while `/oidc/login` and `/oidc/stepup` still serve it by name; not a security control, see `allowedGroups` for admission); optional `providerSignOut` {`sessions`: `Current`} lets a sign-out end the person's session at the provider without a question ([behavior](./behavior.md#logout)); optional `additionalScopes`, `restActionRef`, `graphics`. |
| `people.person.authn.krateo.io` | `Person` | What authn knows about a name, written by authn only (see [behavior](./behavior.md#the-person-object)): `spec.username` (required, immutable), `status.state` (`Reserved`, `Active`, `Blocked`), `strategy`, `principal`, `credentialUntil`, `stepUpUntil`, `validAfter`, `signInEnded` (missing: unknown), and with `people.includeGroups` `issuedGroups` (as issued at the last sign-in and renewed only by one, at most 256 of 256 characters; `[]`: no group, missing: unknown) and `issuedGroupsIncomplete` (`true` when a group was too long or one too many; never `false`), and with `people.includeAccount` `account` (`issuer`, `id`; oidc sign-ins only), and with `people.keepOwner` `ownerHash` (whose the username is, a SHA-256 in lowercase hex). `retiredAt` says since when the username is [retired](./behavior.md#retiring-a-username): the state is then `Blocked` and nothing else is there. Namespaced in `people.namespace`; no status subresource; a rule may act on it, but it is no answer to whether somebody may do something now (the token and the certificate are). |

`graphics` (`icon`, `displayName`, optional `displayNameKey` and `displayNameParams`, `backgroundColor`, `textColor`) styles the
frontend login button (`displayNameKey` is a key the portal resolves from its message catalog so the
label can be localized; `displayNameParams`, such as `{name: Keycloak}`, are the texts for the placeholders in its message: at most 10, a name of 1 to 63 characters, a text of at most 200;
`displayName` is the literal fallback; authn interprets neither); `restActionRef` points at a snowplow RESTAction that compiles
identity fields — **functionally required for OAuth2** (the token response carries no
user info), optional enrichment for OIDC.

### Is a User's name its own?

A basic `User` can be created with a name that belongs to somebody else, for example a person who signs in through OIDC, and
somebody else can take a name before its `User` first signs in. authn refuses that `User`'s sign-in, so nobody gets another
person's rights, and says so on the object:

```
kubectl get users.basic.authn.krateo.io -o wide
```

| `NameAvailable` | Reason | Meaning |
|---|---|---|
| `True` | `Available` | Nobody else holds the name |
| `False` | `HeldByAnotherIdentity` | The name belongs to another identity: a person, a reservation or a `ServiceAccount` mapping. This `User` can't sign in |
| `False` | `HeldByEarlierCredential` | A credential from before names were tied to an identity holds the name, and it isn't this `User`'s |
| `False` | `Reserved` | Nobody holds the name, and the installation [gives it to nobody new](./behavior.md#usernames-given-to-nobody-new). This `User` can't sign in |
| absent | | Not known yet, or `authn-crds` is older than the condition |

authn writes it within about a minute, on creation and whenever the answer changes, and never says who holds the name. It is for
people and tools to read: a sign-in decides for itself. It says nothing about other reasons a sign-in is refused (`spec.disabled`, a block).

### Is the connection encrypted?

`LDAPConfig`, `OAuthConfig` and `OIDCConfig` have the condition `ConnectionEncrypted` in `status.conditions`: `False` when authn calls an
address of the spec without TLS. It is information only, nothing is refused ([which addresses count](./behavior.md#is-the-connection-encrypted)).

## The HTTP surface

All paths are **literal** (exact match, no trailing slash, wrong verb → `405`);
default port `8082`.
The table is the whole surface: `TestPublicSurface` (`go/authn/routes_test.go`) pins it, so
a new route fails CI until it is reviewed and added. The same test sends every route the
inputs a caller without valid credentials can send, and fails if any answer carries key
material, a stored credential or a secret, or if authn mints a credential.

| Method | Path | Purpose |
|---|---|---|
| GET | `/strategies` | List configured strategies for the login page: one entry per config CR (`basic` appears only if ≥1 `User` exists and chart value `basic.listed` is not `false`; unlisted, `/basic/login` still serves), with `graphics` defaults filled (and `graphics.displayNameKey` and `graphics.displayNameParams` passed through when set) and `extensions.authCodeURL`/`redirectURL` for oauth/oidc. An oidc entry also has `extensions.clientID` (the OIDCConfig's `clientID`, public: it is already in `authCodeURL`; never the secret) and, when known, `extensions.endSessionURL` (`spec.endSessionURL`, else the discovery document's `end_session_endpoint`; the key is omitted, never empty, when neither exists), so the portal can do RP-initiated logout with `client_id` and its own `post_logout_redirect_uri` (see Logout in [behavior](./behavior.md)). The discovery document is kept for 5 minutes, a failed fetch for 30 seconds, or for 5 seconds when the provider didn't answer. While the fetch fails, that OIDCConfig's entry is left out and the others stay. When an entry is left out because its provider doesn't answer, or the configurations couldn't be read, the `200` also has `X-Strategies-Incomplete: true` and `Retry-After` (seconds until asking again is worthwhile), both readable across origins, and waits for that provider 1 second at most once it has failed to answer (10 the first time): a sign-in page can then say that a method is missing for now. Without the header waiting brings nothing more: an empty list then means that no method is configured, or that a provider is configured wrongly, which is in authn's log and needs an administrator; if every login endpoint is explicit, a failed fetch only omits `endSessionURL`. An oidc entry with a valid `spec.stepUp` adds `extensions.stepUpAuthCodeURL` (the complete step-up authorization request: `authCodeURL` with `acr_values` and `max_age` set; redirect to it as is, after setting your own `state` if you check one: authn never checks `state`), `stepUpPath` (where to POST the code), and, for display, `stepUpAcrValues` (space-separated) and `stepUpMaxAge` (seconds; absent when `spec.stepUp.sendMaxAge` is `false`, which also leaves `max_age` out of `stepUpAuthCodeURL`). An OIDCConfig with `spec.listed: false` is left out. The `serviceaccount` strategy is machine-to-machine and never listed. |
| GET | `/basic/login` | `Authorization: Basic` → login response. `?d` streams the kubeconfig as a file download instead. |
| POST | `/ldap/login?name=<LDAPConfig>` | JSON body `{"username","password"}` → login response. |
| GET | `/oauth/login?name=<OAuthConfig>` | `X-Auth-Code: <code>` header, plus `X-Code-Verifier: <verifier>` when the authorization request used PKCE → code exchange → RESTAction-compiled identity → login response. |
| GET | `/oidc/login?name=<OIDCConfig>` | `X-Auth-Code: <code>` header, plus `X-Code-Verifier: <verifier>` (the PKCE verifier, required on every OIDC login, public client or confidential) → code exchange → ID-token claims (UserInfo fallback) → login response. |
| POST | `/oidc/stepup?name=<OIDCConfig>` | Step-up (#49). Same input as `/oidc/login`, from an authorization request with `acr_values`. If the ID token's `acr` is in `spec.stepUp.acrValues` and its `auth_time` is within `maxAge`, authn mints a `krateo:loa:2` credential into `<user>-clientconfig-stepup` and returns `accessToken` (groups include `krateo:principal:human` and `krateo:loa:2`, expiry ≤ the certificate's), `user` and `groups`, with no `data`. The session credential is untouched. The step-up token carries the OIDC `auth_time` claim: the verified ID token's `auth_time`, in whole seconds, never `iat` or the request time (a step-up whose ID token has none is refused `StaleAuthentication`). A session token from `/oidc/login` carries none. |
| POST | `/serviceaccount/login` | `Authorization: Bearer <projected SA token, audience authn>` → TokenReview → allowlist mapping → login response. |
| POST | `/delegate` | Agent delegation ([design](./design/agent-delegation.md)), shaped like RFC 8693 token exchange. `Authorization: Bearer <the service's projected SA token, audience authn>`, and a form body with `grant_type=urn:ietf:params:oauth:grant-type:token-exchange`, `subject_token_type=urn:ietf:params:oauth:token-type:jwt` and `subject_token=<a person's authn JWT>`, or (#155) `subject_token_type=urn:ietf:params:oauth:token-type:access_token` and `subject_token=<an identity provider's access token>` from an OIDCConfig the mapping lists in `spec.delegation.subjectTokens`; the optional `audience=<value>` (at most one) must be listed in `spec.delegation.audiences` and becomes the token's `aud` (by convention the target's `<service>.<namespace>`, e.g. `snowplow.krateo-system`; see the design); with `spec.delegation.audienceRequired` it isn't optional. An authn subject token with an `aud` is exchanged only if it lists one of `spec.delegation.subjectAudiences`. The service must be mapped with `spec.delegation.allowed`. An access token is verified against its provider's JWKS (an RS256 signature with a `kid`, `iss`, `iat`, `exp`, and an `aud` the source lists) and must be an access token: `typ: at+jwt` in its header (RFC 9068) or a `typ: Bearer` claim (Keycloak), never an ID or refresh token. An OIDCConfig with `restActionRef` is refused (500): an exchange doesn't run the RESTAction its sign-in maps the person through. The provider's discovery document is cached for 5 minutes (30 seconds after a failure, a fetch timing out after 10 seconds included); the person is mapped as `/oidc/login` maps an ID token, and their username's credential Secret must already carry exactly their claim: they sign in to the portal once first. The answer is `{access_token, issued_token_type, token_type: "Bearer", expires_in}`: a JWT with the person's `sub`, `username` and `groups`, minus reserved `krateo:loa:` groups and the `krateo:principal:human` marker, and RFC 8693 `act: {sub: <service>, principal: <its mapping's kind>}`, nested for a chain. The token keeps the subject token's own `principal`. It lives at most 15 minutes, never past the subject token, and never past its credential; it can be shorter (`delegation.reuseMinRemaining`), so go by `expires_in`. Each token is issued with its **delegated credential** (authn#167): a client certificate for exactly the token's `username` (CN) and `groups` (O), requested for the token's lifetime (at least 10 minutes, the CSR API's minimum), stored in authn's namespace as the Secret `delegated-<hex SHA-256>` that plumbing's `endpoints.DelegatedSecretName(username, actor, groups)` names, one per person, actor (`act.sub`) and set of groups. When the stored one is exactly this credential, was not ended and lasts at least as long as the token, it is used and no certificate is requested ([behavior](./behavior.md#serviceaccount-serviceaccountauthnkrateoio--apisauthnserviceaccountv1alpha1typesgo)); otherwise a new one replaces it. It carries the annotations `authn.krateo.io/username`, `authn.krateo.io/actor`, `authn.krateo.io/strategy`, `authn.krateo.io/groups`, the certificate's validity, and the person's `authn.krateo.io/claim`, and no labels. snowplow serves a delegated token's apiserver calls with it, once `endpoints.CheckDelegatedCredential` finds it the token's. The person's session Secret is never touched; no kubeconfig is returned; an expired delegated Secret is deleted by the sweep. An authn token's person must still have their session Secret, whose strategy and claim the credential records. A person's exchange for an audience in `spec.delegation.tokenOnlyAudiences` is issued without a delegated credential, and a sign-out or a block doesn't take that token back ([behavior](./behavior.md#serviceaccount-serviceaccountauthnkrateoio--apisauthnserviceaccountv1alpha1typesgo)): no certificate is requested, no Secret is written, and there is no `authn.delegate.credential` record. Every check of the exchange stays; an admission policy on certificate requests or Secrets sees nothing of it. |
| POST | `/pam/exchange` | The break-glass exchange (served only when `pam.credentialsNamespace` is set). `Authorization: Bearer <the person's own step-up token>` and a body naming one Grant: a form `grant=<name>` or JSON `{"grant":"<name>"}`. The token must carry `krateo:loa:2` and an `auth_time` no older than `pam.stepUpMaxAge` (default 5m). authn reads the cluster-scoped Grant (`breakglass.krateo.io/v1alpha1`) live and refuses unless it is `Active`, not revoked, unexpired, the requester's, and approved by someone other than the requester. It then makes sure the Secret `pam-<grant>` (`kubernetes.io/tls`, in `pam.credentialsNamespace`) holds a client certificate for the Grant (CN `<certSubjectPrefix><username>`, O exactly one value, `<certGroupPrefix><grant>:<grant UID>`, the UID being the live Grant's `metadata.uid`, never valid past `status.expiresAt`), and answers `{access_token, issued_token_type, token_type: "Bearer", expires_in}`: a JWT with `aud` `krateo-pam`, `sub` and `username` `krateo:pam:user:<username>`, `pam_grant`, **no `groups` claim**, no `act`, living `min(pam.tokenTTL, time to expiresAt)` (default 10m). The certificate and key are never returned. A failure is [`/pam/exchange` failures](#pamexchange-failures). |
| POST | `/exchange` | The audience exchange (served only when `audienceExchange.audiences` is not empty). `Authorization: Bearer <the person's own step-up token>` and a body naming one audience: a form `audience=<aud>` (exactly one parameter) or JSON `{"audience":"<aud>"}` (no other field). The audience must be one the allow-list names, exactly, and never a reserved one (`krateo-pam`). The token must carry `krateo:loa:2`, `principal` `human`, no `act`, **no `aud` of any kind**, and an `auth_time` no older than that audience's `stepUpMaxAge` (default 5m). Answers `{access_token, issued_token_type: "urn:ietf:params:oauth:token-type:jwt", token_type: "Bearer", expires_in}` with `Cache-Control: no-store`: a JWT with `aud` exactly `[<audience>]`, `sub` and `username` the input's `username` byte for byte, `groups` the input's, unchanged and in the same order (so `krateo:loa:2` and `krateo:principal:human` ride along), `principal` `human`, the input's `auth_time`, no `act`, no `pam_grant`, living `min(the audience's ttl, the input token's remaining life)`. A failure is [`/exchange` failures](#exchange-failures). |
| POST | `/usernames/move` | Move a username to a new account of the same person (authn#330; served only when `usernames.move.enabled` is set). `Authorization: Bearer <the administrator's own step-up token>` and a JSON body of at most 8 KiB: `username`, `from` and `to` (each `{strategy, issuer, subject}`), `reason` (`account_recreated`, `provider_changed` or `other`), optional `reference` (a ticket number) and `dryRun`. `200 {"moved": true}`, or `false` when the name was the new account's already; `otherName` and a `note` when the new account has another username by then. With `dryRun` (`true` or `false`, not `null`) nothing is written and the answer has `bindings` (`count`, and at most 100 `items`), `signInOpen`, `blocked` and `notes`. See [behavior](./behavior.md#moving-a-name-to-a-new-identity) and [the failures](#usernamesmove-failures) |
| POST | `/logout` | Sign out everywhere (authn#192). `Authorization: Bearer <the person's own sign-in or step-up token>`, no body. Ends all of that person's sign-ins, on every device, agents working for them included, as `/sessions/end` does without a block; never anybody else's. `200 {"ended": true}` once a new sign-in is accepted again, which takes one to two seconds; `200 {"ended": false}` when nothing was left to end. A failure is [`/logout` failures](#logout-failures). |
| POST | `/oidc/logout?name=<OIDCConfig>` | End the provider's session of the browser that signs out (authn#284), after `/logout` and with the same bearer. `X-Auth-Code` and `X-Code-Verifier` come from `extensions.signOutAuthCodeURL` of `/strategies` (the portal adds its PKCE challenge and state): the provider answers it without a question. Issues nothing. `200 {"provider": "ended", "scope": "session"}`: the provider confirmed it. `none`: the browser's session there is somebody else's, and nothing was ended. `unconfirmed`: go to the provider's own sign-out page. Needs `spec.providerSignOut`. Refusals: [`/oidc/logout` failures](#oidclogout-failures). |
| GET | `/.well-known/oauth-authorization-server` | OAuth 2.0 Authorization Server Metadata (RFC 8414): `issuer` (the chart value `publicURL`, this installation's identifier; not the `iss` claim of the tokens, which is `krateo.io` in every installation), `jwks_uri` (`/.well-known/jwks.json`), `response_types_supported` (`[]`: no authorization endpoint), and the vendor extensions `x-krateo-login-endpoints` (the browser login routes and `/strategies`) and `x-krateo-openapi`. With at least one client declared (`oauthClients.clients`) it also has `token_endpoint`, `grant_types_supported` (`["client_credentials"]`), `token_endpoint_auth_methods_supported` and `token_endpoint_auth_signing_alg_values_supported`. Endpoints are absolute under `publicURL`; with none set the document is empty. It advertises what authn implements and nothing else: authn issues no ID token and is not an OpenID provider, so there is no OpenID Connect discovery document (`/.well-known/openid-configuration` is not served). |
| GET | `/openapi.json` | authn's OpenAPI 3.1 document: every route above, the bearer and basic security schemes. `TestOpenAPIMatchesTheRouteTable` fails when a route is missing from it or it describes one authn doesn't serve; update `go/authn/internal/routes/openapi/openapi.json` with the route. |
| POST | `/token` | The OAuth 2.0 token endpoint, client credentials grant: see [OAuth clients](#oauth-clients-post-token). |
| GET | `/health` | `{name,version}` once serving, `503` otherwise (process lifecycle only). |

### OAuth clients (`POST /token`)

A script or CI job outside the cluster gets a platform token the standard way (RFC 6749
section 4.4), and finds the endpoints the standard way (`GET /.well-known/oauth-authorization-server`, RFC 8414).

```sh
curl -s https://authn.example.com/token \
  -u "$CLIENT_ID:$CLIENT_SECRET" -d grant_type=client_credentials
# {"access_token":"<RS256 JWT>","token_type":"Bearer","expires_in":1800}
```

**Clients are declared**, in the chart value `oauthClients.clients` (off by default: none, so
`/token` refuses every request with `invalid_client`). A client maps to a service identity
the way a `ServiceAccount` mapping does:

```yaml
publicURL: https://authn.example.com   # https only; the one audience an assertion may carry is <publicURL>/token
oauthClients:
  clients:
    - clientId: ci-pipeline         # the client_id
      username: ci-pipeline         # the identity: the token's sub and username
      groups: [ci]                  # the token's groups and the certificate's O=
      principal: service            # agent | controller | service (default)
      maxTokenTTL: 30m              # default 1h; never longer than the certificate
      secretRef:                    # client_secret_basic, client_secret_post
        name: ci-pipeline-oauth     # key defaults to secretHash, namespace to the release's
      certificateRef:               # private_key_jwt (RFC 7523)
        name: ci-pipeline-cert      # tls.crt is the certificate of the signing key
```

The Secret under `secretRef` holds the **hex SHA-256 digest** of the client secret
(`printf '%s' "$CLIENT_SECRET" | sha256sum | cut -d' ' -f1`), never the secret. The digest is
compared in constant time, the Secret is read on every request (a rotation needs no restart),
and the chart grants authn `get` on exactly the Secrets named, by `resourceNames`. Use a
generated secret of at least 128 bits: a fast digest is only fit for one. The `username` is
issued the same way a ServiceAccount login's is: `<username>-clientconfig` is minted, which is
where snowplow reads the identity, and the token carries `iss` `krateo.io`, `sub` and
`username` the identity, `groups`, `principal` and `exp`, signed with the same key and `kid`
as every login token. A name another identity holds is refused, as everywhere. authn refuses to
start when a client declares a group that is reserved: Kubernetes' own (`system:...`), authn's own
(`krateo:loa:...`, `krateo:principal:human`, `krateo:principal:delegated`) or under a reserved delegation prefix (`krateo:pam:` and
`delegation.reservedPrefixes`). Other `krateo:` platform groups are allowed: the administrator who
declares the client decides. The claim recorded for a client's identity has the issuer
`krateo:oauth-client`, which no namespace name can be, so it can't equal a ServiceAccount login's
(whose issuer is its namespace).

**Request.** `POST`, `Content-Type: application/x-www-form-urlencoded`, with `grant_type=client_credentials`
and exactly one way to authenticate: `client_secret_basic` (the `Authorization: Basic` header, `client_id`
and secret each form-urlencoded first, RFC 6749 section 2.3.1), `client_secret_post` (`client_id` and
`client_secret` in the body) or `private_key_jwt` (`client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer`
and `client_assertion`: `iss` and `sub` the `clientId`, `aud` this installation's token endpoint URL (`publicURL` + `/token`) and nothing else: the constant `krateo.io` is in every installation, so an assertion addressed to it would replay across them,
`exp` at most 10 minutes ahead, a `jti` used once per replica, signed RS, PS or ES 256 to 512 with the key of the
`certificateRef` certificate: the verification of `/delegate/token`, shared). A secret in the URL is never read.
No `scope` is defined; one is refused (`invalid_scope`).

**Response** `200`: `{"access_token","token_type":"Bearer","expires_in"}`, `Cache-Control: no-store`.

**Errors** (RFC 6749 section 5.2, `{"error","error_description"}`):

| Code | `error` | When |
|---|---|---|
| 400 | `invalid_request` | No `grant_type`, a repeated parameter, a body that isn't a form, two authentication methods at once, or a `client_id` that disagrees with the header |
| 400 | `unsupported_grant_type` | A grant other than `client_credentials` |
| 400 | `invalid_scope` | A `scope` |
| 401 | `invalid_client`, with `WWW-Authenticate: Basic` | No authentication, an unknown client, a wrong secret, a client whose Secret or certificate is missing or unreadable, a bad or replayed assertion: one status and one body for all, so a caller can't tell which client_ids exist. The real cause is logged, without the apiserver's message |
| 429 | `temporarily_unavailable`, with `Retry-After` | More requests for one `client_id` than its budget, before it is authenticated |
| 403 | `unauthorized_client` | A cluster admission policy refused the identity's credential (`CredentialRefused` elsewhere) |
| 500 | `server_error` | authn couldn't mint the credential or sign the token (the client was authenticated) |
| 503 | `temporarily_unavailable`, with `Retry-After` | Too many sign-ins at the moment (`SignInLimitReached` elsewhere), or the cluster's signer issued no certificate in time (`SignerTimeout` elsewhere) |

**Existence is not observable.** A client that doesn't exist (or has none of the credential presented)
makes authn read the basic-login decoy Secret (`AUTHN_BASIC_DECOY_SECRET`, as `/basic/login` does), so a
refusal costs the Secret read a known client's does. **Rate limit.** Every request is counted against its
`client_id` before anything is read or minted, with the token bucket `/delegate`'s namespace-scoped grants
use (30 a minute, a burst of 10, per replica; the `client_id` is the form or Basic `client_id`, or the
assertion's `iss`). The `client_id`s no client declares share 64 buckets, so inventing names can't grow
memory and an unknown one is limited just like a known one. It also bounds the certificate signing requests
an authenticated client can cause. Keep client secrets high-entropy, and keep a gateway's limit in front if
you want one. No log line carries a secret, a digest or a client name.

A client's `<username>-clientconfig` Secret has no owner: removing a client from `oauthClients.clients`
leaves it behind (it is how the name stays reserved, and it expires with its certificate). Delete it by
hand when the identity is retired.

### The edge listener

A third port (`edge.port`, default `8092`, env `AUTHN_EDGE_PORT`) is always served. It is the **public** surface,
route for route, with the same CORS and middleware, on its own ClusterIP Service `<release>-edge` (port name `edge`,
target port named `edge`, so a pod from before an upgrade is not an endpoint of it). It differs in one thing: with
`edge.clientAddress.enabled`, it reads the one header the edge proxy overwrites and records its value as
`krateo.request.client_address` ([behavior](./behavior.md#audit-records)). It serves none of the internal listener's
paths, and `TestEdgeSurfaceIsThePublicSurface` pins both. It must differ from the public and internal ports;
authn refuses to start otherwise. The container port NAME `edge` is a contract: charts that select authn's pods directly use it as their `targetPort`, so it is never renamed (the number may change). `TestChartEdgePortNameIsAContract` pins the Deployment's port name and the Service's `targetPort`.

### TLS ports

With `tls.issuerRef` the public surface is served over TLS too, on `tls.port` (default `8443`,
Service port name `https`), and the edge listener on `tls.edgePort` (default `8444`, `edge-https`). They serve what their plain
twins serve ([behavior](./behavior.md#tls-on-the-public-surface)).

### The internal listener

A second port (`internal.port`, default `8090`, env `AUTHN_INTERNAL_PORT`) serves calls only
in-cluster services make, through the ClusterIP Service `<release>-internal`. No Ingress or
HTTPRoute may reference it: the public routes forward every path to the public port, and the
public port answers these paths `404`. `TestInternalSurface` pins the list and checks that none
of it is public. With `internal.tls.issuerRef` set (#145), it serves HTTPS only, with a
certificate for `<release>-internal.<namespace>.svc` that the caller verifies against the
platform CA (a trust-manager `Bundle`); without it, plain HTTP.

| Method | Path | Purpose |
|---|---|---|
| GET | `/openapi-internal.json` | The OpenAPI 3.1 document of this listener, marked `x-internal`: every route of this table. It is not an interface for customers and can change with any version. The public document (`/openapi.json`) doesn't describe these routes. `TestInternalOpenAPIMatchesTheRouteTable` fails when a route is missing from it. |
| POST | `/delegate/token` | The `/delegate` exchange for a service that authenticates with a **client assertion** (RFC 7523 `private_key_jwt`) instead of its ServiceAccount token, such as a gateway's built-in RFC 8693 token exchange. On the **internal** listener only, and only when it serves TLS (`internal.tls`); the public listener doesn't serve it. The same form as `/delegate`, plus `client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer`, `client_assertion=<JWT>` and, optionally, `client_id` (the mapping's name), and no `Authorization` header. The assertion's `iss` and `sub` are the mapping's name, its `aud` is `authn` (`--serviceaccount-audience`), it expires at most 10 minutes ahead, has a `jti` of at most 256 bytes, and is signed (RS, PS or ES, 256 to 512) with the key whose certificate is in `tls.crt` of the Secret `spec.clientAssertion.certificateSecretName` names, in the mapping's namespace. Each is taken once by a replica. The Secret is read on every exchange, so a rotated key needs no restart. Everything after the authentication, the answer included, is `/delegate`'s. |
| POST | `/usernames/check` | Whether a username could be given to a new identity (an access-request controller asks before creating one). `Authorization: Bearer <the service's projected SA token, audience authn>`; the service must be mapped with `spec.usernameCheck.allowed`. JSON body `{"username": "<name>"}`, the field required (an empty value is checked, and is `invalid`). `200` `{"available": true}` or `{"available": false, "reason": "<reason>"}`, reason one of `invalid` (not a name authn issues), `reserved` (also a name nobody holds that the installation [gives to nobody new](./behavior.md#usernames-given-to-nobody-new)), `name_claimed`, `name_held_legacy`, `name_provisioned`, `name_bound`: the sign-in name guard's, in its order, but stricter: any existing `<username>-clientconfig` makes the name unavailable. With exact names on (`exactUsernames.enabled`, #140), `invalid` is a name whose Secret can't be named after it exactly (so `john.doe` can be available), and a Secret under either the exact or the legacy name makes the name unavailable. It issues nothing. The body may also carry `"claimant": {"strategy": "<basic|ldap|oauth|oidc|serviceaccount>", "issuer": "<iss>", "subject": "<id>"}`, the identity the caller expects to hold the name (for a Keycloak user: `oidc`, the realm's issuer exactly as in its ID tokens, the user's id). Then a `name_claimed` answer adds `"claimedBy": "you"` when the claim is that identity's, `"another"` otherwise; no answer ever names who holds a name. A name that this identity already holds is `name_claimed` and `"you"` also when authn wouldn't issue it today, where every other caller gets `reserved` or `invalid`. With `"claimedBy": "you"` it also adds `"signedIn"`, `true` when that identity has signed in under the name and `false` when the name only holds a reservation of it (`POST /usernames/reserve`, or by hand: a claim alone doesn't mean signed in); `signedIn` is always written with `claimedBy` `you`, `false` included, and never otherwise. A claimant missing a field, or naming another strategy, is `400` `InvalidRequestBody`. With `people.namespace`, a blocked name is taken: when no Secret says whose it is, the answer is the one for a name another identity holds. A retired one is always that, and adds `"retired": true`. |
| POST | `/usernames/lookup` | Which usernames belong to an identity (authn#279). `Authorization: Bearer <the service's projected SA token, audience authn>`; the service must be mapped with `spec.usernameLookup.allowed` (the check's opt-in is not this one). JSON body `{"identity": {"strategy": "oidc"\|"ldap"\|"oauth", "issuer": "<iss>", "subject": "<id>"}}`, all required, the issuer exactly as in the ID tokens (for `ldap` and `oauth` the config's name). `200` `{"usernames": [{"username": "<name>", "signedIn": true\|false}], "complete": true\|false}`: `usernames` is always there, `[]` for none; `signedIn` is `false` for a name that is only reserved. `complete` is `false` when a Secret that could be this identity's doesn't say whose it is, and then `unassigned` lists those Secrets' usernames: an empty `usernames` means "none" only with `complete: true`. A read that fails is `503`, never an empty list. On the **internal** listener only. |
| POST | `/usernames/reserve` | Reserve a username for one identity before its first sign-in (an access-request controller does, after creating the account and before binding rights). `Authorization: Bearer <the service's projected SA token, audience authn>`; the service must be mapped with `spec.usernameReserve.allowed`. JSON body `{"username": "<name>", "claimant": {"strategy": "oidc"\|"ldap"\|"oauth", "issuer": "<iss>", "subject": "<id>"}}`, all required. Applies a first sign-in's name guard (reserved, not issuable, provisioned, held by another claim, a legacy Secret of somebody else, **already bound by a RoleBinding or ClusterRoleBinding**: each a `409` with its own cause, below), then creates the session Secret's shell (create only). `200` `{"reserved": true, "changed": true|false}` (answers in the table below). On the **internal** listener only. |
| POST | `/sessions/end` | End a person's sign-in and, with `block`, block the person (authn#260). `Authorization: Bearer <the service's projected SA token, audience authn>`; the service must be mapped with `spec.sessionEnd.allowed`. JSON body `{"username": "<name>", "block": true\|false, "claimant": {"strategy": "oidc"\|"ldap"\|"oauth"\|"basic", "issuer", "subject"}, "before": "<RFC 3339, at most a minute ahead>"?, "cause": {"group", "version", "resource", "namespace", "name", "uid", "generation"}?}`; `block` is required, and `claimant` with `block: false`. `cause` is the object the caller says caused the call: it is recorded, not checked. `before` is not used with `block: true`: a block ends everything issued until now. A token or sign-in issued before the moment counts for nothing; the Secrets' credentials are taken out and the delegated Secrets deleted. `200` `{"ended": true\|false, "blocked": true\|false, "held": true\|false}`, and with `block: true` also `"alreadyBlocked": true\|false`: whether the person was blocked before this call. It says nothing about who blocked them, and a repeat after a lost answer gets `true`. A failure after the first write is `503` and a repeat finishes it. On the **internal** listener only. See [behavior](./behavior.md#ending-a-sign-in-and-blocking-a-person-authn260). |
| POST | `/sessions/unblock` | Lift a block: the annotation on the Secrets, then the Person object. Same authentication and opt-in. Body `{"username", "claimant"?, "cause"?}`. Restores nothing. `200` `{"changed": true\|false}`; `503` is repeatable. **Internal** listener only. |
| POST | `/usernames/release` | Release a reservation. Same authentication, opt-in and body. Deletes the shell only if it carries this claimant's claim and was never signed in under (with the Secret's uid and resourceVersion as preconditions): `200` `{"released": true|false}`; a session of this account is `409` `NameInUse`; nothing else is touched. On the **internal** listener only. |
| POST | `/usernames/retire` | Retire the username of a blocked person: only the name is kept, and nobody gets it. `Authorization: Bearer <the service's projected SA token, audience authn>`; the service must be mapped with `spec.usernameRetire.allowed`. JSON body `{"username": "<name>", "claimant": {"strategy": "oidc"\|"ldap"\|"oauth"\|"basic", "issuer", "subject"}, "cause"?}` as on `/sessions/end`; the `claimant` is required. `200` `{"retired": true}`, also for a username that is retired already. A failure after the first write is `503` and a repeat finishes it. On the **internal** listener only. See [behavior](./behavior.md#retiring-a-username). |

### `/usernames/check` failures

The calling service authenticates exactly as on `/serviceaccount/login`, so every
`/serviceaccount/login` cause applies to it, with the same code. None of them answers
availability. On top of those:

| `details.causes[0].reason` | Code | Meaning | Caller should |
|---|---|---|---|
| `UsernameCheckNotAllowed` | 403 | The service's `ServiceAccount` mapping doesn't set `spec.usernameCheck.allowed: true` | Ask for access |
| `MissingUsername` | 400 | The JSON body has no `username` field | Fix the client |
| `UsernameCheckFailed` | 503 | authn could not complete a lookup (the apiserver didn't answer, or refused) | Treat the name as unavailable and retry |

A body that isn't a JSON object of at most 4 KiB is `400` `InvalidRequestBody`.

### `/usernames/lookup` failures

| `details.causes[0].reason` | Code | Meaning | Caller should |
|---|---|---|---|
| `UsernameLookupNotAllowed` | 403 | The service's `ServiceAccount` mapping doesn't set `spec.usernameLookup.allowed: true` | Ask for access |
| `IssuerUnknown` | 400 | The identity has no username, and no configuration of its strategy has its issuer: most likely the caller's issuer is wrong or old. With a username it is answered `200` | Fix the issuer; don't take it for "none" |
| `UsernameLookupFailed` | 503, with `Retry-After` | authn could not read the Secrets, or, with no username found, whether it knows the issuer | Retry; don't take it for "none" |

A body that isn't a JSON object of at most 4 KiB, or whose `identity` is missing, lacks a field or names an unknown
strategy, is `400` `InvalidRequestBody`. The caller itself is refused as on `/usernames/check`.

### `/usernames/reserve` and `/usernames/release` answers

A contract with the caller: the word is `details.causes[0].reason`, with the same status body as `/usernames/check`. The calling service authenticates as on `/usernames/check`; its causes apply with the same code.

| Request | Answer | Meaning | Caller should |
|---|---|---|---|
| reserve | `200` `{"reserved": true, "changed": true}` | The shell was written | Go on: bind the rights |
| reserve | `200` `{"reserved": true, "changed": false}` | The same account already held the name, signed in or not | Go on |
| release | `200` `{"released": true}` | This account's never-used reservation was deleted | Go on |
| release | `200` `{"released": false}` | Nothing to release: no Secret, or a claim of **another** account or none (nothing is touched or revealed) | Go on |

| `details.causes[0].reason` | Code | Request | Meaning | Caller should |
|---|---|---|---|---|
| `NameClaimed` | 409 | reserve | Another account's claim holds the name, or it is [taken](./behavior.md#retiring-a-username) without one | Choose another name |
| `NameBound` | 409 | reserve | A RoleBinding or ClusterRoleBinding already names it; no override | Give the name away by hand, or choose another |
| `NameProvisioned` | 409 | reserve | An administrator provisioned it as a basic User or ServiceAccount mapping | Choose another name |
| `NameHeldLegacy` | 409 | reserve | A Secret written before claims existed holds it | An administrator decides |
| `NameReserved` | 409 | reserve | A reserved name or prefix, or one the installation gives to nobody new | Choose another name |
| `NameInvalid` | 422 | reserve | Not a name authn issues, including one exact naming can't name its Secret after | Choose another name |
| `NameInUse` | 409 | release | This account has signed in (the Secret isn't shaped like a reservation: it records a strategy or holds a credential): the Secret is its session and is never deleted | Nothing |
| `NameRetired` | 409 | release, `/sessions/unblock` | The username is retired; nothing was written | Nothing |
| `UsernameReserveNotAllowed` | 403 | both | The mapping doesn't set `spec.usernameReserve.allowed: true` | Ask for access |
| `InvalidRequestBody`, `MissingUsername` | 400 | both | Malformed: not a JSON object of at most 4 KiB, no `username`, no `claimant`, a claimant missing `strategy`, `issuer` or `subject`, or a strategy other than `oidc`, `ldap`, `oauth` | Fix the client |
| `UsernameReserveFailed` | 503 | both | A read or the write couldn't be completed (a release that lost a race included): nothing was decided | Retry |

The caller itself is refused with `401`/`403` exactly as on `/usernames/check`.

### `/sessions/end` and `/sessions/unblock` failures

| `details.causes[0].reason` | Status | Meaning | What the caller does |
|---|---|---|---|
| `SessionEndNotAllowed` | 403 | The mapping doesn't set `spec.sessionEnd.allowed: true` | Ask for access |
| `InvalidRequestBody`, `MissingUsername` | 400 | Malformed: not a JSON object of at most 4 KiB, an unknown field, no `username`, no `claimant` with `block: false` or one missing a field, `before` not RFC 3339, a `cause` without `resource` and `name`, a value over 253 characters | Fix the call |
| `MissingBlock` | 400 | `/sessions/end` without `block` (it is required, true or false) | Fix the call |
| `BeforeTooFar` | 400 | `before` is more than a minute ahead of authn's clock | Fix the call |
| `NotAPerson` | 409 | The username is a reserved or system one, or one of its Secrets is a service identity's | Not for this route |
| `NameClaimed` | 409 | A Secret of the username carries another identity's claim than the `claimant`'s; nothing was written | An administrator decides |
| `PeopleNamespaceNotSet` | 409 | A block for a person with no Secret while `people.namespace` is empty: nowhere to record it | Set `people.namespace` |
| `BlockedListFull` | 507 | The person is blocked and the sign-in ended, but the list of blocked people is full | Unblock somebody; a repeat doesn't help before |
| `SessionEndFailed` | 503 | A read or write failed part of the way: what was done stays | Repeat the call |
| `NameRetired` | 409 | `/sessions/unblock` only: the username is retired | Nothing |

### `/usernames/retire` failures

| `details.causes[0].reason` | Status | Meaning | What the caller does |
|---|---|---|---|
| `UsernameRetireNotAllowed` | 403 | The mapping doesn't set `spec.usernameRetire.allowed: true` | Ask for access |
| `InvalidRequestBody`, `MissingUsername` | 400 | As on `/sessions/end`; also without a `claimant` | Fix the call |
| `NotBlocked` | 409 | The person is not blocked, or there is no `Person` object for the username | `POST /sessions/end` with `block: true` |
| `NotEndedYet` | 409 | What was issued to the person may still be valid. `details.causes[0].notBefore` (RFC 3339) says from when a repeat can succeed. It can be missing: then nothing says when the sign-in was ended | Repeat at `notBefore`; without it, call `/sessions/end` with `block: true` again |
| `NameClaimed` | 409 | A Secret of the username carries another identity's claim than the `claimant`'s | An administrator decides |
| `IdentityUnknown` | 409 | A Secret of the username doesn't say whose it is | An administrator decides |
| `NotAPerson` | 409 | As on `/sessions/end`; also the calling service's own name | Not for this route |
| `PeopleNamespaceNotSet` | 409 | `people.namespace` is empty: nowhere to keep the name | Set `people.namespace` |
| `UsernameRetireFailed` | 503 | A read or write failed: what was done stays | Repeat the call |

With every `4xx` nothing was written.

### `/logout` failures

| `details.causes[0].reason` | Status | Meaning | What the caller does |
|---|---|---|---|
| `MissingBearer` | 401 | No token was sent | Sign out locally |
| `TokenExpired` | 401 | The token has expired, so it proves nothing: nothing was ended. Other devices may still be signed in | Sign out locally |
| `TokenInvalid` | 401 | Not a token of this authn: nothing was ended | Sign out locally |
| `NotAPerson` | 403 | A delegated token, a service's, or one addressed to an audience (`aud`): only a person signs out, with the token of their own sign-in | Not for this route |
| `SessionEndFailed` | 503, with `Retry-After` | A read or write failed part of the way: what was done stays | Repeat the call with the same token: it finishes what was issued before the first attempt, and never ends a newer sign-in |

A page that signs out calls `/logout` first and then its identity provider's logout, and signs out locally whatever the answer is. The access
ends one to two seconds before the answer: the page closes its own live connection at the click, or that connection's `401 SessionEnded` asks
the person to sign in while they are signing out. `Retry-After` is readable across origins (`Access-Control-Expose-Headers`).

### `/oidc/logout` failures

The person is signed out of Krateo already when a page calls this, so every failure means the same to it: go to the provider's own sign-out page
(`extensions.endSessionURL`), as for `unconfirmed`. When the provider answers the authorization request with `login_required`, the browser has no session
there and this call isn't needed.

| `details.causes[0].reason` | Status | Meaning |
|---|---|---|
| `MissingConfigName`, `MissingAuthorizationCode`, `MissingCodeVerifier` | 400 | An input is missing; the code was not used |
| `MissingBearer`, `TokenExpired`, `TokenInvalid` | 401 | As for `/logout`. A token that `/logout` just ended is accepted |
| `NotAPerson` | 403 | As for `/logout` |
| `ProviderSignOutNotEnabled` | 403 | The OIDCConfig has no `spec.providerSignOut`, or its provider no end-session endpoint |
| `OIDCConfigNotFound` | 404 | No OIDCConfig of that name |

### The login response contract

Every strategy returns the same shape:

```json
{
  "accessToken": "<RS256 JWT, kid header set — see jwt-jwks.md>",
  "user":   { "displayName": "…", "username": "…", "avatarURL": "…" },
  "groups": ["…"],
  "strategy": { "kind": "oidc", "name": "keycloak" },
  "previousLogin": "2026-12-23T10:00:00Z"
}
```

`strategy` says which login issued the session, in the terms of `GET /strategies`: `kind`
is `basic`, `ldap`, `oauth`, `oidc` or `serviceaccount`, and `name` is the config CR's
name (absent for `basic` and `serviceaccount`). So `kind` and `name` find the session's
`/strategies` entry, and that entry's `extensions.stepUpAuthCodeURL` says whether it
offers a step-up. A session issued by an older authn has no `strategy`. It describes the
session for a client's display logic, and authorizes nothing. `POST /oidc/stepup` returns
no `strategy`, since its token is not a session.

`previousLogin` is when the person signed in the time before (RFC 3339, UTC), for a page that shows what happened
since. It's absent at a first sign-in, for a service and on a step-up. It isn't in the token.

The claims of `accessToken`, the optional `account_hash` among them, are in
[jwt-jwks](./jwt-jwks.md#what-a-token-looks-like).

`groups` of a basic, ldap, oauth or oidc login (and of the JWT and the certificate's `O=`)
end with the reserved group `krateo:principal:human`, which authn adds to every person's
sign-in so an admission policy can match a person positively. A serviceaccount login
never carries it, and no identity source can assert it: it is dropped from an IdP claim,
an LDAP group, a RESTAction's answer, a User's or a mapping's `spec.groups`. Credentials
issued before this version lack it until the person signs in again.

Every token `POST /delegate` and `POST /delegate/token` issue carries the group
`krateo:principal:delegated` once in its `groups`, and so does the certificate of the credential
issued with it (`O=`): admission policies can select delegated credentials, as they select a
person's by `krateo:principal:human`. No identity source can assert it, and nothing else carries
it ([behavior](./behavior.md#the-delegated-marker)).

With the chart value `signIn.returnKubeconfig: true` the answer of basic, ldap, oauth and oidc also has `data`; by default it has none.
`data` is a complete kubeconfig whose client certificate carries
`CN=username, O=groups`: the caller's Kubernetes identity, scoped from then on by
standard RBAC. It includes the certificate's private key (`client-key-data`), so never
log a success response.

If the identity was accepted but its access token can't be signed, every login answers
`500` with `details.causes[0].reason: IssuanceFailed`. Before #48, the basic, ldap,
oauth and oidc logins answered an empty `200` in that case.

**`POST /serviceaccount/login` returns no `data`**, only `accessToken`, `user` and
`groups`. The identity's kubeconfig is still minted and stored in the
`<username>-clientconfig` Secret, where in-cluster consumers read it. Service callers
use the JWT ([#36](https://github.com/krateo-platformops/authn/issues/36)). JWT lifetime = the cert lifetime knob
(`AUTHN_KUBECONFIG_CRT_EXPIRES_IN`, default 24h).

### A policy refuses the credential

authn writes the person's session Secret (`<username>-clientconfig`), the step-up Secret
(`<username>-clientconfig-stepup`) and a delegated credential's Secret with its own
permissions, so a cluster admission policy can refuse the write: an expired trial, a
suspended tenant. When the apiserver answers the Secret's create or update with `400`,
`403` or `422`, whatever the login strategy (and `/oidc/stepup`, `/delegate`), the answer
is `403` with `details.causes[0].reason: CredentialRefused`, never `IssuanceFailed`:
retrying never helps. The message is always "a cluster policy refused the credential".
No text of the policy's, and no username, is ever answered, logged or audited.

A policy author gives the refusal a meaning for the client by putting a marker in the
policy's message: `[krateo:<code>]`, where `<code>` is
a DNS label (1 to 63 lowercase letters, digits or `-`, starting and ending with a letter or digit). authn takes the first well-formed
marker in the apiserver's Status message, anywhere in it (a webhook's boilerplate around
it is fine), and answers the code as `details.causes[0].policyCode`. A marker with uppercase,
a leading or trailing `-`, an empty or over-long code is not a marker. With none, the
answer is the same without `policyCode`. The code is the only thing read from the message; it
is also in the warn log line (`policyCode`). `policyCode` is set on `CredentialRefused` only. It is not `field`, which in a Kubernetes `StatusCause` is a path to an invalid field.

A policy answering `The trial has expired. [krateo:trial-expired]` makes the response:

```json
{
  "kind": "Status",
  "apiVersion": "v1",
  "status": "Failure",
  "message": "a cluster policy refused the credential",
  "reason": "Forbidden",
  "code": 403,
  "details": {
    "causes": [
      {
        "reason": "CredentialRefused",
        "message": "a cluster policy refused the credential",
        "policyCode": "trial-expired"
      }
    ]
  }
}
```

Any other answer to the write (`401`, `404`, `409` after the retry, `429`, `5xx`) stays
`500` `IssuanceFailed`. An RBAC gap in authn's own permissions on Secrets answers `403`
too and lands here as well; authn's log line keeps the apiserver's class
(`Bad Request (400)`, `Forbidden (403)`, `Unprocessable Entity (422)`) so an operator can
tell a policy from a missing permission. The audit record of the issuance stays a
`failure` carrying the apiserver's status code.

### What a caller should do with a failure

The tables below are the **complete** list of failure causes: `TestEveryCauseIsDocumented`
(`go/authn/causes_doc_test.go`) fails the build if the source declares a cause with no row
here. A release's notes list only what that release changed.

Each row's **Caller should** column is one of seven actions. The code says whose failure it
is; the action says what helps, which the code alone can't. A redirect flow and a password
form both answer `403`, for instance, but only one of them has something to retype.

| Caller should | Meaning |
|---|---|
| Send credentials | None were sent: ask for them (a person) or attach them (a service) |
| Retype credentials | They were refused: let the person try again |
| Start the sign-in again | This attempt can't be finished, and a fresh redirect usually succeeds. If a fresh attempt fails the same way, tell an administrator: the cause is then repeatable |
| Ask for access | The identity is proven but not allowed here. An administrator grants access; retrying won't help |
| Tell an administrator | A configuration problem. Retrying won't help until it is fixed |
| Retry later | authn or a dependency failed, possibly for a moment. Retry; if it persists, tell an administrator |
| Fix the client | The request is malformed: a bug in the caller, not something a person can fix |

### Refusals every login shares

Every login that issues a credential (basic, ldap, oauth, oidc, `/oidc/stepup`,
`/serviceaccount/login`) can also answer these, after the identity is proven and before
anything is minted ([behavior](./behavior.md#the-name-guard)):

| `details.causes[0].reason` | Code | Meaning | Caller should |
|---|---|---|---|
| `UsernameUnavailable` | 403 | authn won't issue this username to this identity: it was issued to another identity, an administrator provisioned it as a basic User or ServiceAccount mapping, a RoleBinding or ClusterRoleBinding already grants rights to it, or it is reserved (`system*`, `kube-*`, `kubelet*`, `cluster-*`, `krateo:*`, `admin`, …; plumbing's `usernames` package). The last three apply to identity sources (ldap, oauth, oidc) only. Or nobody holds the name and the installation gives it to nobody new (`usernames.refusedPrefixes`, `usernames.refusedParts`), a basic User's included. With exact names on (`exactUsernames.enabled`, #140), an identity source's name whose Secret can't be named after it exactly (not a DNS-1123 subdomain, or longer than 233) is refused too (`name_not_issued`), and so is any identity whose exact Secret name holds another username's Secret. The message says only that the name isn't available; the warn line `username refused` says why | Tell an administrator |
| `SystemGroupNotAllowed` | 403 | The identity carries a `system:` group (from an IdP claim, a RESTAction, LDAP, a basic User or a mapping). Kubernetes reserves that prefix for identities the apiserver vouches for | Tell an administrator |
| `PlatformGroupNotAllowed` | 403 | An identity source (ldap, oauth, oidc) asserted a `krateo:` group (from an IdP claim, a RESTAction or LDAP group search). Those carry platform rights and come only from identities an administrator provisions (basic Users, ServiceAccount mappings). authn's own `krateo:loa:` step-up group doesn't count | Tell an administrator |
| `ReservedGroupNotAllowed` | 403 | The identity carries a group under a delegation policy's `groupPrefix` (`delegation.policies`), or a `krateo:delegated:` or `krateo:pam:` username, or a group under the built-in `krateo:pam:` prefix (reserved with no configuration). Those exist only for the namespace-scoped identity `POST /delegate` grants a caller a policy names: no login, mapping, client or ordinary delegation may assert one. The answer names neither the group nor the prefix's holder | Tell an administrator |
| `GroupNameNotAllowed` | 403 | The identity carries a group name the installation doesn't let it have: one in `groups.reserved`, a `kubeadm:` group or the name `authn` (authn's own group) from an identity source (ldap, oauth, oidc), or, with `groups.requireFullPath`, a group from an identity source that doesn't start with `/`. Also on `POST /delegate`. The answer names no group; the audit record lists them (denial reason `reserved_group`) | Tell an administrator: the directory or provider sends a name the cluster reserves |
| `SecondFactorRequired` | 403 | The identity holds a group of `secondFactor.requiredGroups` (or one below it) and the validated token of this OIDC sign-in doesn't prove a second factor: its `spec.secondFactor.claim` (default `amr`), read as a set, holds no value that `spec.secondFactor.methods` maps to `otp`, `security_key` or `external_second_factor`. Missing, empty, one string, a list with a non-string in it or only unknown values all count as not proven. On `/oidc/stepup` it is also answered to **everybody** whose OIDCConfig has `spec.secondFactor` when the level was reached without such a value. On `POST /delegate` with an identity provider's access token the message adds that the person gives the factor at their provider and the agent is connected again. The answer names no group; the audit record says `insufficient_assurance` | Send the person to `extensions.secondFactorAuthCodeURL` of `GET /strategies` (offered where the OIDCConfig has both `spec.secondFactor` and `spec.stepUp`), then to `/oidc/login` with the code |
| `SignInMethodNotAllowed` | 403 | The identity holds a listed group and signed in by a method that can't prove a second factor: `/basic/login`, `/ldap/login`, `/oauth/login`, or `/oidc/login` and `/oidc/stepup` through an OIDCConfig without `spec.secondFactor` (and `/delegate` through one, where the audit reason is `insufficient_assurance`). A ServiceAccount mapping is a machine and is not checked. Retrying the same sign-in fails again. Audit reason `sign_in_method_not_allowed` | Sign in by a method that can prove one, or tell an administrator |

A cause means the same in every table, with two exceptions. `AudienceMismatch` is the
service account's token on `/serviceaccount/login` (fix the client) and the IdP's ID
token on `/oidc/login` (tell an administrator). `TokenExpired` here is always the **ID
token the IdP just issued**, never the caller's own Krateo session.

### `/serviceaccount/login` failures

Every failure is a Kubernetes-style `Status`. **The status code says whose failure it
is**, so a client can classify on the code alone:

- `401`/`403`: authn refused the caller. Retrying unchanged fails again; the fix is the
  caller's token, audience or mapping.
- `500`: authn could not finish the job because one of its own dependencies failed.
  Nothing is known to be wrong with the caller, and the same request may succeed later.

The top-level `reason` stays generic (`Unauthorized`, `Forbidden`, `InternalError`). The
specific cause is a stable, machine-readable token in `details.causes[0].reason`,
mirroring Kubernetes `StatusDetails`:

```json
{"kind":"Status","apiVersion":"v1","status":"Failure","reason":"Forbidden","code":403,
 "message":"token audience mismatch (require \"authn\")",
 "details":{"causes":[{"reason":"AudienceMismatch","message":"token audience mismatch (require \"authn\")"}]}}
```

| `details.causes[0].reason` | Code | Meaning | Caller should |
|---|---|---|---|
| `MissingBearer` | 401 | No `Authorization: Bearer` header (also sets `WWW-Authenticate`) | Send credentials |
| `TokenNotAuthenticated` | 403 | The apiserver did not authenticate the token; its `status.error` (e.g. invalid or expired token) is in the message | Send credentials |
| `AudienceMismatch` | 403 | The token isn't bound to authn's audience (default `authn`) | Fix the client |
| `NotAServiceAccount` | 403 | The token's user isn't `system:serviceaccount:<ns>:<name>` | Fix the client |
| `NoMapping` | 403 | No `ServiceAccount` mapping allowlists this SA | Ask for access |
| `AmbiguousMapping` | 403 | More than one mapping references this SA | Tell an administrator |
| `TokenReviewFailed` | 500 | authn could not call the TokenReview API | Retry later |
| `MappingLookupFailed` | 500 | authn could not list the mappings | Retry later |
| `CredentialRefused` | 403 | A cluster admission policy (a webhook, a ValidatingAdmissionPolicy) refused the write of the credential Secret: the apiserver answered `400`, `403` or `422`. `details.causes[0].policyCode` holds the code the policy declared (see "A policy refuses the credential"), when it declared one. An RBAC gap in authn's own permissions answers `403` too and lands here; authn's log line keeps the apiserver's class (e.g. `Bad Request (400)`) to tell them apart | Tell an administrator; retrying won't help |
| `IssuanceFailed` | 500 | The caller was authenticated and mapped, but authn could not issue its clientconfig or sign its JWT | Retry later |
| `SignInLimitReached` | 503, with `Retry-After` | This authn already works on as many of these requests as `signInLimit` allows ([behavior](./behavior.md#too-many-sign-ins-at-a-time)). Nothing was checked, done or stored | Retry after `Retry-After` |
| `SignerTimeout` | 503, with `Retry-After` | The caller was authenticated, but the cluster's signer issued no certificate before the wait ended ([behavior](./behavior.md#no-certificate-in-time)). Nothing is stored. A denied or failed certificate request, and an error of the apiserver, is `IssuanceFailed` | Retry after `Retry-After` |
| `SessionEnded` | 401 | The person's sign-in was ended, by an administrator (`POST /sessions/end`) or by the person (`POST /logout`), or the request began before it was ended: a token or sign-in issued before that moment counts for nothing. Also from `/delegate`, `/exchange` and `/pam/exchange` for such a token. A sign-in that begins in the one to two seconds after an end gets a `Retry-After`: a redirect sign-in has to start over after it, its code is used up | Sign in again |
| `AccountBlocked` | 403 | The person is blocked (`POST /sessions/end` with `block: true`): no sign-in, step-up or exchange of an identity provider's token is served until an administrator unblocks them | Ask an administrator |

Values are added, never renamed, and a cause never changes its code. "authn was
unreachable" is the remaining case: no response at all.

### `/delegate` failures

The calling service authenticates exactly as on `/serviceaccount/login`, so every
`/serviceaccount/login` cause above applies to it, with the same code: a projected token
without the `authn` audience, for one, is `403 TokenNotAuthenticated`. The request's
form is checked before authn calls the apiserver. On top of those:

| `details.causes[0].reason` | Code | Meaning | Caller should |
|---|---|---|---|
| `InvalidRequestBody` | 400 | The body can't be parsed as a form | Fix the client |
| `UnsupportedGrantType` | 400 | `grant_type` isn't `urn:ietf:params:oauth:grant-type:token-exchange` | Fix the client |
| `UnsupportedSubjectToken` | 400 | `subject_token_type` is neither `urn:ietf:params:oauth:token-type:jwt` nor `urn:ietf:params:oauth:token-type:access_token` | Fix the client |
| `MissingSubjectToken` | 400 | No `subject_token`, or an empty one | Fix the client |
| `DelegationNotAllowed` | 403 | The service's `ServiceAccount` mapping doesn't set `spec.delegation.allowed: true`, or (an access token) lists no identity provider in `spec.delegation.subjectTokens` that issued it | Ask for access |
| `InvalidRequestBody` | 400 | (after the service is verified) more than one `audience`, or one that isn't a DNS-1123 subdomain or an https URI with a DNS-1123 host, an optional port and a path of unreserved characters | Fix the client |
| `InvalidTarget` | 400 | The requested `audience` isn't in the mapping's `spec.delegation.audiences` (RFC 8693's `invalid_target`), or none was requested and the mapping sets `spec.delegation.audienceRequired` | Fix the client, or ask for access |
| `ClientAssertionInvalid` | 401 | (`/delegate/token`) No client assertion, or one that doesn't authenticate a service: malformed, not signed with its mapping's registered key, for another audience, expired, too long-lived, used before, or of a service with no mapping or no registered key. One answer for all; authn's log says which | Fix the client |
| `ClientKeyUnavailable` | 500 | (`/delegate/token`) The certificate the mapping registers can't be read: the Secret is missing, its `tls.crt` isn't a certificate, or the certificate isn't valid now | Tell an administrator |
| `SubjectTokenInvalid` | 401 | The subject token isn't a JWT authn signed with its current or a previous key, or, for an access token, it doesn't verify against its provider's JWKS (signature, `alg` other than RS256, no `kid`, `iss`, `aud`, `iat`, `sub`, or a `kid` the provider's keys, read after the request arrived or after the token's `iat`, don't hold) or isn't an access token (`typ`); or it has expired | Refresh the token, retry once |
| `SubjectAudienceNotAllowed` | 403 | (an authn token) The token verified but is for another audience than this service's (`spec.delegation.subjectAudiences`). A sign-in's token has no audience and is never refused for it | Fix the client, or ask for access |
| `SubjectKeyUnavailable` | 503 | (an access token) authn can't read the key it names yet: the provider is unreachable (its discovery document or keys didn't answer: connection failure, timeout, 5xx or 429), or its key set, read shortly before, may predate a key the provider just rotated to. The answer carries `Retry-After` (seconds until authn reads the provider again, at most 30) | Retry after `Retry-After` |
| `SubjectNotAPerson` | 403 | (an access token) The token verified but carries no user session (`sid`): it is a service account's (client credentials), not a person's, so there is no one to act for (authn#165). A user's token from a provider configured to leave `sid` out of access tokens is refused too | Exchange a user's sign-in token; an admin keeps `sid` in the provider's access tokens |
| `SubjectNotSignedIn` | 403 | (an access token) The person's username has no credential Secret yet, so no claim says the name is theirs; (an authn token, authn#167) the person's session Secret is gone, so the credential the token was issued with is | Tell the person to sign in to the portal (again), then retry |
| `UsernameUnavailable` | 403 | (an access token) The username is another identity's, or its credential predates claims; (an authn token) the session Secret under the name is another identity's, or records no strategy; (either) the delegated credential's Secret name holds another person's or actor's Secret. Opaque on purpose | Contact an administrator |
| `GroupNotAllowed` / `PlatformGroupNotAllowed` / `SystemGroupNotAllowed` | 403 | (an access token) The person is in none of the OIDCConfig's `allowedGroups`, or carries a `krateo:` or `system:` group | Contact an administrator |
| `PolicyNotAllowed` | 403 | (a request with `policy` and `namespace`, and no `subject_token`) The caller is not one of the policy's `callers`, or no such policy exists: one answer for both | Ask an administrator to add the caller to the policy |
| `NamespaceNotAllowed` | 403 | (a policy request) The namespace is not available through the policy: no pattern of its `namespaces` matches the whole name, OR the namespace doesn't exist or is being deleted. One cause, one text, byte-identical, so a caller can't probe which namespaces exist; authn's audit record and log tell the two apart | Fix the request, or ask an administrator |
| `RateLimited` | 429 | (a policy request) The caller asked for scoped tokens faster than `delegation.rateLimit` allows (per caller, a token bucket: default 30 a minute, burst 10). `Retry-After` says when to ask again. Nothing was minted | Wait, and cache the token for its lifetime |
| `TTLExceedsPolicy` | 403 | (a policy request) The requested `ttl` is longer than the policy's | Ask for less |
| `DelegationTooDeep` | 403 | The actor chain, this service included, would be deeper than the mapping's `spec.delegation.maxDepth` (default 3) | Fix the client |
| `CredentialRefused` | 403 | A cluster admission policy (a webhook, a ValidatingAdmissionPolicy) refused the write of the delegated credential Secret: the apiserver answered `400`, `403` or `422`. `details.causes[0].policyCode` holds the code the policy declared (see "A policy refuses the credential"), when it declared one. An RBAC gap in authn's own permissions answers `403` too and lands here; authn's log line keeps the apiserver's class (e.g. `Bad Request (400)`) to tell them apart | Tell an administrator; retrying won't help |
| `IssuanceFailed` | 500 | authn could not sign the delegated token or mint its delegated credential (the CSR or the Secret write failed), or (an access token) no listed OIDCConfig issued it and one is misconfigured (missing, a discovery URL answering 404 or a redirect, a document without `jwks_uri`, an issuer conflict), or its OIDCConfig sets `restActionRef`. The answer never names the provider's addresses or the OIDCConfig; authn's log does | Retry later; an admin fixes the OIDCConfig |
| `SignInLimitReached` | 503, with `Retry-After` | This authn already works on as many of these requests as `signInLimit` allows ([behavior](./behavior.md#too-many-sign-ins-at-a-time)). Nothing was checked, done or stored | Retry after `Retry-After` |
| `SignerTimeout` | 503, with `Retry-After` | The caller was authenticated, but the cluster's signer issued no certificate before the wait ended ([behavior](./behavior.md#no-certificate-in-time)). Nothing is stored. A denied or failed certificate request, and an error of the apiserver, is `IssuanceFailed` | Retry after `Retry-After` |

A namespace-scoped request is one that sends `policy` (with `namespace`, and an optional `ttl` as a
Go duration; no `subject_token`, `subject_token_type`, `audience`). Only `policy` makes a request scoped: an
ordinary exchange that also sends a `ttl` or `namespace` is answered as it always was. A scoped request is
malformed, `400 InvalidRequestBody`, when a parameter is missing, repeated, not a DNS-1123 label, or the ttl isn't
a positive duration. The answer is the usual token-exchange response for the identity
`krateo:delegated:<policy>:<namespace>` whose only group is `<groupPrefix><namespace>`, with the caller as
`act.sub` and the policy's `audience` as `aud`: the request can't choose it, and the hop that accepts the
token MUST check it. There is no refresh: the policy's max ttl (set it to at least the caller's overall task
deadline plus 2 minutes) bounds the token, so ask for a `ttl` that covers the whole task. Example policy:
`incident-analysis`, audience `krateo-incident-analysis`, `groupPrefix` `krateo:incident-analysis:`, ttl `30m`.
Callers are matched by the mapping's name only. See
[design/namespace-scoped-delegation](./design/namespace-scoped-delegation.md).

### `/usernames/move` failures

Only `503` can have written something.

| `details.causes[0].reason` | Status | Meaning | What to do |
|---|---|---|---|
| `token_missing` | 401 | No `Authorization: Bearer` | Fix the client |
| `token_invalid` | 401 | Not a valid, unexpired token signed with one of authn's keys | Sign in again |
| `SessionEnded` | 401 | The administrator's own sign-in was ended | Sign in again |
| `stepup_missing` | 403 | Not a person's own step-up token: no `krateo:loa:2` or `auth_time`, a delegated token, a service's, or one addressed to an audience | Do the step-up |
| `stepup_stale` | 403 | `auth_time` is older than `usernames.move.stepUpMaxAge` | Do the step-up again |
| `AccountBlocked` | 403 | The administrator is blocked | Ask another administrator |
| `invalid_request` | 400 | The body isn't as described, has a field this call doesn't know, or a `dryRun` that is neither `true` nor `false` | Fix the request |
| `MoveNotAllowed` | 403 | The caller doesn't have the verb `move` on this person's `people.person.authn.krateo.io`. The same answer whether the name exists or not | [Give the right](./rbac.md#who-may-move-a-username) |
| `MoveOwnAccount` | 403 | The caller's own name or identity | Another administrator does it |
| `MoveToNotConfigured` | 409 | authn signs nobody in from the new identity's issuer | Check `to.issuer`: for oidc exactly the ID token's `iss` |
| `NotAPerson` | 409 | A `system:` name, a service identity's, or a stored sign-in with the strategy `unknown`, which the message says | Not for this route; for `unknown`, [by hand](./behavior.md#by-hand) |
| `NameReserved` | 409 | A name no identity source may take | Not for this route |
| `NameInvalid` | 422 | Not a name authn issues | Not for this route |
| `MoveNotHeld` | 409 | Nobody signed in under the name, or it is only reserved | Nothing to move: the new account signs in, or release the reservation |
| `MoveFromMismatch` | 409 | The name belongs to another identity than `from`, or a Secret of it doesn't say whose it is | Check `from`; without a claim, [by hand](./behavior.md#moving-a-name-to-a-new-identity) |
| `MoveUserBlocked` | 409 | The person is blocked | Lift the block first, if that is right |
| `MoveToHasName` | 409 | The new account has another username | One account has one name |
| `MoveLookupIncomplete` | 409 | A stored sign-in doesn't say whose it is, so authn can't tell whether the new account has a name | Record the identity on it (`/usernames/lookup` names them) |
| `UsernameMoveFailed` | 503, with `Retry-After` | authn couldn't decide, or stopped part of the way | Repeat the same call: it finishes the job |

### `/pam/exchange` failures

The causes are lowercase enum values, one per refusal, so a caller or an audit consumer can tell them apart;
they are added, never renamed. Refusals are logged (cause, code, `session.id`; never an identity, a
token or a credential) and audited (one record per exchange of a verified requester, issued, refused or
failed). The checks run in this order, and the first that refuses answers.

| `details.causes[0].reason` | Code | Meaning | Caller should |
|---|---|---|---|
| `token_missing` | 401 | No `Authorization: Bearer` | Fix the client |
| `token_invalid` | 401 | Not a valid, unexpired token signed with one of authn's keys | Sign in again |
| `invalid_request` | 400 | The body is not exactly one `grant`, or it is not a valid object name | Fix the client |
| `stepup_missing` | 403 | The token is not a step-up of the person's own: no `krateo:loa:2` group, no `auth_time` (a session token, or one issued before the claim existed), a delegated token, or a break-glass token | Do the in-portal step-up |
| `stepup_stale` | 403 | `auth_time` is older than `pam.stepUpMaxAge` | Do the step-up again |
| `grant_not_found` | 404 | No such Grant (read live) | Fix the client |
| `requester_mismatch` | 403 | The Grant's `spec.requester` is not the token's person | None: it is another person's grant |
| `grant_revoked` | 403 | `status.revokedBy` is set, or the phase is `Revoked`, whatever the phase says otherwise | Request a new grant |
| `grant_expired` | 403 | The phase is `Expired`, `status.expiresAt` has passed, or it is under 10m30s away and has no credential Secret yet (a repeat exchange, whose Secret exists, still gets a token): the CSR API issues no certificate under 10 minutes and authn keeps 30 seconds for the signing, so none can end by `expiresAt` | Request a new grant |
| `grant_not_active` | 403 | The phase is not `Active` (`Requested`, `Approved`, `Denied`), the Grant is being deleted, or an `Active` one has no valid `status.expiresAt` | Wait for approval, or request a grant |
| `grant_not_approved` | 403 | `status.approvedBy` is empty, or equals the requester (four-eyes: nobody approves their own grant) | Ask another administrator to approve |
| `credential_grant_mismatch` | 409 | The Secret `pam-<grant>` exists with a `breakglass.krateo.io/grant-uid` other than the live Grant's UID (a Grant re-created over a surviving Secret). authn neither reuses nor overwrites it | Tell an administrator: the break-glass controller removes it |
| `exchange_failed` | 500 | authn could not read the Grant, sign the token, issue the certificate (or the signer made one outliving the Grant: it is never stored) or store the Secret. The answer names nothing; the log has the apiserver's error class | Retry later |
| `SignerTimeout` | 503, with `Retry-After` | The caller was authenticated, but the cluster's signer issued no certificate before the wait ended ([behavior](./behavior.md#no-certificate-in-time)). Nothing is stored. A denied or failed certificate request, and an error of the apiserver, is `exchange_failed` | Retry after `Retry-After` |

### `/exchange` failures

The causes are lowercase enum values, one per refusal; they are added, never renamed. Refusals are logged
(cause, code, `session.id`; never an identity, a token or a body) and audited (one record per exchange of a
verified requester, issued, refused or failed; none when the token does not verify). The checks run in this
order, and the first that refuses answers.

| `details.causes[0].reason` | Code | Meaning | Caller should |
|---|---|---|---|
| `token_missing` | 401 | No `Authorization: Bearer` (`WWW-Authenticate: Bearer realm="krateo"`) | Fix the client |
| `token_invalid` | 401 | Not a valid, unexpired token signed with one of authn's keys, or it names no user | Sign in again |
| `invalid_request` | 400 | The body is not exactly one `audience`, or it is empty | Fix the client |
| `stepup_missing` | 403 | The token is not a step-up of the person's own: it carries any `aud` (a break-glass token, a token already exchanged, a delegated one), or no `krateo:loa:2` group, no `auth_time` or one more than 5s in the future, not `principal` `human`, or an `act` | Do the in-portal step-up |
| `audience_not_allowed` | 403 | The audience is not in the allow-list, or is reserved (`krateo-pam`) | Fix the client; tell an administrator if it should be allowed |
| `stepup_stale` | 403 | `auth_time` is older than that audience's `stepUpMaxAge` | Do the step-up again |
| `exchange_failed` | 500 | authn could not sign the token. The answer names nothing | Retry later |

### `/oidc/login` failures

The ID token is validated before any claim is used. Every failure is a `Status` body
with the same shape as above: `400` for a request authn can't act on, `404` for an
OIDCConfig that doesn't exist, `403` for a code or token authn won't accept (retrying
the same login fails again), and `500` when authn or its IdP failed.

| `details.causes[0].reason` | Code | Meaning | Caller should |
|---|---|---|---|
| `MissingConfigName` | 400 | No `?name=` | Fix the client |
| `MissingAuthorizationCode` | 400 | No `X-Auth-Code` header, or an empty one. Answered before authn looks anything up | Fix the client |
| `MissingCodeVerifier` | 400 | There is no `X-Code-Verifier` header, or an empty one, on an OIDC login or step-up, whether or not the OIDCConfig has a `clientSecret`. Answered before authn calls the IdP: the verifier binds each authorization code to the client that started the sign-in | Fix the client |
| `OIDCConfigNotFound` | 404 | No OIDCConfig has the `name` asked for | Tell an administrator |
| `AuthorizationCodeRejected` | 403 | The token endpoint refused the code itself (`error` `invalid_grant`, RFC 6749 §5.2): expired, already used, issued for another redirect URI, or a PKCE verifier that doesn't match. There is nothing to retype: start the sign-in again. If a fresh code is refused too, the cause is repeatable and needs an administrator: the authorization request's `redirect_uri` differs from `spec.redirectURI` (it can't when the client uses `/strategies`' `authCodeURL` unchanged), or the client sends the wrong verifier. The IdP answers all of these with the same `invalid_grant`, so authn can't tell them apart in the response. Its log can't either: the warn line's `reason` carries the status and the `error` code, never the IdP's `error_description`, which can name the user | Start the sign-in again |
| `IssuerMismatch` | 403 | `iss` isn't the expected issuer (exact match, including any trailing `/`) | Tell an administrator |
| `AudienceMismatch` | 403 | `aud` doesn't include `clientID`, or there are several audiences and `azp` isn't `clientID` | Tell an administrator |
| `TokenExpired` | 403 | The ID token the IdP just issued has an `exp` more than 1 minute in the past (not the caller's Krateo session). Repeating means the clocks of authn and the IdP disagree | Start the sign-in again |
| `IDTokenInvalid` | 403 | The ID token can't be decoded, `aud`/`exp` is missing or malformed, or a claim authn reads has the wrong type (`groups` not a list of strings; `preferred_username`, `name`, `picture`, `email` or `acr` not a string; `auth_time` not a number), or it has no `sub` (or an empty one), which names the identity. A `null` claim counts as omitted | Tell an administrator |
| `GroupNotAllowed` | 403 | `spec.allowedGroups` is set and the user holds none of those groups (after the RESTAction, and after reserved `krateo:loa:` groups are stripped). Applies to `/oidc/stepup` too. With `spec.onlyAllowedGroups` the groups are the admitted ones only, so a person none of whose groups are listed is refused here | Ask for access |
| `IssuerUnknown` | 500 | The OIDCConfig has neither `discoveryURL` nor `issuer` | Tell an administrator |
| `IssuerConflict` | 500 | `spec.issuer` differs from the discovery document's `issuer` | Tell an administrator |
| `OIDCConfigLookupFailed` | 500 | authn could not read the OIDCConfig, or the Secret its `spec.tlsCA` names | Retry later; an admin checks that the `tlsCA` Secret exists |
| `OIDCDiscoveryFailed` | 500 | The `discoveryURL` document could not be read: unreachable, a certificate that `spec.tlsCA` (or the system roots) doesn't verify, not `200` (a redirect is refused, not followed), or not JSON | Retry later |
| `OIDCConfigInvalid` | 500 | The authorize or token endpoint is known neither from the spec nor from discovery, the `spec.tlsCA` key holds no PEM certificate, `spec.clientSecret` or `spec.tlsCA` names a Secret outside authn's own namespace, or `spec.secondFactor` is invalid (no entry, more than 16, a value twice, empty, longer than 256 characters or with whitespace, an unknown method, or **no entry naming a method that proves a second factor** (`otp`, `security_key`, `external_second_factor`): a block that can never prove one would send every person round for a proof that can't come. The CRD's schema and a CEL rule refuse these; this catches an object that bypassed them) | Tell an administrator |
| `ClientSecretLookupFailed` | 500 | authn could not read the `clientSecret` Secret, or it has no value under the key. A named Secret never makes the client public | Retry later |
| `TokenExchangeFailed` | 500 | The code exchange failed for a reason other than the code: the token endpoint unreachable or failing, refusing authn's client credentials (`invalid_client`), redirecting (refused, never followed: the request carries the code, the verifier and, for a confidential client, the client secret), or answering something unusable. Only the status and the `error` code are logged; the IdP's answer is neither logged nor returned | Retry later |
| `UserInfoFailed` | 500 | The UserInfo call, made for claims the ID token omits, failed: unreachable, not `200` (a redirect is refused), not JSON, or a field authn asked for has the wrong type | Retry later |
| `RESTActionFailed` | 500 | The `restActionRef` RESTAction could not be resolved: snowplow answered an error, or nothing answered. When snowplow answered, the message carries its code and its reason, when that is one of Kubernetes' StatusReasons, else `unknown` (e.g. `snowplow answered 504 Timeout`); snowplow's own message is neither returned nor logged: it can name stage URLs built from the user's identity | Retry later |
| `RESTActionIdentityInvalid` | 500 | The RESTAction was resolved, but its answer isn't a usable identity: a field it sets has the wrong type (e.g. `groups` not a list). Retrying won't change it. An answer that isn't JSON at all is snowplow's failure, `RESTActionFailed` | Tell an administrator |
| `CredentialRefused` | 403 | A cluster admission policy (a webhook, a ValidatingAdmissionPolicy) refused the write of the credential Secret: the apiserver answered `400`, `403` or `422`. `details.causes[0].policyCode` holds the code the policy declared (see "A policy refuses the credential"), when it declared one. An RBAC gap in authn's own permissions answers `403` too and lands here; authn's log line keeps the apiserver's class (e.g. `Bad Request (400)`) to tell them apart | Tell an administrator; retrying won't help |
| `IssuanceFailed` | 500 | The caller was authenticated, but authn could not issue its clientconfig or sign its JWT | Retry later |
| `SignInLimitReached` | 503, with `Retry-After` | This authn already works on as many of these requests as `signInLimit` allows ([behavior](./behavior.md#too-many-sign-ins-at-a-time)). Nothing was checked, done or stored; authn sent the code and the PKCE verifier to nobody, and it keeps no `state` | Send the same request again, after `Retry-After`. Once the code has expired at the provider, start the sign-in again |
| `SignerTimeout` | 503, with `Retry-After` | The caller was authenticated, but the cluster's signer issued no certificate before the wait ended ([behavior](./behavior.md#no-certificate-in-time)). Nothing is stored. A denied or failed certificate request, and an error of the apiserver, is `IssuanceFailed` | Start the sign-in again, after `Retry-After`: the code is used up |

Before #81, a missing or unreadable OIDCConfig answered `417` without a cause, and
every other failure here without a cause answered `500`, including a refused code,
which is the caller's.

### `/oauth/login` failures

Same contract as `/oidc/login`. Before #81, a missing or unreadable OAuthConfig and
any failed code exchange answered `417`.

| `details.causes[0].reason` | Code | Meaning | Caller should |
|---|---|---|---|
| `MissingConfigName` | 400 | No `?name=` | Fix the client |
| `MissingAuthorizationCode` | 400 | No `X-Auth-Code` header, or an empty one | Fix the client |
| `OAuthConfigNotFound` | 404 | No OAuthConfig has the `name` asked for | Tell an administrator |
| `AuthorizationCodeRejected` | 403 | The token endpoint refused the code itself: `invalid_grant`, or GitHub's `bad_verification_code` (which GitHub answers with HTTP `200`) | Start the sign-in again |
| `OAuthConfigLookupFailed` | 500 | authn could not read the OAuthConfig | Retry later |
| `ClientSecretLookupFailed` | 500 | authn could not read the `clientSecretRef` Secret, it has no such key, or the reference names a namespace other than authn's own | Retry later; if it repeats, tell an administrator |
| `TokenExchangeFailed` | 500 | The code exchange failed for a reason other than the code (see `/oidc/login`), or the token type isn't `bearer` (in any case, RFC 6749 §7.1) while a RESTAction needs it | Retry later |
| `RESTActionFailed` | 500 | The RESTAction could not be resolved: snowplow answered an error, or nothing answered (see `/oidc/login`) | Retry later |
| `RESTActionIdentityInvalid` | 500 | The RESTAction was resolved, but its answer isn't a usable identity (see `/oidc/login`). Its answer must carry `name` and `subject`, the provider's stable user id (for GitHub `(.userInfo.id\|tostring)`); without `subject`, authn can't tell this user from one who takes the same login later. An OAuthConfig without `restActionRef` identifies no one and answers this too | Tell an administrator |
| `CredentialRefused` | 403 | A cluster admission policy (a webhook, a ValidatingAdmissionPolicy) refused the write of the credential Secret: the apiserver answered `400`, `403` or `422`. `details.causes[0].policyCode` holds the code the policy declared (see "A policy refuses the credential"), when it declared one. An RBAC gap in authn's own permissions answers `403` too and lands here; authn's log line keeps the apiserver's class (e.g. `Bad Request (400)`) to tell them apart | Tell an administrator; retrying won't help |
| `IssuanceFailed` | 500 | The caller was authenticated, but authn could not issue its clientconfig or sign its JWT | Retry later |
| `SignInLimitReached` | 503, with `Retry-After` | This authn already works on as many of these requests as `signInLimit` allows ([behavior](./behavior.md#too-many-sign-ins-at-a-time)). Nothing was checked, done or stored; authn sent the code and the PKCE verifier to nobody, and it keeps no `state` | Send the same request again, after `Retry-After`. Once the code has expired at the provider, start the sign-in again |
| `SignerTimeout` | 503, with `Retry-After` | The caller was authenticated, but the cluster's signer issued no certificate before the wait ended ([behavior](./behavior.md#no-certificate-in-time)). Nothing is stored. A denied or failed certificate request, and an error of the apiserver, is `IssuanceFailed` | Start the sign-in again, after `Retry-After`: the code is used up |

### `/oidc/stepup` failures

Every `/oidc/login` failure above applies, plus:

| `details.causes[0].reason` | Code | Meaning | Caller should |
|---|---|---|---|
| `StepUpNotEnabled` | 403 | The OIDCConfig has no `spec.stepUp` | Fix the client |
| `InsufficientAssurance` | 403 | The ID token's `acr` isn't in `spec.stepUp.acrValues` | Start the sign-in again |
| `StaleAuthentication` | 403 | `auth_time` is missing, older than `spec.stepUp.maxAge`, or more than 5 seconds ahead of authn's clock (the skew the token signing allows): redo the step-up redirect. Send `max_age` on every step-up request (`stepUpAuthCodeURL` does, unless `spec.stepUp.sendMaxAge` is `false`: then the IdP must refresh `auth_time` itself), since an IdP may answer `acr_values` from SSO with an old `auth_time` | Start the sign-in again |
| `SecondFactorRequired` | 403 | The OIDCConfig has `spec.secondFactor` and the ID token reached the level (`acr`, `auth_time`) without a value that proves a second factor (authn#255). The level alone says which step was reached, not what was given in it. Checked after the level: a token with the method and not the level is `InsufficientAssurance` | Confirm once more |
| `StepUpMisconfigured` | 500 | `spec.stepUp` has no `acrValues`, an empty acr value or one containing whitespace, a non-positive `maxAge`, or a `ttl` under 10m (the CSR API's minimum) | Tell an administrator |
| `CredentialRefused` | 403 | A cluster admission policy (a webhook, a ValidatingAdmissionPolicy) refused the write of the credential Secret: the apiserver answered `400`, `403` or `422`. `details.causes[0].policyCode` holds the code the policy declared (see "A policy refuses the credential"), when it declared one. An RBAC gap in authn's own permissions answers `403` too and lands here; authn's log line keeps the apiserver's class (e.g. `Bad Request (400)`) to tell them apart | Tell an administrator; retrying won't help |
| `IssuanceFailed` | 500 | The step-up was proven, but the credential or its token couldn't be issued | Retry later |
| `SignInLimitReached` | 503, with `Retry-After` | This authn already works on as many of these requests as `signInLimit` allows ([behavior](./behavior.md#too-many-sign-ins-at-a-time)). Nothing was checked, done or stored; authn sent the code and the PKCE verifier to nobody, and it keeps no `state` | Send the same request again, after `Retry-After`. Once the code has expired at the provider, start the sign-in again |
| `SignerTimeout` | 503, with `Retry-After` | The caller was authenticated, but the cluster's signer issued no certificate before the wait ended ([behavior](./behavior.md#no-certificate-in-time)). Nothing is stored. A denied or failed certificate request, and an error of the apiserver, is `IssuanceFailed` | Start the sign-in again, after `Retry-After`: the code is used up |

### `/basic/login` and `/ldap/login` failures

Basic and ldap follow the same contract as `/serviceaccount/login`: every
failure is a `Status` with its cause in `details.causes[0].reason`, a refusal of the
caller is `401`/`403`, and authn's own failure is `500`, or `503` when it is worth trying again shortly. Before, both answered `403`
when authn couldn't read the User, the Secret or the LDAP server, and ldap answered
`417` when it couldn't read the LDAPConfig. An ambiguous LDAP user keeps its `300`; its
body says `"status":"Failure"` since #81 (it said `Success`).

`InvalidCredentials` is one fixed response: the same code, message and body whether
the user is unknown, the name unusable or the password wrong, so a caller can't probe
which users exist. The real reason is only in authn's log (the `reason` field of the
warn line). An unknown LDAP user was a `404` before; it is now this `403`.

`/basic/login`:

| `details.causes[0].reason` | Code | Meaning | Caller should |
|---|---|---|---|
| `MissingCredentials` | 401 | No `Authorization: Basic` header (also sets `WWW-Authenticate`) | Send credentials |
| `InvalidCredentials` | 403 | Unknown user, unusable user name or wrong password, answered alike | Retype credentials |
| `UserDisabled` | 403 | The password is right but the `User`'s `spec.disabled` is true. Only a caller holding the password gets it; a wrong password to a disabled `User` is `InvalidCredentials`. Nothing is issued | Tell an administrator |
| `UserLookupFailed` | 500 | authn could not read the `User` | Retry later |
| `PasswordSecretMissing` | 500 | The `User` has no `passwordRef`, its Secret or key doesn't exist, or the reference names a namespace other than authn's own | Tell an administrator |
| `PasswordLookupFailed` | 500 | authn could not read the password Secret | Retry later |
| `CredentialRefused` | 403 | A cluster admission policy (a webhook, a ValidatingAdmissionPolicy) refused the write of the credential Secret: the apiserver answered `400`, `403` or `422`. `details.causes[0].policyCode` holds the code the policy declared (see "A policy refuses the credential"), when it declared one. An RBAC gap in authn's own permissions answers `403` too and lands here; authn's log line keeps the apiserver's class (e.g. `Bad Request (400)`) to tell them apart | Tell an administrator; retrying won't help |
| `IssuanceFailed` | 500 | The caller was authenticated, but authn could not issue its clientconfig or sign its JWT | Retry later |
| `SignInLimitReached` | 503, with `Retry-After` | This authn already works on as many of these requests as `signInLimit` allows ([behavior](./behavior.md#too-many-sign-ins-at-a-time)). Nothing was checked, done or stored | Retry after `Retry-After` |
| `SignerTimeout` | 503, with `Retry-After` | The caller was authenticated, but the cluster's signer issued no certificate before the wait ended ([behavior](./behavior.md#no-certificate-in-time)). Nothing is stored. A denied or failed certificate request, and an error of the apiserver, is `IssuanceFailed` | Retry after `Retry-After` |

`/ldap/login`:

| `details.causes[0].reason` | Code | Meaning | Caller should |
|---|---|---|---|
| `MissingConfigName` | 400 | No `?name=` | Fix the client |
| `InvalidRequestBody` | 400 | The body isn't the JSON `{"username","password"}`. An empty body is not refused here: the login goes on with an empty username and password | Fix the client |
| `LDAPConfigNotFound` | 404 | No LDAPConfig has the `name` asked for | Tell an administrator |
| `AmbiguousUser` | 300 | More than one entry matches the username | Tell an administrator |
| `InvalidCredentials` | 403 | No entry matches the username, the server refused the user's bind (wrong password, account disabled), or the password is empty, answered alike | Retype credentials |
| `LDAPConfigLookupFailed` | 500 | authn could not read the LDAPConfig or its bind Secret | Retry later |
| `LDAPConfigInvalid` | 500 | `spec.groupSearch.filter` doesn't parse as a template, can't render, or doesn't render an LDAP filter, or `spec.bindSecret` or `spec.tlsCA` names a Secret outside authn's own namespace. Found before authn connects to the server | Tell an administrator |
| `LDAPUnavailable` | 500 | authn could not reach the LDAP server, or lost it: dial, StartTLS, a dropped connection, or no answer in time (10 seconds to connect, 20 seconds for the whole exchange) | Retry later |
| `LDAPBindFailed` | 500 | The server refused the `bindDN` bind (wrong or missing `bindSecret`) or, without a `bindDN`, the anonymous one, or failed the user's bind for a reason other than their credentials | Tell an administrator |
| `LDAPSearchFailed` | 500 | The user or group search failed, e.g. `baseDN` doesn't exist | Tell an administrator |
| `CredentialRefused` | 403 | A cluster admission policy (a webhook, a ValidatingAdmissionPolicy) refused the write of the credential Secret: the apiserver answered `400`, `403` or `422`. `details.causes[0].policyCode` holds the code the policy declared (see "A policy refuses the credential"), when it declared one. An RBAC gap in authn's own permissions answers `403` too and lands here; authn's log line keeps the apiserver's class (e.g. `Bad Request (400)`) to tell them apart | Tell an administrator; retrying won't help |
| `IssuanceFailed` | 500 | The caller was authenticated, but authn could not issue its clientconfig or sign its JWT | Retry later |
| `SignInLimitReached` | 503, with `Retry-After` | This authn already works on as many of these requests as `signInLimit` allows ([behavior](./behavior.md#too-many-sign-ins-at-a-time)). Nothing was checked, done or stored | Retry after `Retry-After` |
| `SignerTimeout` | 503, with `Retry-After` | The caller was authenticated, but the cluster's signer issued no certificate before the wait ended ([behavior](./behavior.md#no-certificate-in-time)). Nothing is stored. A denied or failed certificate request, and an error of the apiserver, is `IssuanceFailed` | Retry after `Retry-After` |

Every `Status` whose code isn't `2xx` says `"status":"Failure"`. Before #81 a `400` or a
`300` said `Success`.

### LDAP group search

After the user's bind succeeds, authn searches for the user's groups, and each entry
found is one group (the certificate's `O=` and the JWT's `groups`). The groups are
exactly what this search finds, each name once, without reserved `krateo:loa:` names;
the user entry's own attributes, such as `ou`, are not groups. `spec.groupSearch`
configures the search (#72); every field is optional, and an empty one takes its default:

| Field | Default | Meaning |
|---|---|---|
| `baseDN` | `spec.baseDN` | The subtree searched |
| `filter` | `(\|(member={{.DN}})(uniqueMember={{.DN}}))` | A Go `text/template` rendering the search filter for the user |
| `nameAttribute` | `cn` | The group entry attribute that names the group. An entry without it is skipped. Matched case-insensitively |

The template has two fields, each escaped for an LDAP filter before it is substituted,
so neither can inject filter syntax (`*`, `(`, `)`, `\`, NUL and non-ASCII bytes
become `\2a`-style escapes):

| Field | Value |
|---|---|
| `{{.DN}}` | The DN the user bound as, from the user search |
| `{{.Username}}` | The login name sent in the request body |

The default covers `groupOfNames` and Active Directory (`member`) and
`groupOfUniqueNames` (`uniqueMember`). For `posixGroup`, which lists members by
login name:

```yaml
spec:
  groupSearch:
    baseDN: ou=groups,dc=example,dc=org
    filter: (&(objectClass=posixGroup)(memberUid={{.Username}}))
```

The filter is not recursive: Active Directory's nested groups need the matching rule
in the filter, e.g. `(member:1.2.840.113556.1.4.1941:={{.DN}})`.

Before #72 a user entry's `ou` values were its groups, and the group search counted only
for a user without any. A deployment whose RBAC binds those `ou` values must bind real
directory groups instead, or set a `groupSearch.filter` that returns them.

Full request/response semantics, per-strategy validation rules and error mapping:
[behavior.md](./behavior.md).
