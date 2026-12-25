# Step-up and name-guard e2e against a real Keycloak

These scripts test authn's step-up (`POST /oidc/stepup`) and its name guard against a real Keycloak. They check
the `acr` and `auth_time` claims Keycloak actually issues, which a mock IdP can't show.

The scripts do PKCE like the portal does (authn requires it since 0.60.0): every authorization
request gets a fresh verifier and its S256 `code_challenge`, and the verifier goes to authn as
`X-Code-Verifier` with the code (and to Keycloak as `code_verifier` in the probe's token exchange).

| Script | What it does | Needs |
|---|---|---|
| `realm.sh` | Sets up the realm through the admin API. It is idempotent and works on an existing Keycloak. `realm.sh loa2-max-age <s>` changes only the LoA-2 condition. | bash, curl, jq |
| `stepup.sh` | Drives Keycloak's login pages with curl, starting from the URLs authn's `/strategies` advertises. It posts the codes to authn and checks the answers. | bash ≥ 4.4, curl, jq, openssl, od/sed/awk/base64 (kubectl only with `KUBECTL_CHECKS=1`) |
| `cluster.sh` | The harness on an existing cluster (`KUBECONFIG`): authn from its helm chart (a published release, or a local chart), Keycloak, OIDCConfigs in `NS`, then the two scripts above. | kubectl, helm, plus the above |
| `kind.sh` | A kind cluster and authn built from `REF`, then `cluster.sh` on it. | git, docker, kind, plus the above |
| `pam-plugin.sh` | The `kubectl-krateo-pam` credential plugin (`go/kubectl-krateo-pam`) end to end on kind: a real Keycloak, `/oidc/stepup`, `/pam/exchange` and the PAM gateway hop (authn#231). See [the section below](#the-kubectl-krateo-pam-e2e). It starts `kind.sh` itself (cluster `pam-plugin-e2e`). `pam-browser.sh` (the plugin's `--browser-command`) and `pam-session-shell.sh` (its `--shell`) are its helpers. | git, docker, kind, kubectl, helm, go, gh in kit mode only, plus the above |
| `pam-setup.sh` | Sourced, not run: what every `kubectl-krateo-pam` scenario needs before its first `session` (cluster, plugin, Keycloak client and users, break-glass chart or hop kit, port-forwards). `pam-plugin.sh` uses it, and so can a scenario in another repository, with its own users and groups; its header shows how | the same as `pam-plugin.sh` |
| `fullpath.sh` | Full-path groups (authn#208): a second client whose groups mapper has `full.path` on, and checks that `/admins` and `/team/dev` reach the JWT and the certificate verbatim, that RBAC and `allowedGroups` tell `/admins` from `admins` (both ways), and that a group `krateo:pam:x` is refused (`ReservedGroupNotAllowed`) with full path off and as `/krateo:pam:x` with it on. `cluster.sh` runs it last. It creates and deletes the namespaces `fp-*`. It also signs in through an OIDCConfig with `onlyAllowedGroups` (p7): the identity holds `/admins` and not `/team/dev`. | kubectl, plus the above |
| `guard.sh` | The name guard against the same Keycloak and apiserver: a name a ClusterRoleBinding names as a User, the same name re-created in Keycloak with a new `sub`, a `system:` group, a reserved name. `cluster.sh` runs it after `stepup.sh`. It creates and deletes the ClusterRoleBinding `guard-e2e-bound`. Its last scenarios (r0-r9, authn#261) reserve a name for one identity before its first sign-in, through the real `POST /usernames/reserve` and `/usernames/release` of a mapped ServiceAccount (`guard-reserver`, `spec.usernameReserve.allowed`, over a port-forward to `authn-internal`): the account, the reservation, the rights bound after it, the first sign-in admitted, a second identity with the name refused, a bound name that can't be reserved, a hand-made `<user>-clientconfig` with spaces in its claim that admits the right person, a release before the first sign-in and the refusal of one after it, and a caller without the opt-in. They need exact naming, which `cluster.sh` turns on for them (and back off) through `EXACT_TOGGLE`, a `helm upgrade --reuse-values`; they create and delete the namespace `guard-reserve-e2e`. | kubectl, plus the above |
| `signout.sh` | A sign-out ends the provider's session too (authn#284), as the portal does it: `POST /logout`, Keycloak's code with `prompt=none`, `POST /oidc/logout`. A public and a confidential client: that browser's session ends, another browser's stays, and somebody else's session in the same browser is left alone. |
| `secondfactor.sh` | The second factor (authn#255): `secondFactor.requiredGroups` `["/admins"]`, a client whose groups are full paths and an OIDCConfig with `spec.secondFactor` mapping `amr` values (`pwd`, `otp`). It first reads `amr` in the ID token and in the access token (a code exchanged by the script), then: a listed person signs in with the password only (`SecondFactorRequired`), then through `extensions.secondFactorAuthCodeURL` with the code (200), a re-used session (200), a person with no authenticator yet (a session without a second factor: `SecondFactorRequired`, then 200 with the code, the set-up page read at run time), a built-in user and an OIDCConfig without the block (`SignInMethodNotAllowed`), step-up and an unlisted person. `realm.sh` gives the flow its reference values, and `AMR_CLAIM=true` adds the `amr` mapper to the full-path client only. `cluster.sh` runs it last, after upgrading the chart with the list (the earlier scripts sign `/admins` people in with the password only). It creates and deletes the OIDCConfig `keycloak-sf` and the built-in user `sf-basic-admin`. Audit records are not read here (no collector): the route tests assert them. | kubectl, helm (through `cluster.sh`), plus the above |
| `leaver.sh` | How long access lasts after a person is disabled in Keycloak (authn#250), measured: authn at a 10-minute lifetime, a leaver's token and kubeconfig polled until refused, a `kubectl exec` and a `kubectl logs -f` watched past the certificate's end. See [the section below](#the-leaver-access-e2e). It starts `kind.sh` itself (cluster `leaver-e2e`). | git, docker, kind, kubectl, helm, plus the above |

The TOTP codes are computed with `openssl dgst -mac HMAC`, so python isn't needed.

## On kind

```sh
go/authn/hack/e2e/keycloak/kind.sh                # authn at HEAD; the cluster is deleted at the end
REF=some-branch KEEP=1 go/authn/hack/e2e/keycloak/kind.sh
SKIP=f go/authn/hack/e2e/keycloak/kind.sh         # skip the step-up sweep check (about 20 minutes)
SKIP="d e g f" go/authn/hack/e2e/keycloak/kind.sh # also skip the three scenarios that wait 75s each
```

Scenario f waits for a real step-up certificate to expire and for authn's sweep to delete it,
so a full run takes about 15–20 minutes longer. Skip it with `SKIP=f` unless you are working on
the sweep or on step-up credentials.

Keycloak gets `KC_HOSTNAME=http://keycloak.<NS>.svc:8080`, so its issuer is the
in-cluster URL. The script reaches that same URL through a port-forward with
`curl --connect-to` (`KC_CURL_ARGS`). The Host header, cookies and issuer are therefore the
ones authn sees, and issuer validation stays on.

## The kubectl-krateo-pam e2e

`pam-plugin.sh` runs in CI, not on a developer's machine: authn's job `kubectl-krateo-pam (keycloak, kind)` (in `release-pullrequest.yaml` and
`checks-main.yaml`) runs the **public** mode, and the repository that owns the hop runs the **kit** mode in its own CI. It creates its own kind cluster
(`pam-plugin-e2e*`, deleted at the end) and never touches the default kubectl context.

| `PAM_E2E_MODE` | |
|---|---|
| `public` (default) | Real Keycloak with OTP, authn, the real break-glass chart (Grant CRD, admission policy, controller; pulled anonymously from ghcr, pinned by version and digest) and the plugin. No gateway or hop, so **T4 and T6 print `SKIPPED (no hop)`**, never a pass. In T3 the shell calls `kubectl-krateo-pam credential`, and the harness checks the claims of the token (`aud` `["krateo-pam"]`, `pam_grant` G, `sub` with the reserved prefix). authn's OTLP logs go to a public OpenTelemetry collector (file exporter, pinned by digest) and the `grant.exchange` rows are asserted from its file. |
| `kit` | The full sequence with the hop, from the PAM hop kit (`hack/pam-hop-kit` of `krateo-agentiko/agentgateway-policies`, private). `HOP_KIT_DIR` (a local copy of the kit: `gh` is then neither needed nor called) or else `HOP_KIT_SHA` (default the merge commit of agentgateway-policies#292, read with `gh api`). The script pulls nothing private itself: the kit decides where its chart and hop image come from. Audit rows come from the kit's ClickHouse. |

```sh
# public (authn's CI job): from a checkout of authn, at any path
go/authn/hack/e2e/keycloak/pam-plugin.sh

# kit (the hop's CI): authn checked out read-only at a SHA, the kit from the hop's own tree, the hop image built in-tree
PAM_E2E_MODE=kit HOP_KIT_DIR=<tree>/hack/pam-hop-kit \
  KIT_PRE_INSTALL='kind load docker-image <hop image> --name "$CLUSTER"' \
  HOP_KIT_EXTRA_ARGS='--agp-chart <dir> --hop-image <ref> --hop-image-source local' \
  <authn>/go/authn/hack/e2e/keycloak/pam-plugin.sh
```

Every env the script reads (`kind.sh` and `cluster.sh`, which it starts, read more: see their headers):

| Env | Default | |
|---|---|---|
| `PAM_E2E_MODE` | `public` | `public` or `kit` |
| `CLUSTER` | `pam-plugin-e2e` | the kind cluster to create; the name must start with `pam-plugin-e2e` |
| `KEEP` | `0` | `1` keeps the cluster |
| `REF` | `HEAD` | the authn ref `kind.sh` builds (a `git archive` of it) |
| `PLUGIN_BIN` | unset | a `kubectl-krateo-pam` binary to test (a release's, say); unset: built from `go/kubectl-krateo-pam` (needs go) |
| `KC_FRONTEND_PORT` | `18086` | the host port of Keycloak's frontend URL; it and 8250 (the plugin's callback port) must be free |
| `WORKDIR` | `${TMPDIR:-/tmp}/pam-e2e` | keep it short: the session's Unix socket path has a length limit |
| `SESSION_TIMEOUT` | `240` | seconds one `session` may take (each sign-in may wait for an OTP window) |
| `HOP_KIT_DIR` | unset | kit mode: the kit directory to use |
| `HOP_KIT_SHA` | the merge commit of #292 | kit mode without `HOP_KIT_DIR`: the commit to read the kit from |
| `KIT_PRE_INSTALL` | unset | kit mode: a command run (`CLUSTER`, `KUBECONFIG`, `KIT_CONTEXT` in its env) after the cluster is up and before the kit installs, for a caller to load an image it built |
| `HOP_KIT_EXTRA_ARGS` | unset | kit mode: extra `install.sh` arguments, split on whitespace, no quoting, never evaluated, appended to the call. The kit's flags are the kit's; authn does not track them. Public mode ignores it |

The kit's `install.sh` is called with `--kubeconfig`, `--context`, `--kind-cluster`, `--namespace`, `--jwks-url`, `--issuer` and `--ca-out`, then `HOP_KIT_EXTRA_ARGS`.
`--kind-cluster` `docker pull`s the hop image only when it is not in the local docker store, then loads it into the cluster, so an image already built needs no login.
Needs git, docker, kind, kubectl (>= 1.30), helm, curl, jq, openssl; go unless `PLUGIN_BIN`; `gh` only in kit mode without `HOP_KIT_DIR`.
No line of the log carries a token or an OTP: the browser hook and the session shell print claims and refusals, never a token.

It builds the plugin, then follows the demo's terminal sequence with two administrators of group `admins`, `pamr` (R, the requester)
and `pama` (A), each with a password and an OTP, on one Grant G (scope `view`, 30m, requested by R):

| | |
|---|---|
| T1 | R runs `session --grant G` before approval: step-up succeeds, the exchange is refused `grant_not_active`, and the `--shell` script (which records that it ran) never does |
| T2 | A approves G (`status.phase=Approved`, `status.approvedBy=pama`, written as A through impersonation, so the break-glass admission policy decides as it does for the portal); A runs `session --grant G`: `requester_mismatch`, no shell |
| T3 | R runs it: step-up, exchange, the shell starts with `KUBECONFIG`, `KRATEO_PAM_SOCKET` and `KUBECACHEDIR` inside one session directory; `credential` there returns a JWT for `krateo-pam` naming G (claims decoded, token never printed) |
| T4 | kit only; inside: `kubectl get pods -A` through the gateway and the hop succeeds |
| T6 | kit only; inside: `kubectl exec` is refused, and the same request by curl shows the hop's `Status`: 403, `details.causes[0].reason` `subresource_not_allowed` |
| T7 | after the shell exits: the session directory is gone; nothing under the run's `$HOME/.kube` mentions `krateo-pam` (`HOME` is a temp directory for the run); `kubectl-krateo-pam credential` outside a session exits non-zero with "not inside a session" |
| T8 | R revokes G; `session --grant G` is refused `grant_revoked`, no shell |
| audit | `grant.exchange` success with approver A and user R; `grant.exchange` denied for `grant_not_active`, `requester_mismatch` and `grant_revoked` (public: the collector's file; kit: the kit's ClickHouse, `default.krateo_audit`, which also holds `pam.request` success for T4, and for T6 a `pam.stream` record, the open record of the refused exec: `record_phase` `open`, outcome `denied`, `denial_reason` `subresource_not_allowed`, `object_ref.subresource` `exec`). If the records cannot be read the script says `audit: NOT EXPOSED` and asserts nothing |

How it is wired, and why:
- **Browser hook.** `--browser-command pam-browser.sh` gets the plugin's authorization URL, signs the test user in on Keycloak with curl
  (`lib.sh`'s `authorize`: password form, OTP form, `URL_HAS_PKCE=1` because the URL carries the plugin's own PKCE challenge), and GETs the plugin's
  loopback callback with the code and state. On failure it sends the callback an `error`, so the plugin stops at once. The last OTP window used
  per user is kept in a file, because Keycloak refuses a code reused within its window (each hook call is a new process).
- **Keycloak** runs with `KC_FRONTEND_URL=http://localhost:18086` (`cluster.sh`; the port is `KC_FRONTEND_PORT`, checked free like 8250, and the script
  port-forwards the Keycloak Service to it): `KC_HOSTNAME` is that URL and `KC_HOSTNAME_BACKCHANNEL_DYNAMIC=true`. The issuer and the authorization
  endpoint are then always `http://localhost:18086/realms/krateo`, whoever asks, while the token, userinfo and jwks endpoints follow the host of the
  request, so authn, which asks at the in-cluster URL, is sent to in-cluster endpoints. Both options exist in Keycloak 26.4
  (`quarkus/config-api/.../HostnameV2Options.java` `hostname`, `hostname-backchannel-dynamic`; https://www.keycloak.org/server/hostname: the second needs
  the first as a full URL). The plugin requires an `https` or loopback issuer and checks the discovery document names exactly it, so
  `--issuer` is `http://localhost:18086/realms/krateo`. authn's OIDCConfig `keycloak-pam` sets `issuer` to that URL and keeps `discoveryURL` in-cluster;
  authn rejects a `spec.issuer` that differs from the discovery document's (`resolvers/oidcconfig.go`, `ErrIssuerConflict`), and here they are equal.
  Only this e2e sets `KC_FRONTEND_URL`; the other scenarios keep `KC_HOSTNAME` at the in-cluster URL. The client
  `krateo-pam-cli` is public with PKCE S256 and redirect URI `http://127.0.0.1:8250/callback` (so port 8250 must be free); its OIDCConfig
  has `listed: false` and a `stepUp` block.
- **The hop** (kit mode) installs the real break-glass chart, the audit collector with a ClickHouse fixture, the gateway and the hop. In public mode the
  break-glass chart is installed directly (`pamHop.serviceAccount.name` is a required value; it names a ServiceAccount that does not exist).
  In both modes authn is upgraded afterwards (the credentials namespace does not exist before the chart) with `pam.credentialsNamespace` and its OTLP endpoint on
  the collector, so `grant.exchange` records land next to the hop's.
- **Grants** are made, approved and revoked with the kind cluster's admin credentials, `--as` the test user and `--as-group admins` (and `krateo:loa:2` for A's
  approval, the step-up group the policy asks of an approver); `status.approvedBy` is A's own name, as the policy requires.
- It deletes only its own kind cluster, and never changes your default kubectl context (everything uses the run's own kubeconfig and `--context`).

## On an existing cluster (GKE, ...), against a published release

```sh
KUBECONFIG=<file> NS=authn-e2e AUTHN_VERSION=0.31.1 go/authn/hack/e2e/keycloak/cluster.sh
KUBECONFIG=<file> NS=authn-e2e AUTHN_VERSION=0.31.1 UNINSTALL=1 SKIP=f go/authn/hack/e2e/keycloak/cluster.sh
```

`cluster.sh` installs everything in `NS`: the published `authn` chart, Keycloak (pulled
from quay.io), the OIDCConfigs and the user Secrets. It applies the CRDs of the
`authn-crds` chart at the same version and never deletes them. Besides `NS`, the chart
creates ClusterRoles and ClusterRoleBindings suffixed with `NS`, and authn creates CSRs, so
several runs can share a cluster in different namespaces. `AUTHN_IMAGE_DIGEST=sha256:…`
makes it fail unless the running pod has that image. `UNINSTALL=1` runs `helm uninstall`
and deletes `NS` at the end. `KUBECONFIG` is required, so the script never installs into
your default context by accident.

## In a cluster (a pod with curl)

Run `realm.sh` once, or set the realm up by hand as described below. Create the OIDCConfigs
on the same Keycloak client:
- One under test, e.g. `stepUp: {acrValues: [gold], maxAge: 5m}`.
- One with a short `maxAge` (60s) for scenarios d and e. Otherwise they wait `maxAge`+15s each.
- One with `maxAge: 60s` and `sendMaxAge: false` (`keycloak-nomaxage`) for scenario g. Unset
  `OIDC_NAME_NOMAXAGE` skips g (and its `/strategies` checks), for an authn without `sendMaxAge`.
- One with `ttl: 10m` (the CSR API's minimum) for scenario f. Otherwise f waits for the default
  15m TTL.

Keycloak's issuer, as `discoveryURL` reaches it, must be the URL the pod uses for Keycloak.
Then run `stepup.sh` in a pod (for example alpine with `apk add bash curl jq openssl`), with
the secrets taken from a Secret through `envFrom`:

| Env | Example | |
|---|---|---|
| `AUTHN_URL` | `http://authn.krateo-system.svc:8082` | required |
| `OIDC_NAME` | `keycloak` | the OIDCConfig under test |
| `OIDC_NAME_STALE` | `keycloak-stale` | same client, short `maxAge`; defaults to `OIDC_NAME` |
| `TEST_USER`, `TEST_PASSWORD`, `TOTP_SEED` | `alice`, … | the user `realm.sh` created; `TOTP_SEED` is the raw key Keycloak stores |
| `CLIENT_ID`, `CLIENT_SECRET` | `portal`, … | optional: print the ID-token claims (the code exchange is done by the script) |
| `KC_URL`, `KC_ADMIN_USER`, `KC_ADMIN_PASSWORD`, `KC_ADMIN_REALM`, `REALM` | | optional: enable scenario e, which changes the LoA-2 max age and restores 0 |
| `KUBECTL_CHECKS`, `AUTHN_NAMESPACE` | `1`, `krateo-system` | optional: check the Secrets (needs `get secrets` there); f needs it |
| `OIDC_NAME_NOMAXAGE`, `NOMAXAGE_MAX_AGE` | `keycloak-nomaxage`, `60` | g: same client, `stepUp.sendMaxAge: false`, short `maxAge` (seconds); unset name skips g |
| `OIDC_NAME_SWEEP` | `keycloak-sweep` | f: same client, `stepUp.ttl: 10m`; defaults to `OIDC_NAME` |
| `SWEEP_REWRITE_USER` | `bob` | f: a second user (run `realm.sh` with `TEST_USER=bob`; same password and seed) for the rewrite check; skipped when unset |
| `AUTHN_SELECTOR` | `app.kubernetes.io/name=authn` | f: the authn pods whose logs are searched for the sweep (needs `get pods/log`) |
| `KC_CURL_ARGS` | empty | extra curl args for Keycloak; empty in a cluster |
| `SKIP`, `WORKDIR` | `"d e g f"` | |

This is how it was validated on kind: a pod with only bash, curl, jq and openssl, no service
account token, and no `--connect-to`.

```sh
kubectl -n krateo-system create configmap e2e-keycloak --from-file=realm.sh --from-file=stepup.sh
kubectl -n krateo-system create secret generic e2e-keycloak-env --from-env-file=e2e.env   # the env above
```

```yaml
apiVersion: v1
kind: Pod
metadata: { name: e2e-stepup, namespace: krateo-system }
spec:
  restartPolicy: Never
  automountServiceAccountToken: false
  containers:
  - name: e2e
    image: alpine:3.20
    command: ["sh", "-c", "apk add -q --no-cache bash curl jq openssl && bash /e2e/stepup.sh"]
    envFrom: [{ secretRef: { name: e2e-keycloak-env } }]
    volumeMounts: [{ name: e2e, mountPath: /e2e }]
  volumes: [{ name: e2e, configMap: { name: e2e-keycloak, defaultMode: 0755 } }]
```

`kubectl logs -f e2e-stepup` ends with `STEP-UP E2E: PASS` (exit 0) or the list of failures (exit 1).

`realm.sh` takes `KC_URL`, `KC_ADMIN_*`, `REALM`, `CLIENT_ID`, `CLIENT_SECRET`,
`REDIRECT_URI` (the OIDCConfig's `redirectURI`), `TEST_USER`, `TEST_PASSWORD`, `TOTP_SEED`,
`TEST_GROUP` (a comma-separated list; `team/dev` is the group `dev` under `team`), `FULL_PATH` (the groups mapper's `full.path`, default `false`), `ACR_LOA_MAP` and `LOA2_MAX_AGE`. It deletes and recreates the test user
every run, so use a dedicated user. The redirect target never has to exist: the scripts
read the code from the `Location` header.

## Scenarios

| | |
|---|---|
| strategies | `stepUpAuthCodeURL` carries `acr_values` and `max_age` and keeps the login parameters; `state` is base64url (no NUL) |
| probe | the claims Keycloak issues for a login (`acr=silver`) and a step-up (`acr=gold`) |
| p | PKCE stays enforced: a code posted to `/oidc/stepup` without `X-Code-Verifier` → 400 `MissingCodeVerifier` |
| a | login via `authCodeURL` → `/oidc/login` 200, session JWT without `krateo:loa:2` |
| c | a login code → `/oidc/stepup` 403 `InsufficientAssurance` |
| b | `stepUpAuthCodeURL` → OTP → `/oidc/stepup` 200: JWT and cert carry `krateo:loa:2`, JWT exp ≤ cert notAfter, session Secret untouched |
| d | session older than `maxAge`, LoA-2 max age 0: `acr_values` alone asks only for the OTP and returns a fresh `auth_time` → 200; `stepUpAuthCodeURL` → 200 |
| e | LoA-2 max age 300s: `acr_values` alone is answered from SSO with the old `auth_time` → 403 `StaleAuthentication`; `stepUpAuthCodeURL` (its `max_age`) makes Keycloak re-authenticate → 200 |
| g | `sendMaxAge: false`, session older than `maxAge`, LoA-2 max age 0: `/strategies` has no `max_age` in `stepUpAuthCodeURL` and no `stepUpMaxAge`; `stepUpAuthCodeURL` exactly as served asks only for the OTP, the ID token's `auth_time` is fresh, `/oidc/stepup` → 200 with `krateo:loa:2` |
| f | the sweep (authn#66), about 20 minutes: a step-up with `ttl: 10m`; at the cert's notAfter+4m the step-up Secret is still there (5m grace); by notAfter+11m it is gone and authn logged `step-up sweep: expired credential deleted` for it, at or after notAfter+5m; the session Secret's resourceVersion and data are unchanged. With `SWEEP_REWRITE_USER`, that user steps up again 1m after the first cert expired: the rewritten Secret is still there at the first notAfter+11m, after a sweep pass that saw the first cert past the grace |

d and e drop `max_age` from `stepUpAuthCodeURL` on purpose, to show what it prevents. f reads
notAfter from the certificate: signers backdate notBefore (GKE's by 2m), so it is not notBefore+ttl.

## The leaver access e2e

`leaver.sh` runs in CI (the job `leaver access (kind)` of `keycloak-e2e.yaml`, about 16 minutes), not on a developer's machine. It creates its own
kind cluster (`leaver-e2e*`, deleted at the end) with `AUTHN_KUBECONFIG_CRT_EXPIRES_IN=10m` (the shortest the CSR API issues) and one
`audienceExchange` audience, whose `POST /exchange` is the probe for the token. It never touches the default kubectl context.

It signs in a leaver and a control person through Keycloak, checks that the kubeconfig and the token work, opens a `kubectl exec` and a
`kubectl logs -f` that print a timestamp each second, then disables the leaver in Keycloak and ends their sessions. A new sign-in is refused
on Keycloak's page, with the old cookies and with new ones, and the control person can still sign in. Then it polls every 10 seconds:

| | works | refused |
|---|---|---|
| the kubeconfig (a request to the apiserver by curl) | `200` | `401 Unauthorized` |
| the token (`POST /exchange`, a session token without step-up) | `403 stepup_missing` | `401 token_invalid` |

Each is asserted first refused no later than its own end (the token's `exp`, the certificate's `notAfter`, both recorded at the sign-in) plus
`TOL` (20s, two poll intervals), not refused before it, and still accepted shortly before it. For 150 seconds past the certificate's end the
two open streams are watched. That is **measured and reported, not asserted** (`MEASURED exec: ...`, `MEASURED logs: ...`); the run fails only
when the measurement is impossible (a stream never started, or was dead before the end). A new `kubectl exec` at that point is asserted
refused. The table of measured times is in the log and in the run's summary.

## The Keycloak configuration

- **Realm → General → ACR to LoA Mapping** (`acr.loa.map`): `silver` → 1, `gold` → 2. Keycloak
  then puts the name in `acr` (`gold`), not the level. `spec.stepUp.acrValues` must use these
  names.
- **Authentication → flow `browser-stepup`**, bound to the client as its browser-flow override.
  It follows the Keycloak guide "Creating a browser login flow with step-up mechanism":
  - Cookie: Alternative
  - a generic subflow: Alternative, containing two Conditional subflows:
    - `loa1`: *Condition - Level of Authentication* (level 1, max age 36000), then
      *Username Password Form*, both Required
    - `loa2`: *Condition - Level of Authentication* (level 2, **max age 0**), then
      *OTP Form*, both Required
- **Client:** confidential, standard flow only, redirect URI = the OIDCConfig's
  `redirectURI`. The default `acr` client scope ("acr loa level" mapper) must be one of its
  default scopes; it is by default. `auth_time` needs no setup. Add a *Group Membership*
  mapper with claim `groups`: authn reads the groups from the ID token, verbatim. With full path off
  (the default here) a group is `admins`; with it on, `/admins` and `/team/dev`, and `allowedGroups`
  and every RoleBinding must then name the full path (`fullpath.sh`, client `portal-fullpath`).
- **User:** password and OTP, plus email, first name and last name. Without those, Keycloak
  shows an update-profile page.

## The two traps

1. **Send `max_age` on every step-up request**, not only after a `StaleAuthentication`.
   `stepUpAuthCodeURL` already does, so the portal must redirect to it as is. With
   `acr_values` alone, Keycloak may answer from the SSO session with the old `auth_time`
   (scenario e), and authn refuses it.
2. **The LoA-2 condition's max age must be ≤ authn's `spec.stepUp.maxAge`**; 0 is best. With
   0, every step-up asks for the OTP and `auth_time` is the OTP time. A longer LoA-2 max age
   lets Keycloak return `acr=gold` from SSO without the OTP. Only `max_age` then keeps
   `auth_time` fresh.

## CI

`.github/workflows/keycloak-e2e.yaml` runs `kind.sh` with `SKIP="d e f g"` (the scenarios that wait for
real expiries) on a pull request that changes these scripts, and on demand; a second job runs `leaver.sh`. They run in parallel. Neither is a required check.
