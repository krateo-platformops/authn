---
type: Runbook
title: authn — release
description: How a release ships — one plain-semver tag drives the image build and the OCI chart publish; what lands where and what to verify.
resource: oci://ghcr.io/krateo-platformops/charts/authn
tags: [release, ci, oci]
timestamp: 2026-08-07T00:00:00Z
---

# Release

One tag ships everything. This monorepo has a single version line: the app image, the
`authn` chart and the `authn-crds` chart all release at the tag's version.

## The runbook

1. **Merge to `main`** with PR CI green
   ([`release-pullrequest.yaml`](../.github/workflows/release-pullrequest.yaml):
   validate-only multi-arch image build, Go tests + CRD-drift guard, docs lint;
   plus chart lint ([`lint.yaml`](../.github/workflows/lint.yaml)) and security
   scanning). A PR that touches `go/authn/internal/helpers/kube/` or the module's
   dependencies also runs the storage suite against a real apiserver, on a kind cluster
   of its own ([`storage-integration.yaml`](../.github/workflows/storage-integration.yaml));
   it is the only proof of `storage.Put`'s create/update and the `Written` the audit
   records are built from. The merge commit then runs the same Go tests and CRD-drift guard again on
   `main` ([`checks-main.yaml`](../.github/workflows/checks-main.yaml)). **Tag only a
   commit whose `checks / test` is green.** PR CI tests the PR head, not the squash
   commit you tag, and consumers' pin gates (installer's `pin-ci`) read the check-runs
   on the tagged commit itself.
2. **Tag with plain semver — `X.Y.Z`, no `v` prefix.** All release workflows trigger
   on `[0-9]+.[0-9]+.[0-9]+` only; a `v`-prefixed tag ships **nothing**, silently
   (it has happened here: `v0.25.0` produced no artifacts; `0.26.0` is the release
   that followed).

   ```sh
   git tag 0.26.1 && git push origin 0.26.1
   ```

3. **CI builds and publishes**, no manual steps:
   - [`release-tag.yaml`](../.github/workflows/release-tag.yaml) → the shared
     `component-image-build` workflow (`krateo-platformops/.github`) builds the
     multi-arch (amd64+arm64) image from `go/authn/` →
     `ghcr.io/krateo-platformops/authn:X.Y.Z`.
   - [`release-oci.yaml`](../.github/workflows/release-oci.yaml) (the canonical,
     byte-identical org workflow) discovers every first-class chart under `helm/`,
     substitutes the `Chart.yaml` placeholders (`CHART_VERSION` → the tag;
     `APP_VERSION` → the latest app semver tag, which in this monorepo is the same
     tag), packages, and pushes →
     `oci://ghcr.io/krateo-platformops/charts/authn:X.Y.Z` and
     `oci://ghcr.io/krateo-platformops/charts/authn-crds:X.Y.Z`.

4. **Verify** the artifacts exist and pair up:

   ```sh
   helm show chart oci://ghcr.io/krateo-platformops/charts/authn --version X.Y.Z
   # appVersion in the output must equal X.Y.Z
   ```

5. **Roll it out** by bumping the Krateo installer's authn chart pin (both charts
   move together — the installer pins them at one version), or `helm upgrade` on a
   standalone install ([usage](./usage.md)). Never mutate the running Deployment out
   of band.

## Smoke check after a roll

`GET /health` is process liveness only. A single request failing (e.g. a `User` whose
password Secret is missing answers `500 PasswordSecretMissing`) is per-request and must
never fail readiness, or one bad config would take authn down for everyone. To check a
roll, send each route a request **with no credentials** and expect exactly these
answers, all `application/json`:

| Request | Expect | Cause |
|---|---|---|
| `GET /health` | `200` | Liveness only: never use it as proof of version. Verify the version by the running image's **digest** |
| `GET /strategies` | `200` | |
| `GET /.well-known/jwks.json` | `200` | |
| `GET /.well-known/oauth-authorization-server` | `200` | |
| `GET /openapi.json` | `200` | |
| `GET /basic/login` | `401` | `MissingCredentials` |
| `POST /serviceaccount/login` | `401` | `MissingBearer` |
| `POST /ldap/login` (no `name`) | `400` | `MissingConfigName` |
| `GET /oauth/login` (no `name`) | `400` | `MissingConfigName` |
| `GET /oidc/login` (no `name`) | `400` | `MissingConfigName` |
| `POST /oidc/stepup` (no `name`) | `400` | `MissingConfigName` |

None of these depends on an IdP, a directory or a config CR, so any other answer, a
`500` above all, means authn itself is broken. Between two releases with no change to
these routes, every line must be identical before and after the roll. Any difference is
a finding. `/health`'s `version` field is informational; a tag can be repointed, so the
image digest is what identifies a build. `TestSmokeAnswers`
(`go/authn/routes_test.go`) pins this table. Change both together.

## CRD changes

CRDs are generated from the Go types (`make generate` in `go/authn/`), drift-gated in
PR CI (`crd_drift: true` in the shared go-checks), committed under
[`go/authn/crds/`](../go/authn/crds/) and shipped via the copy under
[`helm/authn-crds/templates/`](../helm/authn-crds/templates/) — the old cross-repo
CRD publish job into a separate chart repo is gone with the monorepo fold. If you
change `apis/`, regenerate and update the crds chart templates in the same PR.

## Docs

`docs/llms.txt` lists every file under `docs/` and names no version. A PR that adds, moves or removes one updates the list, and
[log](./log.md) when the change is notable.
