---
type: Decision
title: Namespace-scoped delegation and the reserved group prefix
description: A trusted caller obtains a short-lived identity that exists for one namespace only; the group prefix it uses is reserved so no other path can issue it.
resource: serviceaccounts.serviceaccount.authn.krateo.io
status: implemented
tags: [decision, delegation, rbac, jwt]
timestamp: 2026-12-17T00:00:00Z
---

# Namespace-scoped delegation

## Request and identity

`POST /delegate` (and `/delegate/token`) with `grant_type` (token exchange), `policy`, `namespace` and
optionally `ttl` (a Go duration). No `subject_token`: there is no person to act for. The caller authenticates
as for any exchange (ServiceAccount token, or client assertion) and is the ServiceAccount mapping it maps to.

The issued identity: username `krateo:delegated:<policy>:<namespace>` (the `krateo:` namespace is never issued
to a real user: identity sources are refused it, basic/ServiceAccount/client names are DNS-1123), exactly one
group `<groupPrefix><namespace>` (and authn's own `krateo:principal:delegated` marker, once), `act.sub` = the caller, principal `service`. Nothing of the caller's groups.
The credential is minted by `GenerateDelegated` with `ScopedDelegation(group)`, stored per (username, actor,
groups) like any delegated credential.

Order of checks (a caller a policy doesn't name learns nothing about which namespaces exist: it is refused at the first check, before any namespace is read): policy exists and names the
caller (one answer for both), per-caller rate limit (429), namespace matches a pattern, ttl within the policy's,
namespace exists and is not terminating. A namespace the policy refuses and one that doesn't exist (or is
terminating) get ONE identical 403 `NamespaceNotAllowed`, same bytes, so a caller can't probe which exist; only
the audit record and the log tell them apart. This is not "learns nothing": a caller a policy names does learn
that a namespace is allowed or not when an over-long `ttl` answers `TTLExceedsPolicy` for a namespace the
patterns match and `NamespaceNotAllowed` for one they don't. That says what the patterns are, not whether the
namespace exists. The existence check is a `get namespaces`, which the chart grants only when a policy
is declared.

## Why /delegate and not a new endpoint

Authentication of the caller, token signing, the delegated credential, the `act` claim, the audit record and
the response shape already exist there. The new request is the same RFC 8693 exchange without a subject. A new
endpoint would duplicate all of it. It is told apart by the presence of `policy` ALONE (an ordinary exchange that sends a `ttl` or `namespace` is
unchanged); mixing `policy` with `subject_token` is a 400. A policy, not the mapping's `spec.delegation`, authorises it (that field is about
acting for people).

## Why regex patterns for namespaces

A label selector would need authn to read every namespace's labels and would make the allowlist depend on
mutable cluster state a tenant may influence. Patterns are static, reviewed configuration, need no extra read
beyond the existence check, and match authn's other file-rendered configuration (OAuth clients). They are
anchored to the whole name.

## The reserved prefix

Every credential authn issues goes through the generator (`Generate`, `GenerateStepUp`, `GenerateDelegated`),
which runs `checkReserved` first: an identity with a group under any configured prefix, or a
`krateo:delegated:` username, is refused (`403 ReservedGroupNotAllowed`, audit reason `platform_group`).
Refusing, not stripping: a silent strip would let a misconfigured IdP mapping appear to work with fewer
rights; a clear 403 and log say what to fix. Only `ScopedDelegation` passes, and only for exactly one group
under a configured prefix (besides the delegated marker, once) with a delegated username. The prefixes live in a separate, sticky `delegation.reservedPrefixes` list, and every policy's `groupPrefix`
must be in it (authn refuses to start otherwise): removing or renaming a policy never un-reserves a prefix, so a
RoleBinding left behind can't be claimed by an IdP or LDAP group of that name. Remove an entry only after every
binding for it is gone. Tokens already issued stay valid until `exp`: there is no revocation list. Prefixes may not overlap each other,
`krateo:loa:`, `krateo:pam:`, `krateo:principal:human`, `krateo:principal:delegated` or `system:`. A prefix must have the form
`krateo:<name>:` (`<name>` a lowercase DNS-1123 label), checked at start and in the chart schema. Policies declare the
platform's own groups, and identity sources can never assert `krateo:`; a prefix outside it, such as `cluster-`
with the namespace `admins`, would build the name of a group that exists, and a scoped token would carry whatever
that group is bound to. OAuth clients whose groups fall under a prefix make
authn refuse to start.

## Audit

Each grant and refusal writes the `/delegate` record: caller (`user.name`), and the policy and namespace as the
on-behalf-of identity. The audit schema has no expiry or policy field; the log line (which names no caller)
carries `policy`, `namespace` and `expires`, joined to the record by `session.id`. Denial reasons are the schema's closed set (audit v0.18.0, authn#218): `delegation_not_allowed` for the caller,
`namespace_not_allowed` (the policy doesn't allow the namespace), `namespace_unavailable` (it doesn't exist or is
terminating) and `ttl_exceeds_policy`. The caller's answer to the two namespace cases stays one and the same
(`NamespaceNotAllowed`, same status and body); only the record tells them apart.

## Scoping is a binding convention

authn enforces what a token's group is (`<groupPrefix><namespace>`, one group, no inherited ones, and authn's own delegated marker), not what the
group may do. A ClusterRoleBinding, or a RoleBinding in another namespace, that names `<groupPrefix><namespace>`
gives the token cluster-wide or cross-namespace rights. Create a RoleBinding for the group in that namespace only.
Refusing issuance when a ClusterRoleBinding names a group under a reserved prefix is possible (authn already lists
bindings for the username guard) and is not done.

## The credential outlives the token

The stored certificate lasts at least `MinCertDuration` (10 minutes) and can be an earlier, longer one
([#181](https://github.com/krateo-platformops/authn/issues/181)); the token is capped by the certificate, not the
reverse. A policy `ttl` under 10 minutes shortens the token, not the credential, and editing or removing a policy
doesn't shorten certificates already issued or revoke tokens (they are valid to `exp`). Deleting a namespace and
creating another of the same name lets a live token carry its group into the new one, for at most its ttl.

## Audience, callers, rate limit and ttl

Each policy has a required `audience`, which is the token's `aud`; a request can't choose it (`audience` is a
400). The token is a bearer: the hop that accepts it MUST require this `aud`, or a leaked token replays
anywhere that accepts authn tokens. Callers are matched by ServiceAccount mapping name only: matching by
`spec.groups` would let whoever can write a mapping choose which policies it uses. Scoped issuance is rate
limited per caller (token bucket, default 30 a minute, burst 10) because every grant costs a certificate
signing request. The bucket is per route instance and per pod: the bearer route and `/delegate/token` have separate
buckets, so with N replicas the effective limit is up to 2 x N times the configured rate. There is no refresh: the policy's max ttl should be at least the caller's overall task
deadline plus 2 minutes (the canonical example: `incident-analysis`, audience `krateo-incident-analysis`,
prefix `krateo:incident-analysis:`, `30m`), and the caller asks for a `ttl` covering its whole task.
