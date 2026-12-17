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
group `<groupPrefix><namespace>`, `act.sub` = the caller, principal `service`. Nothing of the caller's groups.
The credential is minted by `GenerateDelegated` with `ScopedDelegation(group)`, stored per (username, actor,
groups) like any delegated credential.

Order of checks (a caller a policy doesn't name learns nothing about namespaces): policy exists and names the
caller (one answer for both), per-caller rate limit (429), namespace matches a pattern, ttl within the policy's,
namespace exists and is not terminating. A namespace the policy refuses and one that doesn't exist (or is
terminating) get ONE identical 403 `NamespaceNotAllowed`, same bytes, so a caller can't probe which exist; only
the audit record and the log tell them apart. The existence check is a `get namespaces`, which the chart grants only when a policy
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
under a configured prefix with a delegated username. The prefixes live in a separate, sticky `delegation.reservedPrefixes` list, and every policy's `groupPrefix`
must be in it (authn refuses to start otherwise): removing or renaming a policy never un-reserves a prefix, so a
RoleBinding left behind can't be claimed by an IdP or LDAP group of that name. Remove an entry only after every
binding for it is gone. Tokens already issued stay valid until `exp`: there is no revocation list. Prefixes may not overlap each other,
`krateo:loa:`, `krateo:principal:human` or `system:`. OAuth clients whose groups fall under a prefix make
authn refuse to start.

## Audit

Each grant and refusal writes the `/delegate` record: caller (`user.name`), and the policy and namespace as the
on-behalf-of identity. The audit schema has no expiry or policy field; the log line (which names no caller)
carries `policy`, `namespace` and `expires`, joined to the record by `session.id`. Denial reasons reuse the
schema's closed set: `delegation_not_allowed` for the caller, `invalid_request` for namespace and ttl refusals.

The audit record uses the closed set of denial reasons as it is. The three distinct reasons the records would
need, to be requested from the audit schema, map as: `namespace_not_allowed` (the policy doesn't allow the
namespace), `namespace_unavailable` (it doesn't exist or is terminating) and `ttl_exceeds_policy`; until then
the first two are `invalid_request`.

## Audience, callers, rate limit and ttl

Each policy has a required `audience`, which is the token's `aud`; a request can't choose it (`audience` is a
400). The token is a bearer: the hop that accepts it MUST require this `aud`, or a leaked token replays
anywhere that accepts authn tokens. Callers are matched by ServiceAccount mapping name only: matching by
`spec.groups` would let whoever can write a mapping choose which policies it uses. Scoped issuance is rate
limited per caller (token bucket, default 30 a minute, burst 10) because every grant costs a certificate
signing request. There is no refresh: the policy's max ttl should be at least the caller's overall task
deadline plus 2 minutes (the canonical example: `incident-analysis`, audience `krateo-incident-analysis`,
prefix `krateo:incident-analysis:`, `30m`), and the caller asks for a `ttl` covering its whole task.
