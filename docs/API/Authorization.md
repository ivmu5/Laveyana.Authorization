# Authorization API (candidate 0.26.12.1)

## Local composition

- `PermissionRequest` retains its five-argument constructor, adds installation/session/request GUIDs, operation kind, scope and immutable schema-normalized JSON parameters. The request is metadata, not proof.
- `ITrustedRequestValidator.IsTrusted` must resolve the actual locally authenticated connection and validate the sender, recipient, registered operation, schema, session and trust state. It must not use a peer DTO as authentication. Test validators are not production adapters.
- `IPermissionEvaluator.EvaluateAsync` admits only on Allow; default Deny. `DenyAllPermissionEvaluator` is the fallback until a trustworthy composition is available.
- `PolicyPermissionEvaluator` takes a store, mandatory validator, optional TimeProvider and optional audit sink. Share one receiver instance; do not recreate per request.
- `Inspect` is an advisory view, never admission. `PermissionInspection` provides decision, reason, rule ID and revision.

## Policy administration

`PermissionRule` binds an exact direction, installation, key, operation/version/kind and scope. No wildcard. Session and once require session ID. Explicit deny wins; overlapping non-deny rules deny. All constraints must pass. Number ranges use finite double semantics; schema validation defines exact normalization.

`PolicySnapshot` is immutable, indexed and bounded. `IPermissionPolicyEditor.TryReplace(expectedRevision, replacement)` performs optimistic replacement. `InMemoryPermissionPolicyStore` implements it. `IDurablePermissionPolicyStore` is a host contract, not an installed storage provider. `PermissionPolicyDocument.TryEncode/TryDecode` use strict format 1 with a 4 MiB limit; encoding uses a conservative size preflight. Neither codec nor snapshot provides cryptographic integrity or OS protection.

## Confirmation

`IPermissionConfirmationService.BeginConfirmation` returns a local immutable request ticket for a confirmation-required decision. A trusted local UI calls `ResolveConfirmation` (approval/rejection) or `CancelConfirmation`. The receiver calls `ConsumeConfirmation` with the original exact request immediately before dispatch. Only Allow admits. No UI means deny. Resolution must have access to local trusted session context; no peer-callable approval endpoint. Approval is single use, bound to policy revision and monotonic timeout, and rechecks trust, parameters and rate/once state.

## Subscriptions

Use `PolicyPermissionEvaluator.TryOpenSubscription` for Event/Stream; do not substitute a one-time command check. A returned `PermissionSubscription` is local state only. Call `AuthorizeDelivery` before every send with unique request ID and actual normalized delivery parameters. Opening and delivery use the same rule quota. A rate rejection drops a delivery; other rejections close the gate. Any revision change invalidates on the next check. Only permanent/session ordinary allow rules are supported. IPC must bound subscription count, observe closure, dispose on disconnect, close idle gates on policy/trust changes and handle cancellation/deduplication. No background transport or watcher is provided.

## Auditing

`IPermissionAuditSink.Record` receives safe decision metadata. `InMemoryPermissionAuditSink.Read` gives a bounded immutable history; eviction and failures are observable. The sink is best effort, local, nonblocking and non-reentrant. No raw parameters, scopes, keys or exception messages.

## Verification

See [HANDOFF](../integration/HANDOFF.md) and the PR CI results for exact candidate SHA, independent tests and unverified integration boundaries.

## Runtime limits

The evaluator rejects revisions lower than the highest revision observed in its lifetime. Durable rollback resistance is still the host's responsibility. Confirmation storage allows at most 16 entries per session and 256 total including tombstones; terminal entries release their parameter data. The host/UI must release any copies it retains.
