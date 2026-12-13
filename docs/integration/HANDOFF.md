# Authorization — interim integration handoff

Base SHA: 682edf61895715ec79df896af307d40aac54065b. Package version remains 0.26.12.1. Use the actual PR head SHA when testing a local package; do not publish or merge. This is an interim implementation, not a production integration.

## Public API and mappings

- Existing PermissionRequest constructor, IPermissionEvaluator and PermissionDecision are preserved.
- PermissionRequest adds InstallationId, SessionId, RequestId, Kind, Scope, Parameters (immutable ordinal dictionary of schema-normalized JSON values). Component/operation IDs are lowercase ASCII alphanumeric dot-separated segments. Key ID is a bounded opaque ASCII token; Security adapter must enforce canonical SPKI fingerprint representation.
- Map Contracts OperationKey to OperationId + ContractVersion and OperationKind by name, not integer value. Registry ComponentId maps to SenderId / RecipientId. Security must provide the installation, authenticated key and fresh per-connection session identity. Recipient comes from local configuration.
- ITrustedRequestValidator.IsTrusted is mandatory, local-only and must independently validate the real authenticated connection, current revocation status, exact operation registration, scope and normalized schema parameters. Never implement it as a check of peer-supplied strings alone. No production Security adapter is included.
- PolicyPermissionEvaluator(IPermissionPolicyStore, ITrustedRequestValidator, TimeProvider?) implements IPermissionEvaluator. Reuse exactly one evaluator per receiver, across its sessions; a validator must bind to actual local connection context. Validator/store must be fast, thread-safe, and non-reentrant. Cancellation propagates; failures deny.
- PermissionRule is an exact grant; empty scope matches only empty scope. No wildcard or future-version grant. Deny wins; overlapping non-deny rules deny rather than choose a less restrictive rule. Expiry is UTC; session and one-time grants require a session ID. The session ID must not be resumed after evaluator/receiver restart. Once consumes on admission, not successful handler completion, and cannot be restored by reusing its rule ID in a policy revision during that evaluator lifetime.
- ParameterConstraint supports finite double range, ordinal string enum, UTF-16 string length, array count and object count. Missing or wrong-type values deny. Scope is an exact match. Upstream must enforce bounded payload and schema, numeric normalization, immutable JSON ownership and unique object members before evaluation; range constraints use double semantics, not arbitrary precision decimal.
- PermissionRateLimit uses a rolling monotonic window per rule ID, across matching sessions. Rate state is bounded and fail-closed at capacity; changing a live rate definition for an existing ID denies until the old window drains. Restart resets in-memory rate history; this is not a durable quota. Do not assign new IDs merely to circumvent quotas.
- PolicySnapshot validates rules and is immutable. IPermissionPolicyStore.Read returns the current snapshot or null; revision strictly increases and is never reused. InMemoryPermissionPolicyStore.TryReplace supports optimistic atomic replacement. Invalid candidate snapshots are rejected without replacing the active policy. A durable provider must fail closed on invalid or unreadable active data, not silently revert to permissive defaults.

## Dispatch boundary

Authenticate and validate registered operation/schema first, create request from local context, evaluate immediately before dispatch. Only Allow admits a handler. RequireConfirmation is **not** Allow. Pending approval and consumption are not implemented yet; host must deny if unavailable. Reevaluate event/stream subscription and each delivery; IPC owns subscription cancellation and handler lifecycle. Revocation is checked at the final revision/identity read; a subsequent update cannot retroactively undo a handler already admitted. No exactly-once claim. IPC must handle replay/deduplication and cancellation separately.

## Verification and unfinished work

Existing dependency-free console checks extended for default deny, exact direction/version/kind/scope/key/installation, expired and revoked rules, constraints and malformed rule, untrusted or throwing adapter, store failure, optimistic replacement, concurrent once and rate limits, monotonic expiry and cancellation. CI Windows/Linux builds, runs checks and packs artifacts. Consult actual run results for the tested SHA; no local SDK verification claimed.

Remaining: R04 pending approval bound to the exact request and revision, R05 audit and durable storage contract/implementation decisions, read-only effective permissions, full subscription revocation integration tests, adapter alignment with Registry/Contracts/Security and real cross-process verification. No cryptographic authentication, no UI, no network listener, no NuGet publishing.
