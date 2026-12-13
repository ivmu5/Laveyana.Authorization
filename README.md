# Laveyana.Authorization

English | [Русский](README.ru.md)

Receiver-side, operation-scoped authorization for local application communication. Deny by default, independent of transport and UI. MIT licensed.

## Current status

Development candidate. Exact grants, immutable in-memory policy snapshots, typed parameter constraints, rolling rate limits and session-bound one-time grants. Confirmation is a separate decision, not an admission. Local confirmation tickets are single-use and bound to the exact request and policy revision. Includes advisory inspection, bounded decision audit and a strict versioned policy codec. Includes a disposable event/stream gate that revalidates each delivery and invalidates on policy changes. Production authentication/UI adapters and OS-protected durable policy storage are not finished.

## Usage

```csharp
using Laveyana.Authorization;

var store = new InMemoryPermissionPolicyStore();
IPermissionEvaluator evaluator = new PolicyPermissionEvaluator(store, trustedValidator);
var decision = await evaluator.EvaluateAsync(validatedRequest, cancellationToken);
// Dispatch only when decision == PermissionDecision.Allow.
```

The host supplies trustedValidator and validatedRequest from the real authenticated session and schema-validation boundary. Never authorize directly from remote DTOs. Empty policy denies all. See [integration handoff](docs/integration/HANDOFF.md) for precise contracts, limitations and update semantics.

## Build and checks

.NET 10 SDK required. Dependency-free console checks, Windows/Linux CI; packages retained as artifacts only.

```sh
dotnet restore Laveyana.Authorization.slnx
dotnet build Laveyana.Authorization.slnx -c Release --no-restore
dotnet run --project tests/Laveyana.Authorization.Checks -c Release --no-build
dotnet pack src/Laveyana.Authorization -c Release --no-build -o artifacts/packages
```

[MIT License](LICENSE)
