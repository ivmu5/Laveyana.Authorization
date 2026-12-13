# Laveyana.Authorization

English | [Русский](README.ru.md)

Fail-closed authorization contracts for individual operations.

## Status

Initial scaffold, not production-ready. No MAUI, network services or other Laveyana packages required. Cross-library dependencies will be added after API agreement. Build and execution of checks are not yet verified.

Operation-scoped permission request metadata, explicit allow/deny/confirmation decisions, and a deny-all evaluator. No persistent policy engine, user confirmation UI or trust verification is implemented.

## Build and checks

Requires the .NET 10 SDK. Checks are a dependency-free console project; a nonzero exit code indicates failure. GitHub Actions builds on Windows and Linux, runs checks and retains NuGet packages as artifacts. Publishing to NuGet.org is not enabled.

```sh
dotnet restore Laveyana.Authorization.slnx
dotnet build Laveyana.Authorization.slnx -c Release --no-restore
dotnet run --project tests/Laveyana.Authorization.Checks -c Release --no-build
dotnet pack src/Laveyana.Authorization -c Release --no-build -o artifacts/packages
```

## API example

```csharp
using Laveyana.Authorization;

IPermissionEvaluator policy = new DenyAllPermissionEvaluator();
var result = await policy.EvaluateAsync(
    new PermissionRequest("sender", "target", "key-id", "lavpulse.playback.volume.set", 1));
```

## Structure

```text
src/Laveyana.Authorization/
tests/Laveyana.Authorization.Checks/
.github/workflows/verify.yml
Directory.Build.props
Laveyana.Authorization.slnx
```

## Next steps

Integrate authenticated identities, Registry and Contracts. Build policy matching by sender, recipient, operation and contract version; enforce parameter constraints, confirmation, revocation, rate limits and auditing in the receiving process.

## License

[MIT](LICENSE). This license applies to this library, not the end-user applications.
