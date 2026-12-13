using System.Collections.Immutable;
using System.Text.Json;
using Laveyana.Authorization;

static void Check(bool condition, string message)
{
    if (!condition) throw new Exception(message);
}
var legacy = new PermissionRequest("sender", "receiver", "key", "example.command", 1);
IPermissionEvaluator deny = new DenyAllPermissionEvaluator();
Check(default(PermissionDecision) == PermissionDecision.Deny, "Unsafe enum default");
Check(await deny.EvaluateAsync(legacy) == PermissionDecision.Deny, "Default deny");

var request = new PermissionRequest("com.laveyana.lavosc", "com.laveyana.lavpulse",
    "key-1", "lavpulse.playback.volume.set", 1)
{
    InstallationId = Guid.NewGuid(), SessionId = Guid.NewGuid(), RequestId = Guid.NewGuid(),
    Kind = PermissionOperationKind.Command, Scope = "deck/1",
    Parameters = ImmutableDictionary<string, JsonElement>.Empty.Add("volume", JsonSerializer.SerializeToElement(0.8))
};
var rule = new PermissionRule(Guid.NewGuid(), request.SenderId, request.InstallationId,
    request.AuthenticatedKeyId, request.RecipientId, request.OperationId, request.ContractVersion,
    request.Kind, request.Scope, PermissionDecision.Allow)
{
    Constraints = [new ParameterConstraint("volume", ParameterConstraintKind.NumberRange) { Minimum = 0, Maximum = 0.8 }]
};
var store = new InMemoryPermissionPolicyStore();
var validator = new TestValidator();
var clock = new TestClock();
var evaluator = new PolicyPermissionEvaluator(store, validator, clock);
async Task Expect(PermissionRequest value, PermissionDecision expected, string message) =>
    Check(await evaluator.EvaluateAsync(value) == expected, message);
void Replace(params PermissionRule[] rules)
{
    long revision = store.Read().Revision;
    Check(store.TryReplace(revision, new PolicySnapshot(revision + 1, rules)), "Replace failed");
}
await Expect(request, PermissionDecision.Deny, "Empty policy");
Replace(rule);
await Expect(request, PermissionDecision.Allow, "Valid boundary");
await Expect(legacy, PermissionDecision.Deny, "Legacy metadata");
await Expect(request with { SenderId = request.RecipientId, RecipientId = request.SenderId }, PermissionDecision.Deny, "Direction");
await Expect(request with { AuthenticatedKeyId = "key-2" }, PermissionDecision.Deny, "Rotated key");
await Expect(request with { InstallationId = Guid.NewGuid() }, PermissionDecision.Deny, "Other installation");
await Expect(request with { ContractVersion = 2 }, PermissionDecision.Deny, "New version");
await Expect(request with { Kind = PermissionOperationKind.Query }, PermissionDecision.Deny, "Other kind");
await Expect(request with { Scope = "deck/2" }, PermissionDecision.Deny, "Other scope");
await Expect(request with { Parameters = request.Parameters.SetItem("volume", JsonSerializer.SerializeToElement(0.81)) }, PermissionDecision.Deny, "Range");
await Expect(request with { Parameters = request.Parameters.SetItem("volume", JsonSerializer.SerializeToElement("NaN")) }, PermissionDecision.Deny, "NaN");
await Expect(request with { Parameters = request.Parameters.Clear() }, PermissionDecision.Deny, "Missing parameter");
validator.Trusted = false;
await Expect(request, PermissionDecision.Deny, "Untrusted identity");
validator.Trusted = true;
validator.Throw = true;
await Expect(request, PermissionDecision.Deny, "Validator failure");
validator.Throw = false;
Replace(rule, rule with { Id = Guid.NewGuid(), Decision = PermissionDecision.Deny, Constraints = [] });
await Expect(request, PermissionDecision.Deny, "Explicit deny wins");
Replace(rule, rule with { Id = Guid.NewGuid() });
await Expect(request, PermissionDecision.Deny, "Ambiguous grants");
Replace(rule with { ExpiresAt = clock.GetUtcNow() });
await Expect(request, PermissionDecision.Deny, "Expired grant");
Replace(rule with { Lifetime = GrantLifetime.Session, SessionId = request.SessionId });
await Expect(request with { SessionId = Guid.NewGuid() }, PermissionDecision.Deny, "Wrong session");
await Expect(request, PermissionDecision.Allow, "Session grant");
Replace(rule with { Decision = PermissionDecision.RequireConfirmation });
await Expect(request, PermissionDecision.RequireConfirmation, "Confirmation is not allow");
Replace(rule with { Lifetime = GrantLifetime.Once, SessionId = request.SessionId });
var results = await Task.WhenAll(Enumerable.Range(0, 64).Select(_ => Task.Run(async () =>
    await evaluator.EvaluateAsync(request with { RequestId = Guid.NewGuid() }))));
Check(results.Count(x => x == PermissionDecision.Allow) == 1, "Once must be atomic");
Replace(rule with { Lifetime = GrantLifetime.Once, SessionId = request.SessionId });
await Expect(request, PermissionDecision.Deny, "Revision cannot restore consumed ID");
Replace(rule with { Id = Guid.NewGuid(), RateLimit = new PermissionRateLimit(3, TimeSpan.FromSeconds(1)) });
results = await Task.WhenAll(Enumerable.Range(0, 64).Select(_ => Task.Run(async () =>
    await evaluator.EvaluateAsync(request with { RequestId = Guid.NewGuid() }))));
Check(results.Count(x => x == PermissionDecision.Allow) == 3, "Rate limit must be atomic");
clock.Advance(TimeSpan.FromSeconds(1));
await Expect(request, PermissionDecision.Allow, "Monotonic window expiry");
long previous = store.Read().Revision;
Replace();
Check(!store.TryReplace(previous, new PolicySnapshot(previous + 2, [rule])), "Stale edit");
await Expect(request, PermissionDecision.Deny, "Revoked grant");
try
{
    _ = new PolicySnapshot(1, [rule with { Constraints = [new ParameterConstraint("volume", (ParameterConstraintKind)999)] }]);
    throw new Exception("Invalid constraint accepted");
}
catch (ArgumentException) { }
try { await evaluator.EvaluateAsync(request, new CancellationToken(true)); throw new Exception("Cancellation ignored"); }
catch (OperationCanceledException) { }
Check(await new PolicyPermissionEvaluator(new FailingStore(), validator).EvaluateAsync(request) == PermissionDecision.Deny, "Store failure");
Console.WriteLine("Authorization checks passed.");

sealed class TestValidator : ITrustedRequestValidator
{
    public bool Trusted { get; set; } = true;
    public bool Throw { get; set; }
    public bool IsTrusted(PermissionRequest request) => Throw ? throw new InvalidOperationException() : Trusted;
}

sealed class TestClock : TimeProvider
{
    private long _ticks;
    public override long TimestampFrequency => TimeSpan.TicksPerSecond;
    public override long GetTimestamp() => _ticks;
    public override DateTimeOffset GetUtcNow() => DateTimeOffset.UnixEpoch.AddTicks(_ticks);
    public void Advance(TimeSpan value) => _ticks += value.Ticks;
}

sealed class FailingStore : IPermissionPolicyStore
{
    public PolicySnapshot? Read() => throw new InvalidOperationException();
}
