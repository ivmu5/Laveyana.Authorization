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
// Trusted UI approval and exact request binding.
Replace(rule with { Decision = PermissionDecision.RequireConfirmation });
var confirmationRequest = request with { RequestId = Guid.NewGuid() };
var timeout = TimeSpan.FromSeconds(5);
PermissionConfirmation Begin(PermissionRequest r) =>
    evaluator.BeginConfirmation(r, timeout) ?? throw new Exception("Expected pending confirmation");
var ticket = Begin(confirmationRequest);
Check(evaluator.BeginConfirmation(confirmationRequest, timeout) is null, "Duplicate pending request");
Check(evaluator.ConsumeConfirmation(ticket.Id, confirmationRequest) == PermissionDecision.Deny, "Pending not allow");
Check(evaluator.ResolveConfirmation(ticket.Id, true), "Approve");
Check(!evaluator.ResolveConfirmation(ticket.Id, true), "Duplicate approval");
await Expect(confirmationRequest, PermissionDecision.RequireConfirmation, "Approval not ambient permission");
var confirmationResults = await Task.WhenAll(Enumerable.Range(0, 64).Select(_ => Task.Run(() =>
    evaluator.ConsumeConfirmation(ticket.Id, confirmationRequest))));
Check(confirmationResults.Count(x => x == PermissionDecision.Allow) == 1, "Approval atomic single use");
Check(evaluator.BeginConfirmation(confirmationRequest, timeout) is null, "Terminal request tombstone");
confirmationRequest = request with { RequestId = Guid.NewGuid() };
ticket = Begin(confirmationRequest);
Check(evaluator.ResolveConfirmation(ticket.Id, true), "Approve modified test");
Check(evaluator.ConsumeConfirmation(ticket.Id, confirmationRequest with {
    Parameters = request.Parameters.SetItem("volume", JsonSerializer.SerializeToElement(0.7))
}) == PermissionDecision.Deny, "Approval parameter mismatch");
Check(evaluator.ConsumeConfirmation(ticket.Id, confirmationRequest) == PermissionDecision.Deny, "Mismatch burns approval");
confirmationRequest = request with { RequestId = Guid.NewGuid() };
ticket = Begin(confirmationRequest);
Check(evaluator.ResolveConfirmation(ticket.Id, true), "Approve stale test");
Replace(rule with { Decision = PermissionDecision.RequireConfirmation });
Check(evaluator.ConsumeConfirmation(ticket.Id, confirmationRequest) == PermissionDecision.Deny, "Policy revision mismatch");
confirmationRequest = request with { RequestId = Guid.NewGuid() };
ticket = Begin(confirmationRequest);
Check(evaluator.ResolveConfirmation(ticket.Id, true), "Approve timeout test");
clock.Advance(timeout);
Check(evaluator.ConsumeConfirmation(ticket.Id, confirmationRequest) == PermissionDecision.Deny, "Expired confirmation");
confirmationRequest = request with { RequestId = Guid.NewGuid() };
ticket = Begin(confirmationRequest);
Check(evaluator.ResolveConfirmation(ticket.Id, false), "Reject");
Check(evaluator.ConsumeConfirmation(ticket.Id, confirmationRequest) == PermissionDecision.Deny, "Rejected confirmation");
confirmationRequest = request with { RequestId = Guid.NewGuid() };
ticket = Begin(confirmationRequest);
Check(evaluator.ResolveConfirmation(ticket.Id, true), "Approve cancel test");
Check(evaluator.CancelConfirmation(ticket.Id), "Cancel approved");
Check(evaluator.ConsumeConfirmation(ticket.Id, confirmationRequest) == PermissionDecision.Deny, "Canceled confirmation");
confirmationRequest = request with { RequestId = Guid.NewGuid() };
ticket = Begin(confirmationRequest);
Check(evaluator.ResolveConfirmation(ticket.Id, true), "Approve trust test");
validator.Trusted = false;
Check(evaluator.ConsumeConfirmation(ticket.Id, confirmationRequest) == PermissionDecision.Deny, "Revoked session");
validator.Trusted = true;
Replace(rule with { Id = Guid.NewGuid(), Decision = PermissionDecision.RequireConfirmation,
    Lifetime = GrantLifetime.Once, SessionId = request.SessionId, RateLimit = new PermissionRateLimit(1, timeout) });
confirmationRequest = request with { RequestId = Guid.NewGuid() };
ticket = Begin(confirmationRequest);
Check(evaluator.ResolveConfirmation(ticket.Id, true), "Approve once");
Check(evaluator.ConsumeConfirmation(ticket.Id, confirmationRequest) == PermissionDecision.Allow, "Confirmed once admission");
await Expect(request with { RequestId = Guid.NewGuid() }, PermissionDecision.Deny, "Confirmation consumes once grant");
Replace(rule);
Check(evaluator.BeginConfirmation(request with { RequestId = Guid.NewGuid() }, timeout) is null, "Ordinary allow does not create confirmation");
// R05: read-only inspection never spends grants; audit is bounded and payload-free.
var sink = new InMemoryPermissionAuditSink(3);
var audited = new PolicyPermissionEvaluator(store, validator, clock, sink);
Replace(rule with { Id = Guid.NewGuid(), Lifetime = GrantLifetime.Once, SessionId = request.SessionId,
    RateLimit = new PermissionRateLimit(1, timeout) });
Check(audited.Inspect(request).Decision == PermissionDecision.Allow, "Inspect allow");
Check(audited.Inspect(request).Decision == PermissionDecision.Allow, "Inspect does not consume");
Check(await audited.EvaluateAsync(request) == PermissionDecision.Allow, "Admission after inspection");
Check(audited.Inspect(request).Reason == PermissionReason.OneTimeUnavailable, "Inspect consumed grant");
Check(sink.Read().Length == 3 && sink.EvictedCount == 1, "Bounded audit");
Check(sink.Read()[2].Phase == PermissionAuditPhase.Inspection &&
    sink.Read()[2].PolicyRevision == store.Read().Revision &&
    sink.Read()[2].RuleId == store.Read().Rules[0].Id, "Audit metadata");
Replace(rule);
var throwingAudit = new PolicyPermissionEvaluator(store, validator, clock, new FailingAudit());
Check(await throwingAudit.EvaluateAsync(request) == PermissionDecision.Allow &&
    throwingAudit.AuditFailureCount == 1, "Audit failure observable; does not change policy");
Replace(rule with { Decision = PermissionDecision.RequireConfirmation });
confirmationRequest = request with { RequestId = Guid.NewGuid() };
ticket = audited.BeginConfirmation(confirmationRequest, timeout) ?? throw new Exception("Audit confirmation");
Check(audited.ResolveConfirmation(ticket.Id, true), "Audit approval");
Check(audited.ConsumeConfirmation(ticket.Id, confirmationRequest) == PermissionDecision.Allow, "Audit confirmed admission");
Check(sink.Read()[^1].Phase == PermissionAuditPhase.ConfirmationConsumption &&
    sink.Read()[^1].Reason == PermissionReason.Granted, "Audit confirmation phase");

// Strict policy format: round trip, missing fields, duplicate fields, unknown version and bounds.
Replace(rule with { RateLimit = new PermissionRateLimit(5, timeout) });
Check(PermissionPolicyDocument.TryEncode(store.Read(), out var bytes), "Encode policy");
Check(PermissionPolicyDocument.TryDecode(bytes!, out var decoded) &&
    decoded!.Revision == store.Read().Revision && decoded.Rules.Length == 1 &&
    decoded.Rules[0].RateLimit == store.Read().Rules[0].RateLimit &&
    decoded.Rules[0].Constraints[0].Maximum == 0.8, "Decode policy");
string json = System.Text.Encoding.UTF8.GetString(bytes!);
bool DecodeText(string value) => PermissionPolicyDocument.TryDecode(System.Text.Encoding.UTF8.GetBytes(value), out _);
Check(!DecodeText(json.Replace("\"formatVersion\":1", "\"formatVersion\":2")), "Unknown format");
Check(!DecodeText(json.Replace("\"formatVersion\":1", "\"formatVersion\":1,\"formatVersion\":1")), "Duplicate property");
Check(!DecodeText(json.Replace("\"lifetime\":1,", "")), "Missing lifetime");
Check(!DecodeText(json.Replace("\"formatVersion\":1", "\"formatVersion\":1,\"unexpected\":0")), "Unknown property");
Check(!DecodeText("{"), "Corrupted policy");
Check(!PermissionPolicyDocument.TryDecode(new byte[PermissionPolicyDocument.MaximumBytes + 1], out _), "Oversized policy");
// R06: explicit deny reason is independent of order; exact index must not broaden matches.
Replace(rule, rule with { Id = Guid.NewGuid() }, rule with { Id = Guid.NewGuid(), Decision = PermissionDecision.Deny, Constraints = [] });
Check(audited.Inspect(request).Reason == PermissionReason.ExplicitDeny, "Deny reason wins over ambiguity");
var unrelated = Enumerable.Range(0, 1000).Select(i => rule with { Id = Guid.NewGuid(), OperationId = "test.operation." + i }).ToArray();
Replace([.. unrelated, rule]);
Check(audited.Inspect(request).Decision == PermissionDecision.Allow, "Indexed exact match");
Check(audited.Inspect(request with { ContractVersion = 2 }).Decision == PermissionDecision.Deny, "Indexed version mismatch");
try
{
    _ = new PolicySnapshot(1, [rule with { Scope = new string((char)0xd800, 1) }]);
    throw new Exception("Invalid Unicode scope accepted");
}
catch (ArgumentException) { }
try
{
    var largeConstraint = new ParameterConstraint("volume", ParameterConstraintKind.StringEnum)
    { Values = Enumerable.Repeat(new string('x', 1024), 128).ToImmutableArray() };
    _ = new PolicySnapshot(1, [rule with { Constraints = Enumerable.Repeat(largeConstraint, 32).ToImmutableArray() }]);
    throw new Exception("Excessive aggregate policy accepted");
}
catch (ArgumentException) { }

// Subscription opening and each delivery are distinct admissions; old revisions cannot reopen a lease.
var eventRequest = request with { Kind = PermissionOperationKind.Event, OperationId = "lavpulse.playback.changed", RequestId = Guid.NewGuid() };
var eventRule = rule with { Id = Guid.NewGuid(), Kind = eventRequest.Kind, OperationId = eventRequest.OperationId,
    RateLimit = new PermissionRateLimit(2, timeout) };
Replace(eventRule);
using var subscription = audited.TryOpenSubscription(eventRequest) ?? throw new Exception("Open subscription");
PermissionRequest Delivery() => eventRequest with { RequestId = Guid.NewGuid() };
Check(subscription.AuthorizeDelivery(Delivery()) == PermissionDecision.Allow, "Delivery allowed");
Check(subscription.AuthorizeDelivery(Delivery()) == PermissionDecision.Deny && !subscription.IsClosed, "Rate drop not terminal");
clock.Advance(timeout);
Check(subscription.AuthorizeDelivery(Delivery()) == PermissionDecision.Allow, "Rate window recovered");
Replace();
Check(subscription.AuthorizeDelivery(Delivery()) == PermissionDecision.Deny && subscription.IsClosed, "Revocation closes subscription");
Replace(eventRule);
Check(subscription.AuthorizeDelivery(Delivery()) == PermissionDecision.Deny, "Revoked subscription cannot resurrect");
clock.Advance(timeout);
using var second = audited.TryOpenSubscription(eventRequest with { RequestId = Guid.NewGuid() }) ?? throw new Exception("Reopen");
validator.Trusted = false;
Check(second.AuthorizeDelivery(Delivery()) == PermissionDecision.Deny && second.IsClosed, "Revoked trust closes subscription");
validator.Trusted = true;
Replace(eventRule with { Decision = PermissionDecision.RequireConfirmation, RateLimit = null });
Check(audited.TryOpenSubscription(eventRequest) is null, "Confirmation subscription unsupported");
Replace(eventRule with { Lifetime = GrantLifetime.Once, SessionId = request.SessionId, RateLimit = null });
Check(audited.TryOpenSubscription(eventRequest) is null, "Once subscription unsupported");
Check(audited.Inspect(eventRequest).Decision == PermissionDecision.Allow, "Rejected subscription does not spend once");
Check(audited.TryOpenSubscription(request) is null, "Command is not subscription");
var streamRequest = eventRequest with { Kind = PermissionOperationKind.Stream };
Replace(eventRule with { Kind = PermissionOperationKind.Stream, RateLimit = null });
using var stream = audited.TryOpenSubscription(streamRequest) ?? throw new Exception("Open stream");
Check(stream.AuthorizeDelivery(streamRequest with { RequestId = Guid.NewGuid(), Scope = "deck/2" }) == PermissionDecision.Deny &&
    stream.IsClosed, "Stream scope mismatch");
Replace(eventRule with { RateLimit = null });
using var disposed = audited.TryOpenSubscription(eventRequest) ?? throw new Exception("Open disposable");
disposed.Dispose();
Check(disposed.AuthorizeDelivery(Delivery()) == PermissionDecision.Deny, "Disposed subscription");

// Policy revision changes during final validation deny, including stale confirmation.
Replace(rule);
var changingValidator = new CallbackValidator(() => Replace(rule));
var changingEvaluator = new PolicyPermissionEvaluator(store, changingValidator, clock);
Check(await changingEvaluator.EvaluateAsync(request) == PermissionDecision.Deny, "Policy revision race");
// R07: reject a provider rollback even if a stale snapshot contains valid rules.
var rollbackStore = new MutableStore(new PolicySnapshot(10, [rule]));
var rollbackEvaluator = new PolicyPermissionEvaluator(rollbackStore, validator, clock);
Check(await rollbackEvaluator.EvaluateAsync(request) == PermissionDecision.Allow, "Initial revision");
rollbackStore.Current = new PolicySnapshot(11, []);
Check(await rollbackEvaluator.EvaluateAsync(request) == PermissionDecision.Deny, "Revoked at newer revision");
rollbackStore.Current = new PolicySnapshot(10, [rule]);
Check(await rollbackEvaluator.EvaluateAsync(request) == PermissionDecision.Deny, "Rollback denied");
rollbackStore.Current = new PolicySnapshot(12, [rule]);
Check(await rollbackEvaluator.EvaluateAsync(request) == PermissionDecision.Allow, "New revision after rollback");

// Confirmation flood is bounded per authenticated session, terminal entries retain the replay slot.
var approvalStore = new InMemoryPermissionPolicyStore(new PolicySnapshot(1,
    [rule with { Decision = PermissionDecision.RequireConfirmation }]));
var approvalEvaluator = new PolicyPermissionEvaluator(approvalStore, validator, clock);
var tickets = Enumerable.Range(0, 16).Select(_ => approvalEvaluator.BeginConfirmation(
    request with { RequestId = Guid.NewGuid() }, timeout) ?? throw new Exception("Confirmation capacity")).ToArray();
Check(approvalEvaluator.BeginConfirmation(request with { RequestId = Guid.NewGuid() }, timeout) is null, "Per-session cap");
Check(approvalEvaluator.CancelConfirmation(tickets[0].Id), "Cancel at capacity");
Check(approvalEvaluator.BeginConfirmation(request with { RequestId = Guid.NewGuid() }, timeout) is null, "Tombstone preserves cap");
Check(approvalEvaluator.BeginConfirmation(request with { SessionId = Guid.NewGuid(), RequestId = Guid.NewGuid() }, timeout) is not null,
    "Other session not starved by one session");
clock.Advance(timeout);
Check(approvalEvaluator.BeginConfirmation(request with { RequestId = Guid.NewGuid() }, timeout) is not null, "Expired ticket cleanup");

// Smoke load test: measured results, not a machine-independent performance threshold.
var loadRules = Enumerable.Range(0, 4095).Select(i => rule with
    { Id = Guid.NewGuid(), OperationId = "load.operation." + i }).Append(rule).ToArray();
var loadEvaluator = new PolicyPermissionEvaluator(new InMemoryPermissionPolicyStore(new PolicySnapshot(1, loadRules)), validator);
const int loadCount = 100_000;
for (int i = 0; i < 1000; i++)
    Check(loadEvaluator.EvaluateAsync(request).Result == PermissionDecision.Allow, "Warmup");
long beforeAlloc = GC.GetAllocatedBytesForCurrentThread();
var timer = System.Diagnostics.Stopwatch.StartNew();
for (int i = 0; i < loadCount; i++)
    Check(loadEvaluator.EvaluateAsync(request).Result == PermissionDecision.Allow, "Load admission");
timer.Stop();
long allocated = GC.GetAllocatedBytesForCurrentThread() - beforeAlloc;
Console.WriteLine($"Authorization load: rules={loadRules.Length}, requests={loadCount}, elapsed_ms={timer.Elapsed.TotalMilliseconds:F3}, bytes_per_request={(double)allocated / loadCount:F2}");
var parallelTimer = System.Diagnostics.Stopwatch.StartNew();
int accepted = 0;
Parallel.For(0, loadCount, _ =>
{
    if (loadEvaluator.EvaluateAsync(request).Result == PermissionDecision.Allow)
        Interlocked.Increment(ref accepted);
});
parallelTimer.Stop();
Check(accepted == loadCount, "Parallel load admissions");
Console.WriteLine($"Authorization parallel load: requests={loadCount}, elapsed_ms={parallelTimer.Elapsed.TotalMilliseconds:F3}");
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

sealed class FailingAudit : IPermissionAuditSink
{
    public void Record(PermissionAuditEntry entry) => throw new InvalidOperationException();
}

sealed class CallbackValidator(Action onSecondCheck) : ITrustedRequestValidator
{
    private int _calls;
    public bool IsTrusted(PermissionRequest request)
    {
        if (Interlocked.Increment(ref _calls) == 2) onSecondCheck();
        return true;
    }
}

sealed class MutableStore(PolicySnapshot current) : IPermissionPolicyStore
{
    public PolicySnapshot Current { get; set; } = current;
    public PolicySnapshot Read() => Current;
}
