using System.Collections.Immutable;

namespace Laveyana.Authorization;

public enum PermissionReason
{
    Unknown = 0, InvalidRequest, UntrustedRequest, PolicyUnavailable, PolicyChanged,
    NoActiveGrant, ExplicitDeny, AmbiguousRules, ConstraintRejected, OneTimeUnavailable,
    RateLimited, ConfirmationRequired, ConfirmationInvalid, Granted, DependencyFailure, Cancelled, SubscriptionNotAllowed
}

public enum PermissionAuditPhase { Evaluation = 1, Inspection, ConfirmationConsumption }

/// <summary>Advisory only, never dispatch using an inspection result.</summary>
public sealed record PermissionInspection(PermissionDecision Decision, PermissionReason Reason,
    long? PolicyRevision, Guid? RuleId);

/// <summary>Contains no key, parameter, scope, exception text or peer-provided free text.</summary>
public sealed record PermissionAuditEntry(DateTimeOffset Timestamp, PermissionAuditPhase Phase,
    Guid RequestId, long? PolicyRevision, Guid? RuleId, PermissionDecision Decision, PermissionReason Reason);

/// <summary>Local, nonblocking, thread-safe sink. Best effort; must not call evaluator recursively.</summary>
public interface IPermissionAuditSink
{
    void Record(PermissionAuditEntry entry);
}

/// <summary>Bounded local audit history, oldest entries evicted. Not a durable compliance log.</summary>
public sealed class InMemoryPermissionAuditSink : IPermissionAuditSink
{
    private readonly object _gate = new();
    private readonly Queue<PermissionAuditEntry> _entries = new();
    private readonly int _capacity;
    private long _evicted;

    public InMemoryPermissionAuditSink(int capacity = 1024)
    {
        if (capacity is < 1 or > 16_384) throw new ArgumentOutOfRangeException(nameof(capacity));
        _capacity = capacity;
    }

    public long EvictedCount { get { lock (_gate) return _evicted; } }
    public void Record(PermissionAuditEntry entry)
    {
        ArgumentNullException.ThrowIfNull(entry);
        lock (_gate)
        {
            if (_entries.Count == _capacity)
            {
                _entries.Dequeue();
                if (_evicted < long.MaxValue) _evicted++;
            }
            _entries.Enqueue(entry);
        }
    }

    public ImmutableArray<PermissionAuditEntry> Read()
    {
        lock (_gate) return _entries.ToImmutableArray();
    }
}

public sealed partial class PolicyPermissionEvaluator
{
    private long _auditFailures;
    public long AuditFailureCount => Interlocked.Read(ref _auditFailures);

    private sealed class DecisionTrace
    {
        internal PermissionReason Reason;
        internal long? Revision;
        internal Guid? RuleId;
    }

    private static PermissionDecision Denied(DecisionTrace? trace, PermissionReason reason)
    {
        if (trace is not null) trace.Reason = reason;
        return PermissionDecision.Deny;
    }

    private void PublishAudit(PermissionRequest? request, PermissionDecision decision,
        PermissionAuditPhase phase, DecisionTrace trace)
    {
        if (_audit is null) return;
        try
        {
            _audit.Record(new PermissionAuditEntry(_clock.GetUtcNow(), phase, request?.RequestId ?? Guid.Empty,
                trace.Revision, trace.RuleId, decision, trace.Reason));
        }
        catch (Exception) { Interlocked.Increment(ref _auditFailures); }
    }
}
