namespace Laveyana.Authorization;

/// <summary>Receiver-side evaluator. Share one instance for all sessions of a receiver.
/// A trusted validator is mandatory; the DTO is never accepted as identity proof.</summary>
public sealed partial class PolicyPermissionEvaluator : IPermissionEvaluator, IPermissionConfirmationService
{
    private const int MaximumConsumedGrants = 65_536;
    private const int MaximumRateRules = 4096;
    private const int MaximumRateEntries = 65_536;
    private readonly IPermissionPolicyStore _store;
    private readonly ITrustedRequestValidator _validator;
    private readonly TimeProvider _clock;
    private readonly IPermissionAuditSink? _audit;
    private readonly object _gate = new();
    private readonly HashSet<Guid> _consumed = new();
    private readonly Dictionary<Guid, RateState> _rates = new();
    private int _rateEntries;
    private int _sweepCounter;
    private long _highestObservedRevision = -1;

    public PolicyPermissionEvaluator(IPermissionPolicyStore store, ITrustedRequestValidator validator,
        TimeProvider? clock = null) : this(store, validator, clock, null) { }

    public PolicyPermissionEvaluator(IPermissionPolicyStore store, ITrustedRequestValidator validator,
        TimeProvider? clock, IPermissionAuditSink? audit)
    {
        _store = store ?? throw new ArgumentNullException(nameof(store));
        _validator = validator ?? throw new ArgumentNullException(nameof(validator));
        _clock = clock ?? TimeProvider.System;
        _audit = audit;
    }

    public ValueTask<PermissionDecision> EvaluateAsync(PermissionRequest request,
        CancellationToken cancellationToken = default) =>
        ValueTask.FromResult(EvaluateCore(request, false, cancellationToken).Decision);

    /// <summary>Advisory current decision, not an admission. Does not spend a grant, rate slot or ticket.</summary>
    public PermissionInspection Inspect(PermissionRequest request, CancellationToken cancellationToken = default) =>
        EvaluateCore(request, true, cancellationToken);

    private PermissionInspection EvaluateCore(PermissionRequest request, bool inspect, CancellationToken cancellationToken,
        long? expectedRevision = null, bool subscriptionOpen = false)
    {
        var trace = new DecisionTrace();
        PermissionDecision decision = PermissionDecision.Deny;
        try
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (!PolicyInput.IsRequestValid(request))
                trace.Reason = PermissionReason.InvalidRequest;
            else if (!_validator.IsTrusted(request))
                trace.Reason = PermissionReason.UntrustedRequest;
            else
            {
                lock (_gate)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    decision = EvaluateLocked(request, cancellationToken, out _, preview: inspect, trace: trace,
                        expectedRevision: expectedRevision, subscriptionOpen: subscriptionOpen);
                }
            }
            return new PermissionInspection(decision, trace.Reason, trace.Revision, trace.RuleId);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            trace.Reason = PermissionReason.Cancelled;
            throw;
        }
        catch (Exception)
        {
            trace.Reason = PermissionReason.DependencyFailure;
            return new PermissionInspection(PermissionDecision.Deny, trace.Reason, trace.Revision, trace.RuleId);
        }
        finally
        {
            PublishAudit(request, decision, inspect ? PermissionAuditPhase.Inspection : PermissionAuditPhase.Evaluation, trace);
        }
    }

    private PermissionDecision EvaluateLocked(PermissionRequest request, CancellationToken cancellationToken,
        out long revision, bool confirmationOnly = false, PendingApproval? approval = null,
        bool preview = false, DecisionTrace? trace = null, long? expectedRevision = null,
        bool subscriptionOpen = false)
    {
        revision = -1;
        var snapshot = ReadPolicyLocked();
        if (snapshot is null) return Denied(trace, PermissionReason.PolicyUnavailable);
        revision = snapshot.Revision;
        if (trace is not null) trace.Revision = revision;
        if (expectedRevision is { } expected && expected != revision ||
            approval is not null && approval.Ticket.PolicyRevision != revision)
            return Denied(trace, PermissionReason.PolicyChanged);
        var utc = _clock.GetUtcNow();
        var stamp = _clock.GetTimestamp();
        if (++_sweepCounter >= 256)
        {
            Sweep(stamp);
            _sweepCounter = 0;
        }

        PermissionRule? grant = null;
        bool ambiguous = false;
        foreach (var rule in snapshot.Candidates(request))
        {
            if (!rule.Matches(request) || rule.ExpiresAt is { } expiry && expiry <= utc)
                continue;
            if (rule.Decision == PermissionDecision.Deny)
            {
                if (trace is not null) trace.RuleId = rule.Id;
                return Denied(trace, PermissionReason.ExplicitDeny);
            }
            // Do not silently choose a less restrictive grant in ambiguous configurations.
            if (grant is not null) ambiguous = true;
            else grant = rule;
        }

        if (ambiguous) return Denied(trace, PermissionReason.AmbiguousRules);
        if (grant is null) return Denied(trace, PermissionReason.NoActiveGrant);
        if (trace is not null) trace.RuleId = grant.Id;
        foreach (var constraint in grant.Constraints)
            if (!constraint.Allows(request.Parameters)) return Denied(trace, PermissionReason.ConstraintRejected);
        if ((confirmationOnly || approval is not null) && grant.Decision != PermissionDecision.RequireConfirmation)
            return Denied(trace, PermissionReason.ConfirmationInvalid);
        if (subscriptionOpen && (grant.Lifetime == GrantLifetime.Once || grant.Decision != PermissionDecision.Allow))
            return Denied(trace, PermissionReason.SubscriptionNotAllowed);
        if (grant.Lifetime == GrantLifetime.Once &&
            (_consumed.Contains(grant.Id) || _consumed.Count >= MaximumConsumedGrants))
            return Denied(trace, PermissionReason.OneTimeUnavailable);

        RateState? rate = null;
        if (grant.RateLimit is { } limit)
        {
            if (_rates.TryGetValue(grant.Id, out rate))
            {
                Prune(rate, stamp);
                if (rate.Timestamps.Count == 0)
                {
                    _rates.Remove(grant.Id);
                    rate = null;
                }
                else if (rate.Limit != limit || rate.Timestamps.Count >= limit.MaximumCalls)
                    return Denied(trace, PermissionReason.RateLimited);
            }
            if (_rateEntries >= MaximumRateEntries || rate is null && _rates.Count >= MaximumRateRules)
            {
                Sweep(stamp);
                if (_rateEntries >= MaximumRateEntries || rate is null && _rates.Count >= MaximumRateRules)
                    return Denied(trace, PermissionReason.RateLimited);
            }
        }

        // Recheck identity, cancellation, expiry and policy revision before committing state.
        // Changes after this linearization point cannot retroactively stop a started handler.
        if (!_validator.IsTrusted(request)) return Denied(trace, PermissionReason.UntrustedRequest);
        if (grant.ExpiresAt is { } finalExpiry && finalExpiry <= _clock.GetUtcNow())
            return Denied(trace, PermissionReason.NoActiveGrant);
        if (ReadPolicyLocked()?.Revision != snapshot.Revision) return Denied(trace, PermissionReason.PolicyChanged);
        cancellationToken.ThrowIfCancellationRequested();

        // Confirmation is not a permission and must not consume an allow quota.
        if (grant.Decision == PermissionDecision.RequireConfirmation && approval is null)
        {
            if (trace is not null) trace.Reason = PermissionReason.ConfirmationRequired;
            return PermissionDecision.RequireConfirmation;
        }
        if (approval is not null && IsExpired(approval, _clock.GetTimestamp()))
            return Denied(trace, PermissionReason.ConfirmationInvalid);
        if (preview)
        {
            if (trace is not null) trace.Reason = PermissionReason.Granted;
            return PermissionDecision.Allow;
        }

        if (grant.RateLimit is { } acceptedLimit)
        {
            if (rate is null)
            {
                rate = new RateState(acceptedLimit);
                _rates.Add(grant.Id, rate);
            }
            rate.Timestamps.Enqueue(_clock.GetTimestamp());
            _rateEntries++;
        }
        if (grant.Lifetime == GrantLifetime.Once) _consumed.Add(grant.Id);
        if (trace is not null) trace.Reason = PermissionReason.Granted;
        return PermissionDecision.Allow;
    }

    // Detect rollback during this evaluator lifetime. Durable anti-rollback remains a host responsibility.
    private PolicySnapshot? ReadPolicyLocked()
    {
        var snapshot = _store.Read();
        if (snapshot is null || snapshot.Revision < _highestObservedRevision) return null;
        _highestObservedRevision = snapshot.Revision;
        return snapshot;
    }

    private void Prune(RateState state, long stamp)
    {
        while (state.Timestamps.TryPeek(out long oldest) &&
            _clock.GetElapsedTime(oldest, stamp) >= state.Limit.Window)
        {
            state.Timestamps.Dequeue();
            _rateEntries--;
        }
    }

    private void Sweep(long stamp)
    {
        foreach (var pair in _rates.ToArray())
        {
            Prune(pair.Value, stamp);
            if (pair.Value.Timestamps.Count == 0) _rates.Remove(pair.Key);
        }
    }

    private sealed class RateState(PermissionRateLimit limit)
    {
        internal PermissionRateLimit Limit { get; } = limit;
        internal Queue<long> Timestamps { get; } = new();
    }
}
