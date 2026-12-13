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
    private readonly object _gate = new();
    private readonly HashSet<Guid> _consumed = new();
    private readonly Dictionary<Guid, RateState> _rates = new();
    private int _rateEntries;
    private int _sweepCounter;

    public PolicyPermissionEvaluator(IPermissionPolicyStore store, ITrustedRequestValidator validator,
        TimeProvider? clock = null)
    {
        _store = store ?? throw new ArgumentNullException(nameof(store));
        _validator = validator ?? throw new ArgumentNullException(nameof(validator));
        _clock = clock ?? TimeProvider.System;
    }

    public ValueTask<PermissionDecision> EvaluateAsync(PermissionRequest request,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        try
        {
            if (!PolicyInput.IsRequestValid(request) || !_validator.IsTrusted(request))
                return ValueTask.FromResult(PermissionDecision.Deny);
            lock (_gate)
            {
                cancellationToken.ThrowIfCancellationRequested();
                return ValueTask.FromResult(EvaluateLocked(request, cancellationToken, out _));
            }
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception)
        {
            // Invalid input, disposed JSON, unavailable adapter/store: never allow.
            return ValueTask.FromResult(PermissionDecision.Deny);
        }
    }

    private PermissionDecision EvaluateLocked(PermissionRequest request, CancellationToken cancellationToken,
        out long revision, bool confirmationOnly = false, PendingApproval? approval = null)
    {
        revision = -1;
        var snapshot = _store.Read();
        if (snapshot is null || approval is not null && approval.Ticket.PolicyRevision != snapshot.Revision)
            return PermissionDecision.Deny;
        revision = snapshot.Revision;
        var utc = _clock.GetUtcNow();
        var stamp = _clock.GetTimestamp();
        if (++_sweepCounter >= 256)
        {
            Sweep(stamp);
            _sweepCounter = 0;
        }

        PermissionRule? grant = null;
        foreach (var rule in snapshot.Rules)
        {
            if (!rule.Matches(request) || rule.ExpiresAt is { } expiry && expiry <= utc)
                continue;
            if (rule.Decision == PermissionDecision.Deny)
                return PermissionDecision.Deny;
            // Do not silently choose a less restrictive grant in ambiguous configurations.
            if (grant is not null) return PermissionDecision.Deny;
            grant = rule;
        }

        if (grant is null || !grant.Constraints.All(c => c.Allows(request.Parameters)))
            return PermissionDecision.Deny;
        if ((confirmationOnly || approval is not null) && grant.Decision != PermissionDecision.RequireConfirmation)
            return PermissionDecision.Deny;
        if (grant.Lifetime == GrantLifetime.Once &&
            (_consumed.Contains(grant.Id) || _consumed.Count >= MaximumConsumedGrants))
            return PermissionDecision.Deny;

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
                    return PermissionDecision.Deny;
            }
            if (_rateEntries >= MaximumRateEntries || rate is null && _rates.Count >= MaximumRateRules)
            {
                Sweep(stamp);
                if (_rateEntries >= MaximumRateEntries || rate is null && _rates.Count >= MaximumRateRules)
                    return PermissionDecision.Deny;
            }
        }

        // Recheck identity, cancellation, expiry and policy revision before committing state.
        // Changes after this linearization point cannot retroactively stop a started handler.
        if (!_validator.IsTrusted(request) ||
            grant.ExpiresAt is { } finalExpiry && finalExpiry <= _clock.GetUtcNow() ||
            _store.Read()?.Revision != snapshot.Revision)
            return PermissionDecision.Deny;
        cancellationToken.ThrowIfCancellationRequested();

        // Confirmation is not a permission and must not consume an allow quota.
        if (grant.Decision == PermissionDecision.RequireConfirmation && approval is null)
            return PermissionDecision.RequireConfirmation;
        if (approval is not null && IsExpired(approval, _clock.GetTimestamp()))
            return PermissionDecision.Deny;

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
        return PermissionDecision.Allow;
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
