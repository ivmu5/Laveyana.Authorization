namespace Laveyana.Authorization;

/// <summary>Local subscription admission state, not a credential. The host owns transport,
/// bounded subscription count, disposal, fresh delivery IDs and actual delivery cancellation.</summary>
public sealed class PermissionSubscription : IDisposable
{
    private readonly PolicyPermissionEvaluator _evaluator;
    private readonly PermissionRequest _binding;
    private readonly long _revision;
    private readonly object _gate = new();
    private bool _closed;

    internal PermissionSubscription(PolicyPermissionEvaluator evaluator, PermissionRequest binding, long revision)
    {
        _evaluator = evaluator;
        _binding = binding with { Parameters = System.Collections.Immutable.ImmutableDictionary<string, System.Text.Json.JsonElement>.Empty };
        _revision = revision;
    }

    public bool IsClosed { get { lock (_gate) return _closed; } }
    public long PolicyRevision => _revision;

    /// <summary>Call immediately before each delivery. Rate-limited deliveries are dropped without closing.
    /// Any other rejection closes permanently. An already admitted delivery cannot be recalled.</summary>
    public PermissionDecision AuthorizeDelivery(PermissionRequest request, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        lock (_gate)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (_closed) return PermissionDecision.Deny;
            if (request is null || request.RequestId == _binding.RequestId ||
                request.SenderId != _binding.SenderId || request.RecipientId != _binding.RecipientId ||
                request.InstallationId != _binding.InstallationId || request.AuthenticatedKeyId != _binding.AuthenticatedKeyId ||
                request.SessionId != _binding.SessionId || request.OperationId != _binding.OperationId ||
                request.ContractVersion != _binding.ContractVersion || request.Kind != _binding.Kind ||
                request.Scope != _binding.Scope)
            {
                _closed = true;
                return PermissionDecision.Deny;
            }

            var result = _evaluator.CheckDelivery(request, _revision, cancellationToken);
            if (result.Decision == PermissionDecision.Allow) return PermissionDecision.Allow;
            if (result.Reason != PermissionReason.RateLimited) _closed = true;
            return PermissionDecision.Deny;
        }
    }

    public void Dispose()
    {
        lock (_gate) _closed = true;
    }
}

public sealed partial class PolicyPermissionEvaluator
{
    /// <summary>Open an event or stream subscription under an ordinary allow rule.
    /// Opening and each delivery count against the rule's rate quota.
    /// Once and confirmation rules are not supported for subscriptions and deny safely.
    /// Any policy revision change invalidates the subscription on its next delivery check.</summary>
    public PermissionSubscription? TryOpenSubscription(PermissionRequest request,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (request is null || request.Kind is not (PermissionOperationKind.Event or PermissionOperationKind.Stream))
            return null;
        var result = EvaluateCore(request, false, cancellationToken, subscriptionOpen: true);
        return result.Decision == PermissionDecision.Allow && result.PolicyRevision is { } revision
            ? new PermissionSubscription(this, request, revision) : null;
    }

    internal PermissionInspection CheckDelivery(PermissionRequest request, long revision, CancellationToken cancellationToken) =>
        EvaluateCore(request, false, cancellationToken, expectedRevision: revision, subscriptionOpen: true);
}
