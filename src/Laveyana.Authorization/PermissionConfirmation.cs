using System.Collections.Immutable;
using System.Text.Json;

namespace Laveyana.Authorization;

/// <summary>Local UI metadata. The ticket is not a bearer credential and must not cross IPC.</summary>
public sealed record PermissionConfirmation(Guid Id, PermissionRequest Request, long PolicyRevision,
    DateTimeOffset ExpiresAt);

/// <summary>Host-only interface. Resolve must be called only after an actual trusted local user decision.
/// Do not register these methods as remotely callable operations.</summary>
public interface IPermissionConfirmationService
{
    PermissionConfirmation? BeginConfirmation(PermissionRequest request, TimeSpan timeout,
        CancellationToken cancellationToken = default);
    bool ResolveConfirmation(Guid confirmationId, bool approved);
    bool CancelConfirmation(Guid confirmationId);
    PermissionDecision ConsumeConfirmation(Guid confirmationId, PermissionRequest request,
        CancellationToken cancellationToken = default);
}

public sealed partial class PolicyPermissionEvaluator
{
    private const int MaximumPendingConfirmations = 256;
    private const int MaximumConfirmationsPerSession = 16;
    private const int MaximumConfirmationParameterChars = 32_768;
    private readonly Dictionary<Guid, PendingApproval> _approvals = new();

    public PermissionConfirmation? BeginConfirmation(PermissionRequest request, TimeSpan timeout,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        try
        {
            if (timeout <= TimeSpan.Zero || timeout > TimeSpan.FromMinutes(5) ||
                !PolicyInput.IsRequestValid(request) || !_validator.IsTrusted(request))
                return null;
            lock (_gate)
            {
                cancellationToken.ThrowIfCancellationRequested();
                long now = _clock.GetTimestamp();
                SweepApprovals(now);
                if (_approvals.Count >= MaximumPendingConfirmations ||
                    _approvals.Values.Count(a => a.Ticket.Request.SessionId == request.SessionId) >= MaximumConfirmationsPerSession ||
                    _approvals.Values.Any(a => a.Ticket.Request.SessionId == request.SessionId &&
                        a.Ticket.Request.RequestId == request.RequestId))
                    return null;
                var frozen = Freeze(request);
                if (frozen is null || EvaluateLocked(frozen, cancellationToken, out long revision,
                    confirmationOnly: true) != PermissionDecision.RequireConfirmation)
                    return null;
                cancellationToken.ThrowIfCancellationRequested();
                var ticket = new PermissionConfirmation(Guid.NewGuid(), frozen, revision,
                    _clock.GetUtcNow().Add(timeout));
                _approvals.Add(ticket.Id, new PendingApproval(ticket, _clock.GetTimestamp(), timeout));
                return ticket;
            }
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { throw; }
        catch (Exception) { return null; }
    }

    public bool ResolveConfirmation(Guid confirmationId, bool approved)
    {
        lock (_gate)
        {
            try
            {
                SweepApprovals(_clock.GetTimestamp());
                if (!_approvals.TryGetValue(confirmationId, out var item) || item.State != ApprovalState.Pending)
                    return false;
                if (ReadPolicyLocked()?.Revision != item.Ticket.PolicyRevision || !_validator.IsTrusted(item.Ticket.Request) ||
                    IsExpired(item, _clock.GetTimestamp()))
                {
                    item.Terminate();
                    return false;
                }
                if (approved) item.State = ApprovalState.Approved;
                else item.Terminate();
                return true;
            }
            catch (Exception) { return false; }
        }
    }

    public bool CancelConfirmation(Guid confirmationId)
    {
        lock (_gate)
        {
            if (!_approvals.TryGetValue(confirmationId, out var item) || item.State == ApprovalState.Terminal)
                return false;
            item.Terminate();
            return true;
        }
    }

    public PermissionDecision ConsumeConfirmation(Guid confirmationId, PermissionRequest request,
        CancellationToken cancellationToken = default)
    {
        var trace = new DecisionTrace();
        PermissionDecision decision = PermissionDecision.Deny;
        try
        {
            lock (_gate)
            {
                if (!_approvals.TryGetValue(confirmationId, out var item) || item.State != ApprovalState.Approved)
                    return Denied(trace, PermissionReason.ConfirmationInvalid);
                var original = item.Ticket.Request;
                item.Terminate();
                trace.Revision = item.Ticket.PolicyRevision;
                cancellationToken.ThrowIfCancellationRequested();
                if (IsExpired(item, _clock.GetTimestamp()) || !PolicyInput.IsRequestValid(request) ||
                    !SameRequest(original, request))
                    return Denied(trace, PermissionReason.ConfirmationInvalid);
                if (!_validator.IsTrusted(request)) return Denied(trace, PermissionReason.UntrustedRequest);
                decision = EvaluateLocked(request, cancellationToken, out _, approval: item, trace: trace);
                return decision;
            }
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            trace.Reason = PermissionReason.Cancelled;
            throw;
        }
        catch (Exception) { return Denied(trace, PermissionReason.DependencyFailure); }
        finally { PublishAudit(request, decision, PermissionAuditPhase.ConfirmationConsumption, trace); }
    }

    private bool IsExpired(PendingApproval item, long timestamp) =>
        _clock.GetElapsedTime(item.Created, timestamp) >= item.Timeout;

    private void SweepApprovals(long timestamp)
    {
        foreach (var pair in _approvals.ToArray())
            if (IsExpired(pair.Value, timestamp)) _approvals.Remove(pair.Key);
    }

    private static PermissionRequest? Freeze(PermissionRequest request)
    {
        int remaining = MaximumConfirmationParameterChars;
        var builder = ImmutableDictionary.CreateBuilder<string, JsonElement>(StringComparer.Ordinal);
        foreach (var pair in request.Parameters)
        {
            int length = pair.Value.GetRawText().Length;
            if (length > remaining) return null;
            remaining -= length;
            builder.Add(pair.Key, pair.Value.Clone());
        }
        return request with { Parameters = builder.ToImmutable() };
    }

    private static bool SameRequest(PermissionRequest left, PermissionRequest right) =>
        left.SenderId == right.SenderId && left.RecipientId == right.RecipientId &&
        left.AuthenticatedKeyId == right.AuthenticatedKeyId && left.InstallationId == right.InstallationId &&
        left.SessionId == right.SessionId && left.RequestId == right.RequestId &&
        left.OperationId == right.OperationId && left.ContractVersion == right.ContractVersion &&
        left.Kind == right.Kind && left.Scope == right.Scope &&
        left.Parameters.Count == right.Parameters.Count &&
        left.Parameters.All(p => right.Parameters.TryGetValue(p.Key, out var value) &&
            string.Equals(p.Value.GetRawText(), value.GetRawText(), StringComparison.Ordinal));

    private enum ApprovalState { Pending, Approved, Terminal }

    private sealed class PendingApproval(PermissionConfirmation ticket, long created, TimeSpan timeout)
    {
        internal PermissionConfirmation Ticket { get; private set; } = ticket;
        internal long Created { get; } = created;
        internal TimeSpan Timeout { get; } = timeout;
        internal ApprovalState State { get; set; }

        internal void Terminate()
        {
            State = ApprovalState.Terminal;
            // Retain identity and request ID only for the replay tombstone, not parameter data.
            Ticket = Ticket with { Request = Ticket.Request with
                { Parameters = ImmutableDictionary<string, JsonElement>.Empty } };
        }
    }
}
