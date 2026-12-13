using System.Collections.Immutable;
using System.Collections.Frozen;

namespace Laveyana.Authorization;

public enum GrantLifetime { Unknown = 0, Permanent, Session, Once }

/// <summary>Exact direction, key, installation, recipient, operation, version, kind and scope.
/// Empty scope means the unscoped operation, never a wildcard.</summary>
public sealed record PermissionRule(
    Guid Id,
    string SenderId,
    Guid InstallationId,
    string AuthenticatedKeyId,
    string RecipientId,
    string OperationId,
    int ContractVersion,
    PermissionOperationKind Kind,
    string Scope,
    PermissionDecision Decision)
{
    public GrantLifetime Lifetime { get; init; } = GrantLifetime.Permanent;
    public Guid SessionId { get; init; }
    public DateTimeOffset? ExpiresAt { get; init; }
    public ImmutableArray<ParameterConstraint> Constraints { get; init; } = [];
    public PermissionRateLimit? RateLimit { get; init; }

    internal bool Matches(PermissionRequest request) =>
        SenderId == request.SenderId && InstallationId == request.InstallationId &&
        AuthenticatedKeyId == request.AuthenticatedKeyId && RecipientId == request.RecipientId &&
        OperationId == request.OperationId && ContractVersion == request.ContractVersion &&
        Kind == request.Kind && Scope == request.Scope &&
        (SessionId == Guid.Empty || SessionId == request.SessionId);

    internal bool IsValid() =>
        Id != Guid.Empty && PolicyInput.IsIdentifier(SenderId, 128) &&
        PolicyInput.IsIdentifier(RecipientId, 128) && InstallationId != Guid.Empty &&
        PolicyInput.IsKeyId(AuthenticatedKeyId) && PolicyInput.IsIdentifier(OperationId, 160) &&
        ContractVersion > 0 && PolicyInput.IsKind(Kind) && PolicyInput.IsScope(Scope) &&
        Decision is PermissionDecision.Allow or PermissionDecision.Deny or PermissionDecision.RequireConfirmation &&
        Lifetime is GrantLifetime.Permanent or GrantLifetime.Session or GrantLifetime.Once &&
        (Lifetime == GrantLifetime.Permanent || SessionId != Guid.Empty) &&
        !Constraints.IsDefault && Constraints.Length <= 32 &&
        Constraints.All(c => c is not null && c.IsValid()) &&
        (RateLimit is null || RateLimit.IsValid()) &&
        // Deny is unconditional for the matched tuple; no consumable or conditional denies.
        (Decision != PermissionDecision.Deny ||
            (Lifetime == GrantLifetime.Permanent && Constraints.IsEmpty && RateLimit is null));
}

public sealed class PolicySnapshot
{
    public const int MaximumRules = 4096;
    public const int MaximumConstraintValues = 65_536;
    public const int MaximumPolicyTextCharacters = 2_097_152;
    private readonly FrozenDictionary<RuleKey, ImmutableArray<PermissionRule>> _index;
    public long Revision { get; }
    public ImmutableArray<PermissionRule> Rules { get; }

    public PolicySnapshot(long revision, IEnumerable<PermissionRule> rules)
    {
        ArgumentNullException.ThrowIfNull(rules);
        if (revision < 0) throw new ArgumentOutOfRangeException(nameof(revision));
        var entries = rules.Take(MaximumRules + 1).ToImmutableArray();
        if (entries.Length > MaximumRules || entries.Any(r => r is null || !r.IsValid()) ||
            entries.Select(r => r.Id).Distinct().Count() != entries.Length)
            throw new ArgumentException("Invalid policy rules.", nameof(rules));
        long characters = 0;
        int values = 0;
        foreach (var rule in entries)
        {
            characters += rule.SenderId.Length + rule.RecipientId.Length + rule.AuthenticatedKeyId.Length +
                rule.OperationId.Length + rule.Scope.Length;
            foreach (var constraint in rule.Constraints)
            {
                characters += constraint.Parameter.Length;
                values += constraint.Values.Length;
                foreach (var value in constraint.Values) characters += value.Length;
                if (values > MaximumConstraintValues || characters > MaximumPolicyTextCharacters)
                    throw new ArgumentException("Policy text or value budget exceeded.", nameof(rules));
            }
            if (characters > MaximumPolicyTextCharacters)
                throw new ArgumentException("Policy text budget exceeded.", nameof(rules));
        }
        Revision = revision;
        Rules = entries;
        _index = entries.GroupBy(RuleKey.FromRule).ToFrozenDictionary(g => g.Key, g => g.ToImmutableArray());
    }

    internal ImmutableArray<PermissionRule> Candidates(PermissionRequest request) =>
        _index.TryGetValue(RuleKey.FromRequest(request), out var rules) ? rules : [];

    private readonly record struct RuleKey(string Sender, Guid Installation, string Key, string Recipient,
        string Operation, int Version, PermissionOperationKind Kind, string Scope)
    {
        internal static RuleKey FromRule(PermissionRule r) => new(r.SenderId, r.InstallationId,
            r.AuthenticatedKeyId, r.RecipientId, r.OperationId, r.ContractVersion, r.Kind, r.Scope);
        internal static RuleKey FromRequest(PermissionRequest r) => new(r.SenderId, r.InstallationId,
            r.AuthenticatedKeyId, r.RecipientId, r.OperationId, r.ContractVersion, r.Kind, r.Scope);
    }
}

/// <summary>Return the validated, currently active immutable snapshot, or null when unavailable.
/// Revisions must strictly increase on replacement and must never be reused.</summary>
public interface IPermissionPolicyStore
{
    PolicySnapshot? Read();
}

/// <summary>Local administrative port. Never expose as an unrestricted remote endpoint.
/// Durable implementations must atomically persist and activate a validated replacement,
/// reject stale revisions, and make Read return null if the active policy cannot be trusted.
/// Initial provisioning must be explicit; unreadable data is not an empty policy.</summary>
public interface IPermissionPolicyEditor : IPermissionPolicyStore
{
    bool TryReplace(long expectedRevision, PolicySnapshot replacement);
}

/// <summary>Contract for a host-provided durable store. The host owns OS permissions,
/// atomic recovery, rollback protection and migration. No key material belongs here.</summary>
public interface IDurablePermissionPolicyStore : IPermissionPolicyEditor
{
}

public sealed class InMemoryPermissionPolicyStore : IPermissionPolicyEditor
{
    private PolicySnapshot _snapshot;

    public InMemoryPermissionPolicyStore(PolicySnapshot? initial = null) =>
        _snapshot = initial ?? new PolicySnapshot(0, []);

    public PolicySnapshot Read() => Volatile.Read(ref _snapshot);

    /// <summary>Optimistic update. Rejected edits never change active policy.</summary>
    public bool TryReplace(long expectedRevision, PolicySnapshot replacement)
    {
        ArgumentNullException.ThrowIfNull(replacement);
        var current = Read();
        return current.Revision == expectedRevision &&
            replacement.Revision > current.Revision &&
            ReferenceEquals(Interlocked.CompareExchange(ref _snapshot, replacement, current), current);
    }
}

internal static class PolicyInput
{
    internal static bool IsIdentifier(string? value, int maximum)
    {
        if (string.IsNullOrEmpty(value) || value.Length > maximum) return false;
        bool start = true;
        foreach (char c in value)
        {
            if (c == '.')
            {
                if (start) return false;
                start = true;
            }
            else if (c is >= 'a' and <= 'z' or >= '0' and <= '9')
                start = false;
            else return false;
        }
        return !start;
    }

    // Opaque bounded key ID; production adapter must enforce canonical SHA-256 SPKI binding.
    internal static bool IsKeyId(string? value) =>
        !string.IsNullOrEmpty(value) && value.Length <= 128 &&
        value.All(c => c is >= 'a' and <= 'z' or >= 'A' and <= 'Z' or >= '0' and <= '9' or '-' or '_');

    internal static bool IsParameterName(string? value) =>
        !string.IsNullOrEmpty(value) && value.Length <= 128 &&
        value.All(c => c is >= 'a' and <= 'z' or >= 'A' and <= 'Z' or >= '0' and <= '9' or '_' or '-' or '.');

    internal static bool IsScope(string? value) =>
        value is not null && value.Length <= 256 && !value.Any(char.IsControl) && IsWellFormedText(value);

    internal static bool IsWellFormedText(string value)
    {
        for (int i = 0; i < value.Length; i++)
        {
            if (char.IsHighSurrogate(value[i]))
            {
                if (++i >= value.Length || !char.IsLowSurrogate(value[i])) return false;
            }
            else if (char.IsLowSurrogate(value[i])) return false;
        }
        return true;
    }

    internal static bool IsKind(PermissionOperationKind kind) =>
        kind is PermissionOperationKind.Command or PermissionOperationKind.Query or
            PermissionOperationKind.Event or PermissionOperationKind.Stream;

    internal static bool IsRequestValid(PermissionRequest? request) =>
        request is not null && IsIdentifier(request.SenderId, 128) &&
        IsIdentifier(request.RecipientId, 128) && IsKeyId(request.AuthenticatedKeyId) &&
        IsIdentifier(request.OperationId, 160) && request.ContractVersion > 0 &&
        request.InstallationId != Guid.Empty && request.SessionId != Guid.Empty &&
        request.RequestId != Guid.Empty && IsKind(request.Kind) && IsScope(request.Scope) &&
        request.Parameters is not null && request.Parameters.Count <= 64 &&
        (ReferenceEquals(request.Parameters.KeyComparer, StringComparer.Ordinal) ||
            ReferenceEquals(request.Parameters.KeyComparer, EqualityComparer<string>.Default)) &&
        request.Parameters.All(p => IsParameterName(p.Key) &&
            p.Value.ValueKind != System.Text.Json.JsonValueKind.Undefined);
}
