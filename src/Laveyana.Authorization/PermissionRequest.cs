using System.Collections.Immutable;
using System.Text.Json;

namespace Laveyana.Authorization;

/// <summary>Metadata, not proof of identity. Never deserialize this directly from a peer into a trusted dispatch context.</summary>
public sealed record PermissionRequest(
    string SenderId,
    string RecipientId,
    string AuthenticatedKeyId,
    string OperationId,
    int ContractVersion)
{
    public Guid InstallationId { get; init; }
    public Guid SessionId { get; init; }
    public Guid RequestId { get; init; }
    public PermissionOperationKind Kind { get; init; }
    public string Scope { get; init; } = "";
    public ImmutableDictionary<string, JsonElement> Parameters { get; init; }
        = ImmutableDictionary<string, JsonElement>.Empty;
}

public enum PermissionDecision { Deny = 0, Allow = 1, RequireConfirmation = 2 }

/// <summary>Authorization-local adapter values; map Contracts kinds by name, not numeric cast.</summary>
public enum PermissionOperationKind { Unknown = 0, Command, Query, Event, Stream }

/// <summary>
/// Host-owned adapter. Must independently verify live authenticated session, sender/installation/key,
/// local recipient, registered operation/version/kind, scope and schema-normalized parameters.
/// A session ID is not a bearer credential. Bind to the actual connection context, not peer claims.
/// Must reject revoked sessions and return false on unavailable dependencies.
/// The library does not authenticate a caller merely because it supplied a DTO.
/// </summary>
public interface ITrustedRequestValidator
{
    bool IsTrusted(PermissionRequest request);
}
