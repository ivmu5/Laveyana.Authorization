namespace Laveyana.Authorization;

/// <summary>Input from a trusted authentication/dispatch boundary, not from an unverified remote payload.</summary>
public sealed record PermissionRequest(
    string SenderId,
    string RecipientId,
    string AuthenticatedKeyId,
    string OperationId,
    int ContractVersion);

public enum PermissionDecision { Deny = 0, Allow = 1, RequireConfirmation = 2 }
