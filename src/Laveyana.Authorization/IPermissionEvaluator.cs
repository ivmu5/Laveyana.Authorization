namespace Laveyana.Authorization;

public interface IPermissionEvaluator
{
    ValueTask<PermissionDecision> EvaluateAsync(PermissionRequest request, CancellationToken cancellationToken = default);
}

/// <summary>Explicit safe default until an actual policy provider is configured.</summary>
public sealed class DenyAllPermissionEvaluator : IPermissionEvaluator
{
    public ValueTask<PermissionDecision> EvaluateAsync(PermissionRequest request, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        cancellationToken.ThrowIfCancellationRequested();
        return ValueTask.FromResult(PermissionDecision.Deny);
    }
}
