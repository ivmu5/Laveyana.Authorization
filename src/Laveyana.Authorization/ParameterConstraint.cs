using System.Collections.Immutable;
using System.Text.Json;

namespace Laveyana.Authorization;

public enum ParameterConstraintKind { Unknown = 0, NumberRange, StringEnum, MaximumStringLength, MaximumArrayCount, MaximumObjectCount }

/// <summary>Closed constraint set; unknown or malformed constraints are invalid. No executable expressions.</summary>
public sealed record ParameterConstraint(string Parameter, ParameterConstraintKind Kind)
{
    public double Minimum { get; init; }
    public double Maximum { get; init; }
    public int Limit { get; init; }
    public ImmutableArray<string> Values { get; init; } = [];

    internal bool IsValid() =>
        PolicyInput.IsParameterName(Parameter) && !Values.IsDefault &&
        Values.Length <= 128 && Values.All(v => v is not null && v.Length <= 1024 && PolicyInput.IsWellFormedText(v)) &&
        double.IsFinite(Minimum) && double.IsFinite(Maximum) &&
        (Kind switch
        {
            ParameterConstraintKind.NumberRange => double.IsFinite(Minimum) &&
                double.IsFinite(Maximum) && Minimum <= Maximum,
            ParameterConstraintKind.StringEnum => Values.Length is > 0 and <= 128 &&
                Values.All(v => v is not null && v.Length <= 1024 && PolicyInput.IsWellFormedText(v)),
            ParameterConstraintKind.MaximumStringLength or ParameterConstraintKind.MaximumArrayCount
                or ParameterConstraintKind.MaximumObjectCount => Limit is >= 0 and <= 1_000_000,
            _ => false
        });

    internal bool Allows(ImmutableDictionary<string, JsonElement> parameters)
    {
        if (!parameters.TryGetValue(Parameter, out var value)) return false;
        return Kind switch
        {
            ParameterConstraintKind.NumberRange => value.ValueKind == JsonValueKind.Number &&
                value.TryGetDouble(out double number) && double.IsFinite(number) &&
                number >= Minimum && number <= Maximum,
            ParameterConstraintKind.StringEnum => value.ValueKind == JsonValueKind.String &&
                Values.Contains(value.GetString()!, StringComparer.Ordinal),
            ParameterConstraintKind.MaximumStringLength => value.ValueKind == JsonValueKind.String &&
                value.GetString()!.Length <= Limit,
            ParameterConstraintKind.MaximumArrayCount => value.ValueKind == JsonValueKind.Array &&
                value.GetArrayLength() <= Limit,
            ParameterConstraintKind.MaximumObjectCount => value.ValueKind == JsonValueKind.Object &&
                value.EnumerateObject().Take(Limit + 1).Count() <= Limit,
            _ => false
        };
    }
}

/// <summary>Maximum accepted operations in a rolling monotonic window per rule.</summary>
public sealed record PermissionRateLimit(int MaximumCalls, TimeSpan Window)
{
    internal bool IsValid() => MaximumCalls is > 0 and <= 1024 &&
        Window >= TimeSpan.FromMilliseconds(1) && Window <= TimeSpan.FromHours(24);
}
