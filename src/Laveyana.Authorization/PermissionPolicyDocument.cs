using System.Collections.Immutable;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Laveyana.Authorization;

/// <summary>Versioned, bounded, strictly validated policy serialization. Does not authenticate bytes,
/// persist files, prevent rollback or establish OS access rights.</summary>
public static class PermissionPolicyDocument
{
    public const int FormatVersion = 1;
    public const int MaximumBytes = 4 * 1024 * 1024;

    private static readonly JsonSerializerOptions Options = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        MaxDepth = 16
    };

    private sealed record Document(int FormatVersion, long Revision, ImmutableArray<PermissionRule> Rules);

    public static bool TryEncode(PolicySnapshot? snapshot, out byte[]? bytes)
    {
        bytes = null;
        if (snapshot is null) return false;
        try
        {
            // Conservative preflight prevents large serialization allocations; escaping may take six bytes per UTF-16 code unit.
            long bound = 256;
            foreach (var r in snapshot.Rules)
            {
                bound += 2048 + 6L * (r.SenderId.Length + r.RecipientId.Length + r.AuthenticatedKeyId.Length +
                    r.OperationId.Length + r.Scope.Length);
                foreach (var c in r.Constraints)
                {
                    bound += 512 + 6L * c.Parameter.Length;
                    foreach (var v in c.Values) bound += 8 + 6L * v.Length;
                    if (bound > MaximumBytes) return false;
                }
                if (bound > MaximumBytes) return false;
            }
            var encoded = JsonSerializer.SerializeToUtf8Bytes(new Document(FormatVersion, snapshot.Revision, snapshot.Rules), Options);
            if (encoded.Length > MaximumBytes) return false;
            bytes = encoded;
            return true;
        }
        catch (Exception ex) when (ex is JsonException or ArgumentException or InvalidOperationException or NotSupportedException)
        { return false; }
    }

    public static bool TryDecode(ReadOnlyMemory<byte> bytes, out PolicySnapshot? snapshot)
    {
        snapshot = null;
        if (bytes.IsEmpty || bytes.Length > MaximumBytes) return false;
        try
        {
            using var json = JsonDocument.Parse(bytes, new JsonDocumentOptions { MaxDepth = 16 });
            var root = json.RootElement;
            if (!ExactFields(root, "formatVersion", "revision", "rules") ||
                root.GetProperty("formatVersion").GetInt32() != FormatVersion) return false;
            var rules = root.GetProperty("rules");
            if (rules.ValueKind != JsonValueKind.Array || rules.GetArrayLength() > PolicySnapshot.MaximumRules) return false;
            foreach (var rule in rules.EnumerateArray())
            {
                if (!ExactFields(rule, "id", "senderId", "installationId", "authenticatedKeyId", "recipientId",
                    "operationId", "contractVersion", "kind", "scope", "decision", "lifetime", "sessionId",
                    "expiresAt", "constraints", "rateLimit")) return false;
                var constraints = rule.GetProperty("constraints");
                if (constraints.ValueKind != JsonValueKind.Array || constraints.GetArrayLength() > 32) return false;
                foreach (var constraint in constraints.EnumerateArray())
                {
                    if (!ExactFields(constraint, "parameter", "kind", "minimum", "maximum", "limit", "values")) return false;
                    var values = constraint.GetProperty("values");
                    if (values.ValueKind != JsonValueKind.Array || values.GetArrayLength() > 128 ||
                        values.EnumerateArray().Any(v => v.ValueKind != JsonValueKind.String)) return false;
                }
                var rate = rule.GetProperty("rateLimit");
                if (rate.ValueKind != JsonValueKind.Null && !ExactFields(rate, "maximumCalls", "window")) return false;
            }
            var decoded = root.Deserialize<Document>(Options);
            if (decoded is null || decoded.Rules.IsDefault) return false;
            snapshot = new PolicySnapshot(decoded.Revision, decoded.Rules);
            return true;
        }
        catch (Exception ex) when (ex is JsonException or ArgumentException or InvalidOperationException or FormatException
            or OverflowException or NotSupportedException)
        { return false; }
    }

    private static bool ExactFields(JsonElement element, params string[] required)
    {
        if (element.ValueKind != JsonValueKind.Object) return false;
        var names = new HashSet<string>(required, StringComparer.Ordinal);
        foreach (var property in element.EnumerateObject())
            if (!names.Remove(property.Name)) return false;
        return names.Count == 0;
    }
}
