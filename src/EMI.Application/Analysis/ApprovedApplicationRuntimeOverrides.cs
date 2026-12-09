using System.Text.Json;
using EMI.Domain;

namespace EMI.Application.Analysis;

public sealed record SuppliedApplicationRuntimeConfig(Guid Scope, Guid Application, DateTimeOffset ObservedAt, ReadOnlyMemory<byte> Json);

/// <summary>Reports only allowlisted declarations from supplied runtimeconfig JSON; never opens a file or loads a runtime.</summary>
public static class ApprovedApplicationRuntimeOverrides
{
    public const int MaximumConfigBytes = 16 * 1024;
    private const int MaximumFrameworks = 8;
    private const string Coverage = "Approved supplied .NET runtime declarations only. No arbitrary configuration, environment, process memory, installed-runtime, or effective host decision is reported.";

    public static Collection Project(Guid approvedScope, Guid app, SuppliedApplicationRuntimeConfig supplied)
    {
        ArgumentNullException.ThrowIfNull(supplied);
        if (approvedScope == Guid.Empty || app == Guid.Empty || supplied.Scope != approvedScope ||
            supplied.Application != app || supplied.ObservedAt == default)
            return Reject("RuntimeConfigScopeNotApproved");
        if (supplied.Json.Length > MaximumConfigBytes) return Reject("RuntimeConfigLimitExceeded");
        if (supplied.Json.IsEmpty) return Reject("RuntimeConfigNotCollected");
        try
        {
            using var parsed = JsonDocument.Parse(supplied.Json.ToArray(), new JsonDocumentOptions { MaxDepth = 8 });
            if (parsed.RootElement.ValueKind != JsonValueKind.Object ||
                !Single(parsed.RootElement, "runtimeOptions", out var options) || options.ValueKind != JsonValueKind.Object ||
                !Single(options, "rollForward", out var roll) || !Single(options, "applyPatches", out var patches) ||
                !Single(options, "framework", out var one) || !Single(options, "frameworks", out var many) ||
                (one.ValueKind != JsonValueKind.Undefined && many.ValueKind != JsonValueKind.Undefined) ||
                many.ValueKind is not (JsonValueKind.Undefined or JsonValueKind.Array) ||
                (many.ValueKind == JsonValueKind.Array && many.GetArrayLength() > MaximumFrameworks))
                return Reject("RuntimeConfigAmbiguousOrUnsupported");

            var at = supplied.ObservedAt.ToUniversalTime();
            const string entity = "runtime.applicationOverrides";
            var rows = new List<Observation>();
            string? mode = roll.ValueKind == JsonValueKind.String ? roll.GetString() : null;
            mode = mode is "Disable" or "LatestPatch" or "Minor" or "LatestMinor" or "Major" or "LatestMajor" ? mode : null;
            bool? applyPatches = patches.ValueKind switch { JsonValueKind.True => true, JsonValueKind.False => false, _ => null };
            Add(entity, "declaredRollForward", mode, roll.ValueKind == JsonValueKind.Undefined);
            Add(entity, "declaredApplyPatches", applyPatches, patches.ValueKind == JsonValueKind.Undefined);
            IEnumerable<JsonElement> items = one.ValueKind != JsonValueKind.Undefined ? [one] :
                many.ValueKind == JsonValueKind.Array ? many.EnumerateArray().ToArray() : [];
            var components = new Dictionary<string, string>(StringComparer.Ordinal);
            var conflicts = new HashSet<string>(StringComparer.Ordinal);
            int unsupported = 0;
            foreach (var item in items)
            {
                if (item.ValueKind != JsonValueKind.Object || !Single(item, "name", out var name) ||
                    !Single(item, "version", out var version) || name.ValueKind != JsonValueKind.String ||
                    version.ValueKind != JsonValueKind.String || Framework(name.GetString()) is not string family ||
                    !NumericVersion(version.GetString()))
                {
                    unsupported++;
                    continue;
                }
                string label = version.GetString()!;
                if (components.TryGetValue(family, out string? previous) && previous != label)
                    conflicts.Add(family);
                else components.TryAdd(family, label);
            }
            foreach (var row in components.OrderBy(record => record.Key, StringComparer.Ordinal))
                Add(entity + "." + row.Key, "declaredFrameworkVersion", conflicts.Contains(row.Key) ? null : row.Value);
            Add(entity, "unsupportedFrameworkDeclarationCount", unsupported);
            Add(entity, "conflictingFrameworkDeclarationCount", conflicts.Count);
            bool complete = (roll.ValueKind == JsonValueKind.Undefined || mode is not null) &&
                (patches.ValueKind == JsonValueKind.Undefined || applyPatches.HasValue) &&
                unsupported == 0 && conflicts.Count == 0 && (mode is not null || applyPatches.HasValue || components.Count != 0);
            return new(complete ? RunStatus.Success : RunStatus.Partial, Coverage, rows.AsReadOnly());

            void Add(string group, string field, object? value, bool missing = false) =>
                rows.Add(new(group, field, value, "Approved supplied .NET runtimeconfig.json declaration", at,
                    ValueStatus: value is not null ? "Present" : missing ? "NotCollected" : "Unresolved",
                    EvidenceType: "Configured", Classification: DataClassification.Restricted));
        }
        catch (JsonException)
        {
            return Reject("RuntimeConfigMalformed");
        }
    }

    private static Collection Reject(string code) => new(RunStatus.Partial, Coverage, [], code);
    private static bool Single(JsonElement container, string name, out JsonElement value)
    {
        value = default;
        foreach (var property in container.EnumerateObject())
        {
            if (!property.NameEquals(name)) continue;
            if (value.ValueKind != JsonValueKind.Undefined) return false;
            value = property.Value;
        }
        return true;
    }

    private static string? Framework(string? label) => label switch
    {
        "Microsoft.NETCore.App" => "NETCore",
        "Microsoft.AspNetCore.App" => "AspNetCore",
        "Microsoft.WindowsDesktop.App" => "WindowsDesktop",
        _ => null
    };

    private static bool NumericVersion(string? value) =>
        value is { Length: > 0 and <= 24 } && value.Count(c => c == '.') == 2 &&
        value.All(c => char.IsAsciiDigit(c) || c == '.') && Version.TryParse(value, out _);
}
