using System.Text.Json;
using System.Text.RegularExpressions;
using EMI.Domain;

namespace EMI.Reporting;

/// <summary>Compares canonical SDK and shared-runtime registrations, not installations present on disk.</summary>
internal static class SnapshotSdkRegistrationDeltas
{
    private const int MaximumRegistrationsPerArchitecture = 256;
    private static readonly string[] Architectures = ["x86", "x64", "arm64"];
    private static readonly string[] Frameworks = ["Microsoft.NETCore.App", "Microsoft.AspNetCore.App", "Microsoft.WindowsDesktop.App"];
    private static readonly string[] RegistryViews = ["32-bit", "64-bit"];
    private static readonly Regex VersionName = new(
        @"\A[0-9]+\.[0-9]+\.[0-9]+(?:-[A-Za-z0-9]+(?:[.-][A-Za-z0-9]+)*)?\z",
        RegexOptions.CultureInvariant | RegexOptions.NonBacktracking);

    internal static IReadOnlyList<SnapshotFieldDelta> CompareCompatible(ScanReport baseline, ScanReport current)
    {
        var before = baseline.Runs.SingleOrDefault(run => run.Collector.Id == "31");
        var after = current.Runs.SingleOrDefault(run => run.Collector.Id == "31");
        if (before is null || after is null)
            return [];

        bool sameProvider = !string.IsNullOrWhiteSpace(before.Collector.Version) &&
            before.Collector.Version == after.Collector.Version;
        var deltas = new List<SnapshotFieldDelta>();
        foreach (var architecture in Architectures)
        {
            string root = $@"Registry:HKLM\SOFTWARE\dotnet\Setup\InstalledVersions\{architecture}";
            CompareScope(new("registeredSdk:" + architecture, root + @"\sdk (32-bit view)",
                "registeredSdkVersion", "sdkRegistrationCoverage", "sdkRegistrationCount", "Configured",
                MaximumRegistrationsPerArchitecture, Sdk: true));
            foreach (var framework in Frameworks)
            foreach (var view in RegistryViews)
                CompareScope(new($"sharedRuntime:{architecture}/{framework}/{view}",
                    $@"{root}\sharedfx\{framework} ({view} view)", "registeredVersion",
                    "runtimeRegistrationCoverage", "registrationCount", "Inferred", 128, Sdk: false));
        }
        return deltas.AsReadOnly();

        void CompareScope(RegistrationScope spec)
        {
            var left = Read(before.Result, spec);
            var right = Read(after.Result, spec);
            foreach (var identity in left.Labels.Keys.Union(right.Labels.Keys).Order(StringComparer.Ordinal))
            {
                bool had = left.Labels.TryGetValue(identity, out int seenBefore);
                bool has = right.Labels.TryGetValue(identity, out int seenAfter);
                var outcome = (seenBefore, seenAfter) switch
                {
                    (> 1, _) or (_, > 1) => SnapshotFieldChange.Ambiguous,
                    _ when !sameProvider => SnapshotFieldChange.Unknown,
                    _ when left.Usable && right.Usable && had && has => SnapshotFieldChange.Unchanged,
                    _ when left.Complete && right.Complete && had => SnapshotFieldChange.Removed,
                    _ when left.Complete && right.Complete && has => SnapshotFieldChange.Added,
                    _ => SnapshotFieldChange.Unknown
                };
                deltas.Add(new(new("31", spec.Entity + "/" + identity, spec.VersionField), outcome));
            }
        }
    }

    private static RegistrationEvidence Read(Collection result, RegistrationScope spec)
    {
        var prefix = spec.Entity + "/";
        var versionRows = result.Observations.Where(row => row.Field == spec.VersionField &&
            row.Entity.StartsWith(prefix, StringComparison.Ordinal)).Take(spec.Cap + 1).ToArray();
        var labels = new Dictionary<string, int>(StringComparer.Ordinal);
        bool hasInvalid = versionRows.Length > spec.Cap;
        foreach (var row in versionRows.Take(spec.Cap))
        {
            string label = row.Entity[prefix.Length..];
            if (Common(row, spec.Source, null) && label is { Length: > 0 and <= 128 } && VersionName.IsMatch(label) &&
                string.Equals(StringValue(row.Value), label, StringComparison.Ordinal))
            {
                string key = label.ToLowerInvariant();
                labels[key] = labels.GetValueOrDefault(key) + 1;
            }
            else
                hasInvalid = true;
        }

        var scopeRows = result.Observations.Where(row => row.Entity == spec.Entity).ToArray();
        var coverage = scopeRows.Where(row => row.Field == spec.CoverageField).Take(2).ToArray();
        var counts = scopeRows.Where(row => row.Field == spec.CountField).Take(2).ToArray();
        var status = coverage.Length == 1 && Common(coverage[0], spec.Source, null, spec.CoverageType)
            ? StringValue(coverage[0].Value) : null;
        bool readable = spec.Sdk ? status is "Complete" or "Partial"
            : status is "ReadableWithoutVersionLabels" or "ReadableWithVersionLabels";
        bool usable = result is { ErrorCode: null, Status: RunStatus.Success or RunStatus.Partial } &&
            readable && !hasInvalid;
        bool claimedComplete = spec.Sdk ? status == "Complete" : status switch
        {
            "ReadableWithoutVersionLabels" => versionRows.Length == 0,
            "ReadableWithVersionLabels" => versionRows.Length > 0,
            _ => false
        };
        bool complete = usable && claimedComplete && counts.Length == 1 &&
            Common(counts[0], spec.Source, "count") && CountValue(counts[0].Value) == versionRows.Length &&
            labels.Count == versionRows.Length;
        return new(labels, usable, complete);
    }

    private sealed record RegistrationScope(string Entity, string Source, string VersionField, string CoverageField,
        string CountField, string CoverageType, int Cap, bool Sdk);

    private static bool Common(Observation row, string source, string? unit, string type = "Configured") =>
        row is { ValueStatus: "Present", Classification: DataClassification.Internal } &&
        row.Source == source && row.Unit == unit && row.EvidenceType == type;

    private static string? StringValue(object? value) => value switch
    {
        string text => text,
        JsonElement element when element.ValueKind == JsonValueKind.String => element.GetString(),
        _ => null
    };

    private static int? CountValue(object? value) => value switch
    {
        int count => count,
        JsonElement element when element.ValueKind == JsonValueKind.Number && element.TryGetInt32(out int count) => count,
        _ => null
    };

    private sealed record RegistrationEvidence(Dictionary<string, int> Labels, bool Usable, bool Complete);
}
