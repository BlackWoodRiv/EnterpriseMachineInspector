using System.Text.Json;
using System.Text.RegularExpressions;
using EMI.Domain;

namespace EMI.Reporting;

/// <summary>Compares installer-declared SDK registration identity, not SDKs present on disk.</summary>
internal static class SnapshotSdkRegistrationDeltas
{
    private const int MaximumRegistrationsPerArchitecture = 256;
    private static readonly string[] Architectures = ["x86", "x64", "arm64"];
    private static readonly Regex VersionName = new(
        @"\A[0-9]+\.[0-9]+\.[0-9]+(?:-[A-Za-z0-9]+(?:[.-][A-Za-z0-9]+)*)?\z",
        RegexOptions.CultureInvariant | RegexOptions.NonBacktracking);

    internal static IReadOnlyList<SnapshotFieldDelta> CompareCompatible(ScanReport baseline, ScanReport current)
    {
        var before = baseline.Runs.SingleOrDefault(run => run.Collector.Id == "31");
        var after = current.Runs.SingleOrDefault(run => run.Collector.Id == "31");
        if (before is null || after is null)
            return [];

        var deltas = new List<SnapshotFieldDelta>();
        foreach (var architecture in Architectures)
        {
            string scope = "registeredSdk:" + architecture;
            string source = $@"Registry:HKLM\SOFTWARE\dotnet\Setup\InstalledVersions\{architecture}\sdk (32-bit view)";
            var left = Read(before.Result, scope, source);
            var right = Read(after.Result, scope, source);
            bool sameProvider = !string.IsNullOrWhiteSpace(before.Collector.Version) &&
                before.Collector.Version == after.Collector.Version;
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
                deltas.Add(new(new("31", scope + "/" + identity, "registeredSdkVersion"), outcome));
            }
        }
        return deltas.AsReadOnly();
    }

    private static RegistrationEvidence Read(Collection result, string scope, string source)
    {
        var prefix = scope + "/";
        var versionRows = result.Observations.Where(row => row.Field == "registeredSdkVersion" &&
            row.Entity.StartsWith(prefix, StringComparison.Ordinal)).Take(MaximumRegistrationsPerArchitecture + 1).ToArray();
        var labels = new Dictionary<string, int>(StringComparer.Ordinal);
        bool hasInvalid = versionRows.Length > MaximumRegistrationsPerArchitecture;
        foreach (var row in versionRows.Take(MaximumRegistrationsPerArchitecture))
        {
            string label = row.Entity[prefix.Length..];
            if (Common(row, source, null) && label is { Length: > 0 and <= 128 } && VersionName.IsMatch(label) &&
                string.Equals(StringValue(row.Value), label, StringComparison.Ordinal))
            {
                string key = label.ToLowerInvariant();
                labels[key] = labels.GetValueOrDefault(key) + 1;
            }
            else
                hasInvalid = true;
        }

        var scopeRows = result.Observations.Where(row => row.Entity == scope).ToArray();
        var coverage = scopeRows.Where(row => row.Field == "sdkRegistrationCoverage").Take(2).ToArray();
        var counts = scopeRows.Where(row => row.Field == "sdkRegistrationCount").Take(2).ToArray();
        bool reported = result is { ErrorCode: null, Status: RunStatus.Success or RunStatus.Partial } &&
            coverage.Length == 1 && Common(coverage[0], source, null) &&
            StringValue(coverage[0].Value) is "Complete" or "Partial";
        bool usable = reported && !hasInvalid;
        bool complete = usable && StringValue(coverage[0].Value) == "Complete" && counts.Length == 1 &&
            Common(counts[0], source, "count") && CountValue(counts[0].Value) == versionRows.Length &&
            labels.Count == versionRows.Length;
        return new(labels, usable, complete);
    }

    private static bool Common(Observation row, string source, string? unit) =>
        row is { ValueStatus: "Present", EvidenceType: "Configured", Classification: DataClassification.Internal } &&
        row.Source == source && row.Unit == unit;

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
