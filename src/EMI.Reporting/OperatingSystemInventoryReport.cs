using EMI.Domain;

namespace EMI.Reporting;

public enum OsInventorySource { OptionalFeatures, ServerRoles, Runtime, Sdk, RegionalSettings, SystemSettings }
public enum OsInventoryCoverage { Complete, Partial, Denied, Unsupported, NotCollected }

/// <summary>Normalized scoped counts from a single OS inventory snapshot. No source strings or item values.</summary>
public sealed record OsInventorySample(OsInventorySource Source, OsInventoryCoverage Coverage,
    int? ObservedCount, DateTimeOffset ObservedAt);

/// <summary>Builds a read-only OS inventory summary from explicitly selected, bounded evidence.</summary>
public static class OperatingSystemInventoryReport
{
    private static readonly OsInventorySource[] Sources = Enum.GetValues<OsInventorySource>();
    private const int MaximumObservedItems = 8192;

    public static Collection Project(IReadOnlyCollection<OsInventorySample> samples,
        IReadOnlyCollection<OsInventorySource> selectedSources, DateTimeOffset projectedAt)
    {
        ArgumentNullException.ThrowIfNull(samples);
        ArgumentNullException.ThrowIfNull(selectedSources);
        if (samples.Count > Sources.Length * 2)
            throw new ArgumentOutOfRangeException(nameof(samples));
        if (selectedSources.Count > Sources.Length || selectedSources.Any(source => !Enum.IsDefined(source))
            || selectedSources.Distinct().Count() != selectedSources.Count)
            throw new ArgumentException("Expected unique supported OS inventory sources.", nameof(selectedSources));
        if (selectedSources.Count == 0)
            return new(RunStatus.Skipped, "No OS inventory sources selected.", []);

        var at = projectedAt.ToUniversalTime();
        var rows = new List<Observation>();
        bool complete = true;
        foreach (var source in selectedSources.Order())
        {
            var candidates = samples.Where(sample => sample is not null && sample.Source == source).Take(2).ToArray();
            OsInventorySample? sample = candidates.Length == 1 ? candidates[0] : null;
            bool valid = sample is not null && IsValid(sample, at);
            string state = candidates.Length switch
            {
                0 => "NotCollected",
                1 when valid => sample!.Coverage.ToString(),
                1 => "Invalid",
                _ => "Ambiguous"
            };
            complete &= state == nameof(OsInventoryCoverage.Complete);
            int? count = valid ? sample!.ObservedCount : null;
            var evidenceAt = valid ? sample!.ObservedAt.ToUniversalTime() : at;
            string entity = $"os.inventory.{source}";
            const string provenance = "Scoped OS inventory snapshot";
            rows.Add(new(entity, "sourceCoverage", state, provenance, evidenceAt,
                EvidenceType: "Inferred", Classification: DataClassification.Restricted));
            rows.Add(new(entity, "observedCount", count, provenance, evidenceAt, "count",
                ValueStatus: count.HasValue ? "Present" : "Unresolved", EvidenceType: "Inferred",
                Classification: DataClassification.Restricted));
        }

        return new(complete ? RunStatus.Success : RunStatus.Partial,
            "Counts describe only selected inventory sources in the supplied snapshot.", rows.AsReadOnly());
    }

    private static bool IsValid(OsInventorySample sample, DateTimeOffset at) =>
        sample.ObservedAt != default && sample.ObservedAt <= at && (sample.Coverage switch
        {
            OsInventoryCoverage.Complete => sample.ObservedCount is >= 0 and <= MaximumObservedItems,
            OsInventoryCoverage.Partial => sample.ObservedCount is null or (>= 1 and <= MaximumObservedItems),
            OsInventoryCoverage.Denied or OsInventoryCoverage.Unsupported or OsInventoryCoverage.NotCollected
                => sample.ObservedCount is null,
            _ => false
        });
}
