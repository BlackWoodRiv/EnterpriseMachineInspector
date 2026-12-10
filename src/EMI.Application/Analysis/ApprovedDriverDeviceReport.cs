using System.Globalization;
using EMI.Domain;

namespace EMI.Application.Analysis;

public enum SuppliedDeviceClass { StorageController, Display, Network, Input, System, Other }
public enum SuppliedDeviceEvidenceCoverage { Observed, AccessDenied, Unavailable }
public readonly record struct DriverDevicePair(Guid Device, Guid Driver);
public readonly record struct SuppliedDeviceClassSample(Guid Scope, Guid Snapshot, Guid Device, DateTimeOffset ObservedAt,
    SuppliedDeviceEvidenceCoverage Coverage, SuppliedDeviceClass? Class = null);
public readonly record struct SuppliedDeviceDriverSample(Guid Scope, Guid Snapshot, DriverDevicePair Pair, DateTimeOffset ObservedAt,
    SuppliedDeviceEvidenceCoverage Coverage, bool? Linked = null);

/// <summary>Projects already-supplied normalized device classes and driver associations. No PnP queries.</summary>
public static class ApprovedDriverDeviceReport
{
    internal const int MaximumPairs = 64, MaximumRows = 256;
    private const string ScopeText = "Supplied approved device and driver evidence only. No native PnP query, installation, or device path output.";
    private const string ClassSource = "Approved supplied PnP device class observation";
    private const string LinkSource = "Independent approved supplied PnP-driver association observation";

    public static Collection Project(Guid scope, Guid snapshot, DateTimeOffset asOf,
        IReadOnlyList<DriverDevicePair> approvedPairs, IReadOnlyList<SuppliedDeviceClassSample> classes,
        IReadOnlyList<SuppliedDeviceDriverSample> links, DateTimeOffset? notBefore = null)
    {
        ArgumentNullException.ThrowIfNull(approvedPairs);
        ArgumentNullException.ThrowIfNull(classes);
        ArgumentNullException.ThrowIfNull(links);
        if (scope == Guid.Empty || snapshot == Guid.Empty || asOf == default || notBefore > asOf ||
            approvedPairs.Count is 0 or > MaximumPairs ||
            approvedPairs.Any(pair => pair.Device == Guid.Empty || pair.Driver == Guid.Empty) ||
            approvedPairs.Distinct().Count() != approvedPairs.Count)
            return new(RunStatus.Partial, ScopeText, [], "DeviceDriverScopeOrLimit");

        DateTimeOffset reportAt = asOf.ToUniversalTime();
        var rows = new List<Observation>();
        var byDevice = classes.Count > MaximumRows ? null : classes.Where(item => item.Scope == scope && item.Snapshot == snapshot).ToLookup(item => item.Device);
        var byPair = links.Count > MaximumRows ? null : links.Where(item => item.Scope == scope && item.Snapshot == snapshot).ToLookup(item => item.Pair);
        bool complete = true;

        for (int i = 0; i < approvedPairs.Count; i++)
        {
            var key = approvedPairs[i];
            string entity = "drivers.approvedDevice:" + (i + 1).ToString(CultureInfo.InvariantCulture);
            var classSelection = Select(byDevice?[key.Device], item => item.ObservedAt, item => item.Coverage,
                item => item.Class, Enum.IsDefined);
            var linkSelection = Select(byPair?[key], item => item.ObservedAt, item => item.Coverage,
                item => item.Linked, _ => true);
            var listed = classSelection.Row;
            var linked = linkSelection.Row;
            string classStatus = byDevice is null ? "SourceLimitExceeded" : classSelection.Status;
            string linkStatus = byPair is null ? "SourceLimitExceeded" : linkSelection.Status;
            var classAt = listed.ObservedAt == default ? reportAt : listed.ObservedAt.ToUniversalTime();
            var linkAt = linked.ObservedAt == default ? reportAt : linked.ObservedAt.ToUniversalTime();
            Add(entity, "deviceClassCoverage", classStatus, ClassSource, classAt, "Observed");
            Add(entity, "driverLinkCoverage", linkStatus, LinkSource, linkAt, "Observed");

            if (classStatus == "Observed")
                Add(entity, "deviceClass", listed.Class!.Value.ToString(), ClassSource, classAt, "Observed");
            if (linkStatus == "Observed")
                Add(entity, "observedAssociation", linked.Linked!.Value, LinkSource, linkAt, "Observed");

            string comparison = classStatus != "Observed" || linkStatus != "Observed" ? "MissingComparableEvidence" :
                (classAt - linkAt).Duration() > TimeSpan.FromMinutes(10) ? "OutsideComparisonWindow" :
                linked.Linked == true ? "ReportedLinked" : "ReportedNoAssociationForPair";
            Add(entity, "comparisonStatus", comparison, "Approved supplied association comparison", reportAt, "Inferred");
            complete &= comparison is "ReportedLinked" or "ReportedNoAssociationForPair";
        }
        return new(complete ? RunStatus.Success : RunStatus.Partial, ScopeText, rows.AsReadOnly(),
            byDevice is null || byPair is null ? "DeviceDriverSourceLimit" : null);

        (T Row, string Status) Select<T, TValue>(IEnumerable<T>? candidates, Func<T, DateTimeOffset> at,
            Func<T, SuppliedDeviceEvidenceCoverage> coverage, Func<T, TValue?> getValue, Func<TValue, bool> valid)
            where T : struct where TValue : struct
        {
            if (candidates is null)
                return (default, "NotCollected");

            var accepted = new List<T>();
            bool invalid = false;
            foreach (var candidate in candidates)
            {
                if (at(candidate) == default || at(candidate) > asOf || at(candidate) < notBefore)
                {
                    invalid = true;
                    continue;
                }

                var value = getValue(candidate);
                if (!Enum.IsDefined(coverage(candidate)) ||
                    (coverage(candidate) == SuppliedDeviceEvidenceCoverage.Observed) != value.HasValue ||
                    (value is { } actual && !valid(actual)))
                {
                    invalid = true;
                    continue;
                }
                accepted.Add(candidate);
            }

            if (accepted.Count == 0)
                return (default, invalid ? "InvalidEvidence" : "NotCollected");
            var first = accepted[0];
            if (accepted.Any(item => coverage(item) != coverage(first) ||
                !EqualityComparer<TValue?>.Default.Equals(getValue(item), getValue(first))))
                return (default, "Ambiguous");

            // Equivalent repeats do not conflict. Use the most recent accepted observation for comparison.
            T selected = accepted.MaxBy(at);
            return (selected, coverage(selected).ToString());
        }

        void Add(string group, string field, object value, string source, DateTimeOffset at, string evidence) =>
            rows.Add(new(group, field, value, source, at, ValueStatus: "Present",
                EvidenceType: evidence, Classification: DataClassification.Restricted));
    }
}
