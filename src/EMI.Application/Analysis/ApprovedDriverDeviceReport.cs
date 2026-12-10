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
            var classOptions = byDevice?[key.Device].Distinct().Take(2).ToArray() ?? [];
            var linkOptions = byPair?[key].Distinct().Take(2).ToArray() ?? [];
            var listed = classOptions.Length == 1 ? classOptions[0] : default;
            var linked = linkOptions.Length == 1 ? linkOptions[0] : default;
            string classStatus = byDevice is null ? "SourceLimitExceeded" : Status(classOptions.Length, listed.ObservedAt, listed.Coverage, listed.Class.HasValue,
                !listed.Class.HasValue || Enum.IsDefined(listed.Class.Value));
            string linkStatus = byPair is null ? "SourceLimitExceeded" : Status(linkOptions.Length, linked.ObservedAt, linked.Coverage, linked.Linked.HasValue, true);
            var classAt = classOptions.Length == 1 && classStatus != "InvalidEvidence"
                ? listed.ObservedAt.ToUniversalTime() : reportAt;
            var linkAt = linkOptions.Length == 1 && linkStatus != "InvalidEvidence"
                ? linked.ObservedAt.ToUniversalTime() : reportAt;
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

        string Status(int count, DateTimeOffset at, SuppliedDeviceEvidenceCoverage coverage, bool hasValue, bool valid) => count switch
        {
            0 => "NotCollected",
            2 => "Ambiguous",
            _ when at == default || at > asOf || at < notBefore || !Enum.IsDefined(coverage) ||
                ((coverage == SuppliedDeviceEvidenceCoverage.Observed) != hasValue) || !valid => "InvalidEvidence",
            _ => coverage.ToString()
        };

        void Add(string group, string field, object value, string source, DateTimeOffset at, string evidence) =>
            rows.Add(new(group, field, value, source, at, ValueStatus: "Present",
                EvidenceType: evidence, Classification: DataClassification.Restricted));
    }
}
