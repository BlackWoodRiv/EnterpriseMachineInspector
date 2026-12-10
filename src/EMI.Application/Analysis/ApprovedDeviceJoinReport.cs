using EMI.Domain;

namespace EMI.Application.Analysis;

public enum DeviceJoinCoverage { Observed, AccessDenied, Unsupported, NotCollected }

/// <summary>One normalized join-state flag, not a domain, account, tenant, or device identifier.</summary>
public sealed record SuppliedDeviceJoinFlag(Guid Scope, Guid Snapshot, DateTimeOffset CapturedAt,
    DeviceJoinCoverage Coverage, bool? Joined = null);

/// <summary>Combines independently supplied domain and cloud device join states without querying either source.</summary>
public static class ApprovedDeviceJoinReport
{
    private static readonly TimeSpan MaximumComparisonSkew = TimeSpan.FromMinutes(10);

    public static Collection Project(Guid scope, Guid snapshot, DateTimeOffset from, DateTimeOffset asOf,
        SuppliedDeviceJoinFlag? domain, SuppliedDeviceJoinFlag? cloudDevice)
    {
        const string entity = "os.approvedDeviceJoin";
        const string summary = "Supplied domain and cloud device join flags only. No account registration, enrollment, or connectivity is inferred.";
        if (scope == Guid.Empty || snapshot == Guid.Empty || from == default || asOf < from)
            return new(RunStatus.Skipped, summary, [], "DeviceJoinScopeInvalid");

        string domainStatus = Status(domain);
        string cloudStatus = Status(cloudDevice);
        bool hasBoth = domainStatus == "Present" && cloudStatus == "Present";
        bool comparable = hasBoth && (domain!.CapturedAt - cloudDevice!.CapturedAt).Duration() <= MaximumComparisonSkew;
        string? kind = comparable ? (domain!.Joined, cloudDevice!.Joined) switch
        {
            (true, true) => "DomainAndCloudDeviceJoined",
            (true, false) => "DomainJoinedOnly",
            (false, true) => "CloudDeviceJoinedOnly",
            (false, false) => "NeitherReportedJoin",
            _ => null
        } : null;

        var rows = new Observation[]
        {
            Flag("domainJoined", "Supplied domain join flag", domainStatus, domain),
            Flag("cloudDeviceJoined", "Supplied cloud device join flag", cloudStatus, cloudDevice),
            new(entity, "comparisonCoverage", comparable ? "Comparable" : hasBoth ? "OutsideComparisonWindow" : "NotComparable",
                "Supplied device join evidence", asOf.ToUniversalTime(), EvidenceType: "Inferred", Classification: DataClassification.Restricted),
            new(entity, "joinClassification", kind, "Supplied device join evidence", asOf.ToUniversalTime(),
                ValueStatus: kind is null ? "Unresolved" : "Present", EvidenceType: "Inferred", Classification: DataClassification.Restricted)
        };
        return new(kind is null ? RunStatus.Partial : RunStatus.Success, summary, Array.AsReadOnly(rows));

        string Status(SuppliedDeviceJoinFlag? flag) => flag switch
        {
            null => "NotCollected",
            _ when flag.Scope != scope || flag.Snapshot != snapshot => "ScopeMismatch",
            _ when flag.CapturedAt < from || flag.CapturedAt > asOf => "OutsideCaptureWindow",
            { Coverage: DeviceJoinCoverage.Observed, Joined: not null } => "Present",
            { Coverage: DeviceJoinCoverage.AccessDenied, Joined: null } => "NotAccessible",
            { Coverage: DeviceJoinCoverage.Unsupported, Joined: null } => "NotSupported",
            { Coverage: DeviceJoinCoverage.NotCollected, Joined: null } => "NotCollected",
            _ => "Unresolved"
        };

        Observation Flag(string field, string source, string status, SuppliedDeviceJoinFlag? flag) =>
            new(entity, field, status == "Present" ? flag?.Joined : null, source,
                (status == "Present" ? flag!.CapturedAt : asOf).ToUniversalTime(), ValueStatus: status,
                EvidenceType: status == "Present" ? "Observed" : "NotChecked", Classification: DataClassification.Restricted);
    }
}
