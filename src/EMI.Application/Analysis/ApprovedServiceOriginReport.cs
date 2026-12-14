using EMI.Domain;

namespace EMI.Application.Analysis;

public enum ServiceOriginCoverage { Observed, AccessDenied, Unsupported, NotCollected }
public enum SuppliedServicePublisher { Windows, Other }
public readonly record struct SuppliedServiceOrigin<T>(Guid Scope, Guid Snapshot, Guid Service, DateTimeOffset CapturedAt,
    ServiceOriginCoverage Coverage, T? Value = null) where T : struct;

/// <summary>Compares already supplied service origin categories without SCM access, publisher verification, or source labels.</summary>
public static class ApprovedServiceOriginReport
{
    private const int MaxServices = 128, MaxRows = 256;
    private static readonly TimeSpan MaximumComparisonSkew = TimeSpan.FromMinutes(10);

    public static Collection Project(Guid scope, Guid snapshot, DateTimeOffset from, DateTimeOffset asOf,
        IReadOnlyList<Guid> services, IReadOnlyList<SuppliedServiceOrigin<bool>>? catalog,
        IReadOnlyList<SuppliedServiceOrigin<SuppliedServicePublisher>>? publishers)
    {
        const string guidance = "Supplied service-origin evidence only. No service access, trust verification, or identity disclosure.";
        if (scope == Guid.Empty || snapshot == Guid.Empty || from == default || asOf < from ||
            services is null)
            return new(RunStatus.Skipped, guidance, [], "ServiceOriginScopeInvalid");
        int serviceCount = services.Count;
        if (serviceCount is <= 0 or > MaxServices)
            return new(RunStatus.Skipped, guidance, [], "ServiceOriginScopeInvalid");
        var approved = new HashSet<Guid>();
        var frozenServices = new List<Guid>(serviceCount);
        foreach (var service in services)
        {
            if (frozenServices.Count >= serviceCount || service == Guid.Empty || !approved.Add(service))
                return new(RunStatus.Skipped, guidance, [], "ServiceOriginScopeInvalid");
            frozenServices.Add(service);
        }
        if (frozenServices.Count != serviceCount)
            return new(RunStatus.Skipped, guidance, [], "ServiceOriginScopeInvalid");
        var rows = new List<Observation>();
        var declared = Index(catalog);
        var publisher = Index(publishers);
        bool complete = true;
        var catalogStatuses = new HashSet<string>();
        var publisherStatuses = new HashSet<string>();

        for (int i = 0; i < frozenServices.Count; i++)
        {
            var service = frozenServices[i];
            string entity = ApprovedSlotEntity(i);
            var catalogClaim = Resolve(declared, service, _ => true);
            var publisherClaim = Resolve(publisher, service, p => Enum.IsDefined(p));
            string catalogCoverage = catalogClaim.Status;
            string publisherCoverage = publisherClaim.Status;
            catalogStatuses.Add(catalogCoverage);
            publisherStatuses.Add(publisherCoverage);
            const string catalogSource = "Supplied Windows component catalog membership";
            const string publisherSource = "Independent supplied service publisher classification";
            Add("catalogCoverage", catalogCoverage, catalogSource, asOf, "Inferred");
            Add("publisherCoverage", publisherCoverage, publisherSource, asOf, "Inferred");

            bool? member = catalogCoverage == "Present" ? catalogClaim.Row.Value : null;
            var publisherValue = publisherCoverage == "Present" ? publisherClaim.Row.Value : null;
            if (member.HasValue)
                Add("catalogListed", member.Value, catalogSource, catalogClaim.Row.CapturedAt, "Configured");
            if (publisherValue.HasValue)
                Add("reportedPublisherCategory", publisherValue.Value.ToString(), publisherSource, publisherClaim.Row.CapturedAt, "Configured");

            var bothObserved = member.HasValue && publisherValue.HasValue;
            string assessment = bothObserved &&
                (catalogClaim.Row.CapturedAt - publisherClaim.Row.CapturedAt).Duration() > MaximumComparisonSkew
                ? "OutsideComparisonWindow" : (member, publisherValue) switch
                {
                    (true, SuppliedServicePublisher.Windows) => "BothReportWindowsOrigin",
                    (true, SuppliedServicePublisher.Other) => "ConflictingOrigin",
                    (false, SuppliedServicePublisher.Other) => "OtherPublisherDeclared",
                    (true, null) => "WindowsCatalogOnly",
                    (_, SuppliedServicePublisher.Windows) => "WindowsPublisherDeclared",
                    (_, SuppliedServicePublisher.Other) => "OtherPublisherDeclared",
                    _ => "Unresolved"
                };
            complete &= bothObserved && assessment is "BothReportWindowsOrigin" or "WindowsPublisherDeclared" or "OtherPublisherDeclared";
            Add("declaredOriginAssessment", assessment, "Scoped supplied service-origin comparison", asOf, "Inferred");

            void Add(string field, object value, string source, DateTimeOffset at, string type) =>
                rows.Add(new(entity, field, value, source, at.ToUniversalTime(),
                    EvidenceType: type, Classification: DataClassification.Restricted));
        }
        AddSourceSummary("catalog", declared, catalogStatuses);
        AddSourceSummary("publisher", publisher, publisherStatuses);
        complete &= declared.ScopeRejected == 0 && declared.WindowRejected == 0 &&
            publisher.ScopeRejected == 0 && publisher.WindowRejected == 0;
        return new(complete ? RunStatus.Success : RunStatus.Partial, guidance, rows.AsReadOnly(),
            declared.LimitExceeded || publisher.LimitExceeded ? "ServiceOriginEvidenceLimit" :
            declared.InvalidCardinality || publisher.InvalidCardinality ? "ServiceOriginEvidenceInvalid" : null);

        OriginSource<T> Index<T>(IReadOnlyList<SuppliedServiceOrigin<T>>? input) where T : struct
        {
            if (input is null)
                return new(Missing: true);
            int declaredCount = input.Count;
            if (declaredCount < 0)
                return new(InvalidCardinality: true);
            if (declaredCount > MaxRows)
                return new(LimitExceeded: true);
            var source = new OriginSource<T>();
            int seen = 0;
            foreach (var row in input)
            {
                if (++seen > MaxRows)
                    return new(LimitExceeded: true);
                if (seen > declaredCount)
                    return new(InvalidCardinality: true);
                if (row.Scope != scope || row.Snapshot != snapshot || !approved.Contains(row.Service))
                {
                    source.ScopeRejected++;
                    continue;
                }
                if (row.CapturedAt < from || row.CapturedAt > asOf)
                {
                    source.WindowRejected++;
                    source.OutsideWindow.Add(row.Service);
                    continue;
                }
                if (!source.Rows.TryGetValue(row.Service, out var claims))
                    source.Rows.Add(row.Service, claims = new());
                // Captures with the same coverage and value are equivalent. Keep the latest accepted timestamp.
                var key = (row.Coverage, row.Value);
                if (!claims.TryGetValue(key, out var previous) || row.CapturedAt > previous.CapturedAt)
                    claims[key] = row;
            }
            return seen == declaredCount ? source : new(InvalidCardinality: true);
        }

        void AddSourceSummary<T>(string name, OriginSource<T> source, HashSet<string> states) where T : struct
        {
            string status = source.LimitExceeded ? "OutsideSourceBudget" : source.InvalidCardinality ? "InvalidSourceCardinality" :
                source.Missing ? "NotSupplied" :
                source.ScopeRejected != 0 || source.WindowRejected != 0 ? "Partial" :
                states.Count == 1 && states.Single() is "NotSupported" or "NotAccessible" or "NotCollected" or "SlotNotSupplied" ? states.Single() :
                states.SetEquals(["Present"]) ? "Complete" : "Partial";
            if (status == "SlotNotSupplied") status = "NoSlotsSupplied";
            Add(name + "SourceCoverage", status);
            if (source.LimitExceeded)
                Add(name + "SourceLimit", "OutsideSourceBudget");
            else if (!source.Missing && !source.InvalidCardinality)
            {
                Add(name + "ScopeRejectedCount", source.ScopeRejected, "count");
                Add(name + "WindowRejectedCount", source.WindowRejected, "count");
            }

            void Add(string field, object value, string? unit = null) =>
                rows.Add(new("services.approvedCoverage", field, value, "Independent supplied service-origin source coverage",
                    asOf.ToUniversalTime(), unit, EvidenceType: "Inferred", Classification: DataClassification.Restricted));
        }
    }

    internal static string ApprovedSlotEntity(int zeroBasedIndex) =>
        FormattableString.Invariant($"services.approvedOrigin:{zeroBasedIndex + 1}");

    private static (string Status, SuppliedServiceOrigin<T> Row) Resolve<T>(
        OriginSource<T> source, Guid service, Func<T, bool> valid) where T : struct
    {
        if (source.LimitExceeded)
            return ("OutsideSourceBudget", default);
        if (source.InvalidCardinality)
            return ("InvalidSourceCardinality", default);
        if (source.Missing)
            return ("NotSupplied", default);
        if (!source.Rows.TryGetValue(service, out var candidates))
            return (source.OutsideWindow.Contains(service) ? "OutsideCaptureWindow" : "SlotNotSupplied", default);
        if (candidates.Count != 1)
            return ("Ambiguous", default);
        var row = candidates.Values.Single();
        string status = row switch
        {
            { Coverage: ServiceOriginCoverage.Observed, Value: { } value } when valid(value) => "Present",
            { Coverage: ServiceOriginCoverage.AccessDenied, Value: null } => "NotAccessible",
            { Coverage: ServiceOriginCoverage.Unsupported, Value: null } => "NotSupported",
            { Coverage: ServiceOriginCoverage.NotCollected, Value: null } => "NotCollected",
            _ => "Unresolved"
        };
        return (status, row);
    }

    private sealed record OriginSource<T>(bool Missing = false, bool LimitExceeded = false, bool InvalidCardinality = false) where T : struct
    {
        public Dictionary<Guid, Dictionary<(ServiceOriginCoverage, T?), SuppliedServiceOrigin<T>>> Rows { get; } = new();
        public HashSet<Guid> OutsideWindow { get; } = [];
        public int ScopeRejected { get; set; }
        public int WindowRejected { get; set; }
    }
}
