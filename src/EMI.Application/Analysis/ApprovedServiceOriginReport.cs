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
            services is not { Count: > 0 and <= MaxServices } || services.Any(service => service == Guid.Empty) ||
            services.Distinct().Count() != services.Count)
            return new(RunStatus.Skipped, guidance, [], "ServiceOriginScopeInvalid");
        var approved = services.ToHashSet();
        var rows = new List<Observation>();
        var declared = Index(catalog);
        var publisher = Index(publishers);
        bool complete = true;
        var catalogStatuses = new HashSet<string>();
        var publisherStatuses = new HashSet<string>();

        for (int i = 0; i < services.Count; i++)
        {
            var service = services[i];
            string entity = FormattableString.Invariant($"services.approvedOrigin:{i + 1}");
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
            declared.LimitExceeded || publisher.LimitExceeded ? "ServiceOriginEvidenceLimit" : null);

        OriginSource<T> Index<T>(IReadOnlyList<SuppliedServiceOrigin<T>>? input) where T : struct
        {
            if (input is null)
                return new(Missing: true);
            if (input.Count > MaxRows)
                return new(LimitExceeded: true);
            var source = new OriginSource<T>();
            int seen = 0;
            foreach (var row in input)
            {
                if (++seen > MaxRows)
                    return new(LimitExceeded: true);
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
            return source;
        }

        void AddSourceSummary<T>(string name, OriginSource<T> source, HashSet<string> states) where T : struct
        {
            string status = source.LimitExceeded ? "OutsideSourceBudget" : source.Missing ? "NotSupplied" :
                source.ScopeRejected != 0 || source.WindowRejected != 0 ? "Partial" :
                states.Count == 1 && states.Single() is "NotSupported" or "NotAccessible" or "NotCollected" ? states.Single() :
                states.All(state => state is "Present" or "NotSupported") ? "Complete" : "Partial";
            Add(name + "SourceCoverage", status);
            if (source.LimitExceeded)
                Add(name + "SourceLimit", "OutsideSourceBudget");
            else if (!source.Missing)
            {
                Add(name + "ScopeRejectedCount", source.ScopeRejected, "count");
                Add(name + "WindowRejectedCount", source.WindowRejected, "count");
            }

            void Add(string field, object value, string? unit = null) =>
                rows.Add(new("services.approvedCoverage", field, value, "Independent supplied service-origin source coverage",
                    asOf.ToUniversalTime(), unit, EvidenceType: "Inferred", Classification: DataClassification.Restricted));
        }
    }

    private static (string Status, SuppliedServiceOrigin<T> Row) Resolve<T>(
        OriginSource<T> source, Guid service, Func<T, bool> valid) where T : struct
    {
        if (source.LimitExceeded)
            return ("OutsideSourceBudget", default);
        if (!source.Rows.TryGetValue(service, out var candidates))
            return (source.OutsideWindow.Contains(service) ? "OutsideCaptureWindow" : "NotCollected", default);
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

    private sealed record OriginSource<T>(bool Missing = false, bool LimitExceeded = false) where T : struct
    {
        public Dictionary<Guid, Dictionary<(ServiceOriginCoverage, T?), SuppliedServiceOrigin<T>>> Rows { get; } = new();
        public HashSet<Guid> OutsideWindow { get; } = [];
        public int ScopeRejected { get; set; }
        public int WindowRejected { get; set; }
    }
}
