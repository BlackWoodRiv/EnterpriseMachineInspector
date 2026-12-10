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
        IReadOnlyList<Guid> services, IReadOnlyList<SuppliedServiceOrigin<bool>> catalog,
        IReadOnlyList<SuppliedServiceOrigin<SuppliedServicePublisher>> publishers)
    {
        const string guidance = "Supplied service-origin evidence only. No service access, trust verification, or identity disclosure.";
        if (scope == Guid.Empty || snapshot == Guid.Empty || from == default || asOf < from ||
            services is not { Count: > 0 and <= MaxServices } || services.Any(service => service == Guid.Empty) ||
            services.Distinct().Count() != services.Count)
            return new(RunStatus.Skipped, guidance, [], "ServiceOriginScopeInvalid");
        if (catalog is null || publishers is null || catalog.Count > MaxRows || publishers.Count > MaxRows)
            return new(RunStatus.Partial, guidance, [], "ServiceOriginEvidenceLimit");

        var catalogRows = catalog.Take(MaxRows + 1).ToArray();
        var publisherRows = publishers.Take(MaxRows + 1).ToArray();
        if (catalogRows.Length > MaxRows || publisherRows.Length > MaxRows)
            return new(RunStatus.Partial, guidance, [], "ServiceOriginEvidenceLimit");
        var approved = services.ToHashSet();
        var declared = Index(catalogRows);
        var publisher = Index(publisherRows);
        bool complete = catalogRows.Length == declared.Sum(group => group.Count()) && publisherRows.Length == publisher.Sum(group => group.Count());
        var rows = new List<Observation>();

        for (int i = 0; i < services.Count; i++)
        {
            var service = services[i];
            string entity = FormattableString.Invariant($"services.approvedOrigin:{i + 1}");
            var catalogClaims = declared[service].Distinct().Take(2).ToArray();
            var publisherClaims = publisher[service].Distinct().Take(2).ToArray();
            string catalogCoverage = Status(catalogClaims, _ => true);
            string publisherCoverage = Status(publisherClaims, p => Enum.IsDefined(p));
            const string catalogSource = "Supplied Windows component catalog membership";
            const string publisherSource = "Independent supplied service publisher classification";
            Add("catalogCoverage", catalogCoverage, catalogSource, asOf, "Inferred");
            Add("publisherCoverage", publisherCoverage, publisherSource, asOf, "Inferred");

            bool? member = catalogCoverage == "Present" ? catalogClaims[0].Value : null;
            var publisherValue = publisherCoverage == "Present" ? publisherClaims[0].Value : null;
            if (member.HasValue)
                Add("catalogListed", member.Value, catalogSource, catalogClaims[0].CapturedAt, "Configured");
            if (publisherValue.HasValue)
                Add("reportedPublisherCategory", publisherValue.Value.ToString(), publisherSource, publisherClaims[0].CapturedAt, "Configured");

            var bothObserved = member.HasValue && publisherValue.HasValue;
            string assessment = bothObserved &&
                (catalogClaims[0].CapturedAt - publisherClaims[0].CapturedAt).Duration() > MaximumComparisonSkew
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
        return new(complete ? RunStatus.Success : RunStatus.Partial, guidance, rows.AsReadOnly());

        ILookup<Guid, SuppliedServiceOrigin<T>> Index<T>(IEnumerable<SuppliedServiceOrigin<T>> source) where T : struct =>
            source.Where(row => row.Scope == scope && row.Snapshot == snapshot && approved.Contains(row.Service))
                .ToLookup(row => row.Service);

        string Status<T>(SuppliedServiceOrigin<T>[] candidates, Func<T, bool> valid) where T : struct
        {
            if (candidates.Length != 1)
                return candidates.Length == 0 ? "NotCollected" : "Ambiguous";
            var row = candidates[0];
            if (row.CapturedAt < from || row.CapturedAt > asOf)
                return "OutsideCaptureWindow";
            return row switch
            {
                { Coverage: ServiceOriginCoverage.Observed, Value: { } value } when valid(value) => "Present",
                { Coverage: ServiceOriginCoverage.AccessDenied, Value: null } => "NotAccessible",
                { Coverage: ServiceOriginCoverage.Unsupported, Value: null } => "NotSupported",
                { Coverage: ServiceOriginCoverage.NotCollected, Value: null } => "NotCollected",
                _ => "Unresolved"
            };
        }
    }
}
