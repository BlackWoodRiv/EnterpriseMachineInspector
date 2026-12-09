using System.Globalization;
using EMI.Domain;

namespace EMI.Application.Analysis;

/// <summary>Projects already authorized offline advisory matches. No update, live lookup, or executable guidance is produced.</summary>
public static class OfflineAdvisoryReportEvidence
{
    public const int MaximumReportFindings = 128;

    public static Collection Project(AdvisoryDatabase database, IEnumerable<PackageVersionEvidence> packages, DateTimeOffset projectedAt)
    {
        ArgumentNullException.ThrowIfNull(database);
        var assessment = VulnerabilityAdvisoryMatcher.Assess(database, packages);
        var sources = database.Advisories.ToDictionary(row => (row.PackageName.ToUpperInvariant(), row.AdvisoryId), row => row.Source);
        var at = projectedAt.ToUniversalTime();
        const string summary = "advisory.offline";
        const string source = "Supplied offline advisory snapshot";
        Observation Field(string entity, string field, object value, string? unit = null) =>
            new(entity, field, value, source, at, unit, EvidenceType: "Inferred", Classification: DataClassification.Restricted);

        int total = assessment.Packages.Sum(package => package.Matches.Count);
        int omitted = Math.Max(0, total - MaximumReportFindings);
        int unknown = assessment.Packages.Count(package => package.Status == PackageAdvisoryStatus.Unknown);
        var observations = new List<Observation>
        {
            Field(summary, "snapshotRetrievedAtUtc", assessment.AdvisoryRetrievedAtUtc),
            Field(summary, "evaluatedPackageCount", assessment.Packages.Count, "count"),
            Field(summary, "affectedPackageCount", assessment.AffectedPackageCount, "count"),
            Field(summary, "uncertainPackageCount", assessment.UncertainPackageCount, "count"),
            Field(summary, "unknownPackageCount", unknown, "count"),
            Field(summary, "noKnownAdvisoryInSuppliedSnapshot", assessment.Packages.Count(
                package => package.Status == PackageAdvisoryStatus.NoKnownAdvisory), "count"),
            Field(summary, "reportedFindings", total - omitted, "count"),
            Field(summary, "omittedFindings", omitted, "count")
        };

        // Within the report cap, a confirmed match and higher severity take priority. Data-bound
        // tie-breaks are deterministic and are not an overall risk score.
        foreach (var (finding, index) in assessment.Packages
            .SelectMany(package => package.Matches.Select(match => (Package: package.PackageName, Match: match)))
            .OrderBy(item => item.Match.Confidence == AdvisoryMatchConfidence.Exact ? 0 : 1)
            .ThenByDescending(item => item.Match.Severity)
            .ThenBy(item => item.Package, StringComparer.OrdinalIgnoreCase)
            .ThenBy(item => item.Match.AdvisoryId, StringComparer.Ordinal)
            .Take(MaximumReportFindings).Select((item, index) => (item, index)))
        {
            string entity = "advisory.match." + (index + 1).ToString("D3", CultureInfo.InvariantCulture);
            observations.Add(Field(entity, "package", finding.Package));
            observations.Add(Field(entity, "advisoryId", finding.Match.AdvisoryId));
            observations.Add(Field(entity, "severity", finding.Match.Severity.ToString()));
            observations.Add(Field(entity, "confidence", finding.Match.Confidence.ToString()));
            observations.Add(Field(entity, "advisorySource", sources[(finding.Package.ToUpperInvariant(), finding.Match.AdvisoryId)]));
            observations.Add(Field(entity, "manualGuidance", finding.Match.Confidence == AdvisoryMatchConfidence.Exact
                ? "Review the vendor advisory and plan a supported update through normal change control."
                : "Confirm the installed version and review the vendor advisory before deciding whether an update applies."));
        }

        return new(omitted > 0 || unknown > 0 || assessment.UncertainPackageCount > 0 ? RunStatus.Partial : RunStatus.Success,
            "Dated offline evidence only. No known advisory in this snapshot does not establish safety. No change has been applied.",
            observations.AsReadOnly());
    }
}
