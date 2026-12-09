using System.Text.Json;
using EMI.Application.Analysis;

internal static class PackageEvidenceCoverageTests
{
    internal static void Run(Action<bool, string> check)
    {
        var direct = Guid.Parse("dfbb0020-77cf-47c8-8ba3-a853b9000011");
        var transitive = Guid.Parse("dfbb0020-77cf-47c8-8ba3-a853b9000022");
        var both = Guid.Parse("dfbb0020-77cf-47c8-8ba3-a853b9000033");
        var unknown = Guid.Parse("dfbb0020-77cf-47c8-8ba3-a853b9000044");
        var versionSibling = Guid.Parse("dfbb0020-77cf-47c8-8ba3-a853b9000055");
        PackageDependencyEvidence?[] evidence =
        [
            new(direct, PackageDependencyRelationship.Direct),
            new(direct, PackageDependencyRelationship.Direct),
            new(transitive, PackageDependencyRelationship.Transitive),
            new(both, PackageDependencyRelationship.Direct),
            new(both, PackageDependencyRelationship.Transitive),
            new(unknown, PackageDependencyRelationship.Unknown),
            new(both, PackageDependencyRelationship.Unknown),
            new(null, PackageDependencyRelationship.Direct),
            new(null, PackageDependencyRelationship.Unknown),
            new(Guid.Empty, PackageDependencyRelationship.Unknown),
            new(direct, (PackageDependencyRelationship)3),
            null,
        ];

        var counts = PackageEvidenceCoverage.Summarize(evidence);
        check(counts == new PackageCoverageCounts(1, 1, 1, 1, 2, 3, 3, false) && counts.UniquePackages == 4,
            "Package coverage: deduplicate by canonical key and keep direct, transitive, both, and unknown disjoint");
        check(PackageEvidenceCoverage.Summarize(evidence.Reverse().ToArray()) == counts,
            "Package coverage: aggregation is independent of evidence order");
        check(PackageEvidenceCoverage.Summarize(
            [new(unknown, PackageDependencyRelationship.Unknown), new(unknown, PackageDependencyRelationship.Unknown)]) is
            { Unknown: 1, UnknownRelationshipRows: 2 },
            "Package coverage: repeat unknown evidence keeps one package with two uncertain rows");
        check(PackageEvidenceCoverage.Summarize(
            [new(direct, PackageDependencyRelationship.Direct), new(versionSibling, PackageDependencyRelationship.Direct)]) is
            { Direct: 2, UniquePackages: 2 },
            "Package coverage: distinct opaque identities are not conflated");
        check(PackageEvidenceCoverage.Summarize([new(null, PackageDependencyRelationship.Unknown)]) is
            { UniquePackages: 0, UnknownRelationshipRows: 1, MissingIdentityRows: 1 },
            "Package coverage: an unknown row without identity does not invent a package");
        check(PackageEvidenceCoverage.Summarize([]) ==
            new PackageCoverageCounts(0, 0, 0, 0, 0, 0, 0, false),
            "Package coverage: empty input is no reported package coverage");
        check(!JsonSerializer.Serialize(counts).Contains("dfbb0020", StringComparison.OrdinalIgnoreCase),
            "Package coverage: aggregate serialization does not expose package keys");

        var repeated = new PackageDependencyEvidence(direct, PackageDependencyRelationship.Direct);
        check(PackageEvidenceCoverage.Summarize(
            Enumerable.Repeat(repeated, PackageEvidenceCoverage.MaximumEvidenceRows).ToArray()) is
            { Direct: 1, LimitExceeded: false },
            "Package coverage: accepts the exact evidence boundary");
        check(PackageEvidenceCoverage.Summarize(
            Enumerable.Repeat(repeated, PackageEvidenceCoverage.MaximumEvidenceRows + 1).ToArray()) ==
            new PackageCoverageCounts(0, 0, 0, 0, 0, 0, 0, true),
            "Package coverage: an over-limit input returns no partial totals");
    }
}
