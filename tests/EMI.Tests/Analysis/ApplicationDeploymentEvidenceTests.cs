using EMI.Application.Analysis;

internal static class ApplicationDeploymentEvidenceTests
{
    internal static void Run(Action<bool, string> check)
    {
        var result = ApplicationDeploymentEvidence.Evaluate([
            new(StaticDeploymentMarker.DotNetProject, false), new(StaticDeploymentMarker.DotNetRuntimeConfiguration, true),
            new(StaticDeploymentMarker.NodeProject, true), new(StaticDeploymentMarker.NodePublishedManifest, false),
            new(StaticDeploymentMarker.JavaPublishedArchiveMetadata, true),
            new(StaticDeploymentMarker.PythonProject, true), new(StaticDeploymentMarker.PythonInstalledDistributionMetadata, true),
            new(StaticDeploymentMarker.PhpProject, null),
        ]);
        ApplicationDeploymentAssessment Tech(DeploymentTechnology technology) =>
            result.Technologies.Single(row => row.Technology == technology);
        check(result.ValidEvidence && Tech(DeploymentTechnology.DotNet).Layout is ApplicationDeploymentLayout.PublishedOnly &&
            Tech(DeploymentTechnology.Node).Layout is ApplicationDeploymentLayout.SourceOnly &&
            Tech(DeploymentTechnology.Python).Layout is ApplicationDeploymentLayout.SourceAndPublished,
            "Several technologies keep independent source and publication declarations");
        check(Tech(DeploymentTechnology.Java) is { Source: DeploymentMarkerState.Unknown,
                Layout: ApplicationDeploymentLayout.PublicationWithUnknownSource } &&
            Tech(DeploymentTechnology.Php).Layout is ApplicationDeploymentLayout.Unknown,
            "An absent source claim does not turn a publication marker into publish-only evidence");
        var conflicts = ApplicationDeploymentEvidence.Evaluate([
            new(StaticDeploymentMarker.NodeProject, true), new(StaticDeploymentMarker.NodeProject, true),
            new(StaticDeploymentMarker.NodeProject, false), new(StaticDeploymentMarker.DotNetProject, true),
        ]);
        check(conflicts.Technologies.Single(row => row.Technology == DeploymentTechnology.Node).Layout
                is ApplicationDeploymentLayout.Conflicting &&
            conflicts.Technologies.Single(row => row.Technology == DeploymentTechnology.DotNet).Layout
                is ApplicationDeploymentLayout.SourceWithUnknownPublication,
            "Contradictory markers stay explicit without affecting other technologies");
        check(ApplicationDeploymentEvidence.Evaluate([new((StaticDeploymentMarker)99, true)]) is
            { ValidEvidence: false, Technologies.Count: 0 } &&
            ApplicationDeploymentEvidence.Evaluate(Enumerable.Repeat(
                new StaticDeploymentClaim(StaticDeploymentMarker.NodeProject, true),
                ApplicationDeploymentEvidence.MaximumClaims + 1).ToArray()) is { ValidEvidence: false, Technologies.Count: 0 },
            "Unsupported marker codes and over-budget evidence return no misleading partial classification");
    }
}
