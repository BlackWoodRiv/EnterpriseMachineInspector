using EMI.Application.Analysis;
using EMI.Domain;
using EMI.Reporting;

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
        CheckReport(check);
        CheckStaticMetadata(check);
    }

    private static void CheckReport(Action<bool, string> check)
    {
        var at = new DateTimeOffset(2026, 12, 9, 15, 0, 0, TimeSpan.FromHours(2));
        StaticDeploymentClaim[] cases =
        [
            new(StaticDeploymentMarker.DotNetProject, false), new(StaticDeploymentMarker.DotNetRuntimeConfiguration, true),
            new(StaticDeploymentMarker.NodeProject, true), new(StaticDeploymentMarker.NodePublishedManifest, false),
            new(StaticDeploymentMarker.JavaBuildDescriptor, true), new(StaticDeploymentMarker.JavaPublishedArchiveMetadata, true),
            new(StaticDeploymentMarker.PythonProject, false), new(StaticDeploymentMarker.PythonInstalledDistributionMetadata, true),
            new(StaticDeploymentMarker.PhpProject, false), new(StaticDeploymentMarker.PhpPublishedManifest, false),
            new(StaticDeploymentMarker.JavaScriptFrontendProject, true), new(StaticDeploymentMarker.JavaScriptFrontendBundle, false),
            new(StaticDeploymentMarker.StaticWebsiteProject, false), new(StaticDeploymentMarker.StaticWebsitePublishedArtifact, true),
            new(StaticDeploymentMarker.NativeProject, true), new(StaticDeploymentMarker.NativeExecutableMetadata, true)
        ];
        static Observation Field(Collection result, DeploymentTechnology technology, string field) =>
            result.Observations.Single(item => item.Entity == $"application.deployment.{technology}" && item.Field == field);

        var projected = ApplicationDeploymentEvidence.Project(cases, at);
        check(projected.Status == RunStatus.Success && projected.Observations.Count == 24 &&
            Field(projected, DeploymentTechnology.DotNet, "deploymentLayout").Value is "PublishedOnly" &&
            Field(projected, DeploymentTechnology.Node, "deploymentLayout").Value is "SourceOnly" &&
            Field(projected, DeploymentTechnology.Java, "deploymentLayout").Value is "SourceAndPublished" &&
            Field(projected, DeploymentTechnology.Python, "deploymentLayout").Value is "PublishedOnly" &&
            Field(projected, DeploymentTechnology.Php, "publicationMarker").Value is "ObservedAbsent" &&
            Field(projected, DeploymentTechnology.JavaScriptFrontend, "deploymentLayout").Value is "SourceOnly" &&
            Field(projected, DeploymentTechnology.StaticWebsite, "deploymentLayout").Value is "PublishedOnly" &&
            Field(projected, DeploymentTechnology.Native, "deploymentLayout").Value is "SourceAndPublished",
            "The report classifies eight distinct static technology families and preserves explicit marker absence");
        check(projected.Observations.All(item => item.ObservedAtUtc == at &&
            item.ObservedAtUtc.Offset == TimeSpan.Zero && item.EvidenceType == "Inferred" &&
            item.Classification == DataClassification.Restricted) &&
            projected.Coverage.Contains("not a claim that the application is running", StringComparison.Ordinal),
            "Projection preserves restricted static UTC provenance and states the runtime limitation");
        check(ApplicationDeploymentEvidence.Project(cases.Reverse().ToArray(), at).Observations.SequenceEqual(projected.Observations),
            "Reordering marker evidence does not reorder the technology report");
        var partial = ApplicationDeploymentEvidence.Project(
            [new(StaticDeploymentMarker.PhpPublishedManifest, true), new(StaticDeploymentMarker.DotNetProject, false),
                new(StaticDeploymentMarker.DotNetProject, true)], at);
        check(partial.Status == RunStatus.Partial &&
            Field(partial, DeploymentTechnology.Php, "deploymentLayout").Value is "PublicationWithUnknownSource" &&
            Field(partial, DeploymentTechnology.DotNet, "deploymentLayout").Value is "Conflicting" &&
            Field(partial, DeploymentTechnology.Java, "sourceMarker").Value is "Unknown",
            "Unobserved source and conflicting declarations remain independent of other technologies");
        var invalid = ApplicationDeploymentEvidence.Project([new((StaticDeploymentMarker)99, true)], at);
        check(invalid.Status == RunStatus.Partial && invalid.ErrorCode == "InvalidDeploymentEvidence" &&
            invalid.Observations.Single() is { Field: "staticEvidenceCoverage", Value: "Invalid" } &&
            ApplicationDeploymentEvidence.Project([], at).Status == RunStatus.Skipped,
            "Unsupported evidence and unselected evidence cannot yield plausible classifications");

        var report = new ScanReport("0.1.0", "0.1.0", Guid.NewGuid(), "fixture", "custom", at.ToUniversalTime(),
            at.ToUniversalTime(), RunStatus.Partial, [new(Guid.NewGuid(), new("12", "Application discovery"),
                at.ToUniversalTime(), at.ToUniversalTime(), 0, partial)]);
        var directory = Directory.CreateTempSubdirectory("emi-static-deployment-");
        try
        {
            ReportWriter.Write(report, directory);
            var bundle = ReportValidator.LoadSnapshot(directory);
            string html = File.ReadAllText(Path.Combine(directory.FullName, "index.html"));
            check(bundle is { Validation.Valid: true, Classification: DataClassification.Restricted } &&
                bundle.Report?.Runs.SingleOrDefault()?.Result.Observations.Count == 24 &&
                html.Contains("PublicationWithUnknownSource", StringComparison.Ordinal) &&
                html.Contains("Conflicting", StringComparison.Ordinal),
                "Validated JSON and HTML preserve static layout and uncertainty without opening app artifacts");
        }
        finally { directory.Delete(recursive: true); }

    }
    private static void CheckStaticMetadata(Action<bool, string> check)
    {
        var at = new DateTimeOffset(2026, 12, 9, 15, 0, 0, TimeSpan.FromHours(2));
        var fixture = File.ReadAllBytes(typeof(ApplicationDeploymentEvidenceTests).Assembly.Location);
        var meta = new StaticApplicationMetadata("fixture-app", "1.2+fixture", DeclaredApplicationRuntime.DotNet, "10.0");
        var web = new DeclaredHostingHint(ApplicationHostingHintKind.WebDeploymentMetadata,
            HostingDeclarationChannel.DeploymentMetadata, true);
        static Observation Field(Collection result, string name) => result.Observations.Single(item => item.Field == name);
        var complete = StaticApplicationMetadataReport.Project(meta, fixture,
            [web, web with { Channel = HostingDeclarationChannel.PackageMetadata }], at);
        check(complete.Status == RunStatus.Success &&
            Field(complete, "approvedApplicationIdentity").Value is "fixture-app" &&
            Field(complete, "declaredApplicationVersion").Value is "1.2+fixture" &&
            Field(complete, "assemblyVersion") is { Value: string, EvidenceType: "Observed" } &&
            Field(complete, "imageHeaderMachine") is { Value: string, ValueStatus: "Present" } &&
            Field(complete, "declaredRuntimeFamily").Value is "DotNet",
            "Metadata separates approved identity and runtime declarations from inspected assembly and image architecture");
        check(Field(complete, "hostingWebDeploymentMetadata") is { Value: "Corroborated", EvidenceType: "Inferred" } &&
            complete.Observations.All(o => o.Classification == DataClassification.Restricted && o.ObservedAtUtc == at &&
                o.ObservedAtUtc.Offset == TimeSpan.Zero) && complete.Coverage.Contains("not an observation of a running target"),
            "Independent sources can corroborate hosting without claiming current execution");
        var conflict = StaticApplicationMetadataReport.Project(meta, fixture, [web, web with { Present = false }], at);
        check(conflict.Status == RunStatus.Partial &&
            Field(conflict, "hostingWebDeploymentMetadata") is { Value: "Contradictory", ValueStatus: "Conflicting" } &&
            Field(conflict, "declaredRuntimeVersion").Value is "10.0", "Hosting conflicts do not erase independent metadata");
        var incomplete = StaticApplicationMetadataReport.Project(meta with
            { ApprovedIdentityLabel = "C:/EMI-FORBIDDEN-CANARY", Runtime = null },
            new byte[] { 1, 2 }, [], at);
        check(incomplete.Status == RunStatus.Partial &&
            Field(incomplete, "imageMetadataCoverage").Value is "UnsupportedFormat" &&
            Field(incomplete, "imageHeaderMachine").Value is null &&
            Field(incomplete, "approvedApplicationIdentity") is { Value: null, ValueStatus: "Unresolved" } &&
            Field(incomplete, "declaredRuntimeVersion") is { Value: null, ValueStatus: "Unresolved" },
            "Non-PE input, path-like labels and a runtime version with no family cannot be mistaken for verified metadata");
        var absent = StaticApplicationMetadataReport.Project(new(null, null, null, null), ReadOnlyMemory<byte>.Empty, [], at);
        check(Field(absent, "imageMetadataCoverage").Value is "NoInput" &&
            Field(absent, "imageHeaderMachine") is { Value: null, ValueStatus: "NotCollected" } &&
            Field(absent, "hostingEvidenceCoverage").Value is "NotCollected",
            "Uncollected binary and unavailable hosting declarations remain separate from malformed input");

        var report = new ScanReport("0.1.0", "0.1.0", Guid.NewGuid(), "fixture", "custom", at.ToUniversalTime(),
            at.ToUniversalTime(), RunStatus.Partial, [new(Guid.NewGuid(), new("12", "Application discovery"),
                at.ToUniversalTime(), at.ToUniversalTime(), 0, incomplete)]);
        var directory = Directory.CreateTempSubdirectory("emi-application-identity-");
        try
        {
            ReportWriter.Write(report, directory);
            var bundle = ReportValidator.LoadSnapshot(directory);
            string html = File.ReadAllText(Path.Combine(directory.FullName, "index.html"));
            string json = System.Text.Json.JsonSerializer.Serialize(bundle.Report, ReportWriter.Json);
            check(bundle is { Validation.Valid: true, Classification: DataClassification.Restricted } &&
                html.Contains("declaredRuntimeFamily", StringComparison.Ordinal) &&
                !html.Contains("EMI-FORBIDDEN-CANARY", StringComparison.Ordinal) &&
                !json.Contains("EMI-FORBIDDEN-CANARY", StringComparison.Ordinal),
                "Validated JSON and HTML export only allowed typed metadata, not rejected application labels");
        }
        finally { directory.Delete(recursive: true); }
    }

}
