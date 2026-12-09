using EMI.Domain;

namespace EMI.Application.Analysis;

public enum DeploymentTechnology { DotNet, Node, Java, Python, Php, JavaScriptFrontend, StaticWebsite, Native }
public enum StaticDeploymentMarker
{
    DotNetProject, DotNetRuntimeConfiguration,
    NodeProject, NodePublishedManifest,
    JavaBuildDescriptor, JavaPublishedArchiveMetadata,
    PythonProject, PythonInstalledDistributionMetadata,
    PhpProject, PhpPublishedManifest,
    JavaScriptFrontendProject, JavaScriptFrontendBundle,
    StaticWebsiteProject, StaticWebsitePublishedArtifact,
    NativeProject, NativeExecutableMetadata
}

public enum DeploymentMarkerState { Unknown, ObservedPresent, ObservedAbsent, Conflicting }
public enum ApplicationDeploymentLayout
{
    Unknown, SourceOnly, PublishedOnly, SourceAndPublished,
    SourceWithUnknownPublication, PublicationWithUnknownSource, Conflicting
}

public readonly record struct StaticDeploymentClaim(StaticDeploymentMarker Marker, bool? Present);
public readonly record struct ApplicationDeploymentAssessment(
    DeploymentTechnology Technology, DeploymentMarkerState Source, DeploymentMarkerState Publication,
    ApplicationDeploymentLayout Layout);

public sealed record ApplicationDeploymentAssessmentResult(
    bool ValidEvidence, IReadOnlyList<ApplicationDeploymentAssessment> Technologies);

public static class ApplicationDeploymentEvidence
{
    public const int MaximumClaims = 128;

    /// <summary>
    /// Classifies normalized static markers for one caller-selected application candidate. Explicit source
    /// absence is required to call a publication publish-only. Different supported technologies are kept
    /// separate; neither source evidence nor publication proves that an application is running.
    /// </summary>
    public static ApplicationDeploymentAssessmentResult Evaluate(IReadOnlyList<StaticDeploymentClaim> claims)
    {
        ArgumentNullException.ThrowIfNull(claims);
        if (claims.Count > MaximumClaims)
            return new(false, []);

        var flags = new Dictionary<StaticDeploymentMarker, (bool Present, bool Absent)>();
        foreach (var claim in claims)
        {
            if (!Enum.IsDefined(claim.Marker))
                return new(false, []);
            var previous = flags.GetValueOrDefault(claim.Marker);
            flags[claim.Marker] = (previous.Present || claim.Present is true,
                previous.Absent || claim.Present is false);
        }

        var rows = new[]
        {
            Assess(DeploymentTechnology.DotNet, StaticDeploymentMarker.DotNetProject, StaticDeploymentMarker.DotNetRuntimeConfiguration),
            Assess(DeploymentTechnology.Node, StaticDeploymentMarker.NodeProject, StaticDeploymentMarker.NodePublishedManifest),
            Assess(DeploymentTechnology.Java, StaticDeploymentMarker.JavaBuildDescriptor, StaticDeploymentMarker.JavaPublishedArchiveMetadata),
            Assess(DeploymentTechnology.Python, StaticDeploymentMarker.PythonProject, StaticDeploymentMarker.PythonInstalledDistributionMetadata),
            Assess(DeploymentTechnology.Php, StaticDeploymentMarker.PhpProject, StaticDeploymentMarker.PhpPublishedManifest),
            Assess(DeploymentTechnology.JavaScriptFrontend, StaticDeploymentMarker.JavaScriptFrontendProject,
                StaticDeploymentMarker.JavaScriptFrontendBundle),
            Assess(DeploymentTechnology.StaticWebsite, StaticDeploymentMarker.StaticWebsiteProject,
                StaticDeploymentMarker.StaticWebsitePublishedArtifact),
            Assess(DeploymentTechnology.Native, StaticDeploymentMarker.NativeProject,
                StaticDeploymentMarker.NativeExecutableMetadata),
        };
        return new(true, Array.AsReadOnly(rows));

        ApplicationDeploymentAssessment Assess(DeploymentTechnology technology,
            StaticDeploymentMarker sourceMarker, StaticDeploymentMarker publicationMarker)
        {
            var source = State(sourceMarker);
            var publication = State(publicationMarker);
            var layout = (source, publication) switch
            {
                (DeploymentMarkerState.Conflicting, _) or (_, DeploymentMarkerState.Conflicting)
                    => ApplicationDeploymentLayout.Conflicting,
                (DeploymentMarkerState.ObservedPresent, DeploymentMarkerState.ObservedPresent)
                    => ApplicationDeploymentLayout.SourceAndPublished,
                (DeploymentMarkerState.ObservedPresent, DeploymentMarkerState.ObservedAbsent)
                    => ApplicationDeploymentLayout.SourceOnly,
                (DeploymentMarkerState.ObservedAbsent, DeploymentMarkerState.ObservedPresent)
                    => ApplicationDeploymentLayout.PublishedOnly,
                (DeploymentMarkerState.ObservedPresent, _) => ApplicationDeploymentLayout.SourceWithUnknownPublication,
                (_, DeploymentMarkerState.ObservedPresent) => ApplicationDeploymentLayout.PublicationWithUnknownSource,
                _ => ApplicationDeploymentLayout.Unknown
            };
            return new(technology, source, publication, layout);
        }

        DeploymentMarkerState State(StaticDeploymentMarker marker) => flags.GetValueOrDefault(marker) switch
        {
            (true, true) => DeploymentMarkerState.Conflicting,
            (true, false) => DeploymentMarkerState.ObservedPresent,
            (false, true) => DeploymentMarkerState.ObservedAbsent,
            _ => DeploymentMarkerState.Unknown
        };
    }

    /// <summary>Projects scoped static markers without loading a target or inferring that it is running.</summary>
    public static Collection Project(IReadOnlyList<StaticDeploymentClaim> claims, DateTimeOffset evidenceAt)
    {
        if (evidenceAt == default)
            throw new ArgumentOutOfRangeException(nameof(evidenceAt));
        var result = Evaluate(claims);
        const string guidance = "Static deployment evidence only; not a claim that the application is running.";
        const string source = "Scoped static application deployment markers";
        var at = evidenceAt.ToUniversalTime();
        if (!result.ValidEvidence)
            return new(RunStatus.Partial, guidance,
                [new("application.deployment", "staticEvidenceCoverage", "Invalid", source, at,
                    EvidenceType: "Inferred", Classification: DataClassification.Restricted)],
                "InvalidDeploymentEvidence");
        if (claims.Count == 0)
            return new(RunStatus.Skipped, guidance, []);

        var rows = new List<Observation>(result.Technologies.Count * 3);
        bool incomplete = false;
        foreach (var item in result.Technologies)
        {
            string entity = $"application.deployment.{item.Technology}";
            incomplete |= item.Source is DeploymentMarkerState.Unknown or DeploymentMarkerState.Conflicting ||
                item.Publication is DeploymentMarkerState.Unknown or DeploymentMarkerState.Conflicting;
            Add("sourceMarker", item.Source.ToString());
            Add("publicationMarker", item.Publication.ToString());
            Add("deploymentLayout", item.Layout.ToString());

            void Add(string field, string value) =>
                rows.Add(new(entity, field, value, source, at, EvidenceType: "Inferred",
                    Classification: DataClassification.Restricted));
        }

        return new(incomplete ? RunStatus.Partial : RunStatus.Success, guidance, rows.AsReadOnly());
    }
}
