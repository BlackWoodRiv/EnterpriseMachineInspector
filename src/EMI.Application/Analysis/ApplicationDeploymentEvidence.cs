namespace EMI.Application.Analysis;

public enum DeploymentTechnology { DotNet, Node, Java, Python, Php }
public enum StaticDeploymentMarker
{
    DotNetProject, DotNetRuntimeConfiguration,
    NodeProject, NodePublishedManifest,
    JavaBuildDescriptor, JavaPublishedArchiveMetadata,
    PythonProject, PythonInstalledDistributionMetadata,
    PhpProject, PhpPublishedManifest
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
}
