using EMI.Abstractions;
using EMI.Application.Analysis;
using EMI.Domain;

internal sealed class ScopedIisApplicationDiscovery(IisFolderHintSelection hints, ScopedIisFolderScan folderProbe, TimeProvider time) : ICollector
{
    public CollectorDescriptor Descriptor { get; } = new("12", "Application discovery");

    public Task<Collection> CollectAsync(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var counts = hints.PlacementCounts;
        var metadata = ApprovedApplicationRootCoverage.CorrelateMarkers(
            hints.ApprovedRootIds.Values.ToArray(), hints.DeclaredPlacements, folderProbe.TakeRootEvidence());
        var now = time.GetUtcNow();
        return Task.FromResult(new Collection(RunStatus.Partial,
            "Approved declarations and aggregate markers are separate evidence. A marker on a shared root does not identify a particular installed or running application.",
            [
                Add("approvedRootCount", counts.ApprovedRoots),
                Add("approvedRootsWithDeclarations", counts.RootsWithApplications),
                Add("approvedRootsWithoutDeclarations", counts.RootsWithoutApplicationObservations),
                Add("declaredApplicationPlacementCount", counts.DistinctPlacements),
                Add("rootsWithMultipleDeclaredApplications", counts.RootsWithMultipleApplications),
                Add("rejectedApplicationDeclarationCount", hints.RejectedDeclarations),
                Add("ambiguousApplicationDeclarationCount", hints.AmbiguousDeclarations),
                Add("declaredRootsWithCompleteMetadata", metadata.RootsWithCompleteMetadata, observed: true),
                Add("declaredRootsWithPartialMetadata", metadata.RootsWithPartialMetadata, observed: true),
                Add("declaredRootsWithMarkerEvidence", metadata.RootsWithMarkerEvidence, observed: true),
                Add("declaredRootsWithObservedNoMarkers", metadata.RootsWithObservedNoMarkers, observed: true),
                Add("declaredRootsWithoutObservedMetadata", metadata.RootsWithoutObservedMetadata, observed: true),
                Add("declaredRootsAccessDenied", metadata.RootsAccessDenied, observed: true),
                Add("declaredPlacementsOnRootsWithMarkerEvidence", metadata.PlacementsOnRootsWithMarkerEvidence, observed: true),
                Add("rejectedRootMetadataRows", metadata.RejectedMetadataRows, observed: true),
                Add("conflictingRootMetadataRoots", metadata.ConflictingMetadataRoots, observed: true)
            ]));

        Observation Add(string field, int count, bool observed = false) =>
            new("applicationDiscovery.iisApprovedRoots", field, count, observed ? "Approved IIS directory metadata and declared root relationship" : "Inert supplied IIS XML and operator-approved roots",
                now, Unit: "count", EvidenceType: observed ? "Inferred" : "Configured", Classification: DataClassification.Restricted);
    }
}
