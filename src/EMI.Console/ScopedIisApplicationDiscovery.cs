using EMI.Abstractions;
using EMI.Domain;

internal sealed class ScopedIisApplicationDiscovery(IisFolderHintSelection hints, TimeProvider time) : ICollector
{
    public CollectorDescriptor Descriptor { get; } = new("12", "Application discovery");

    public Task<Collection> CollectAsync(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var counts = hints.PlacementCounts;
        var now = time.GetUtcNow();
        return Task.FromResult(new Collection(RunStatus.Partial,
            "Approved IIS declarations only. Multiple declarations may share a root; this does not verify installed or running applications.",
            [
                Add("approvedRootCount", counts.ApprovedRoots),
                Add("approvedRootsWithDeclarations", counts.RootsWithApplications),
                Add("approvedRootsWithoutDeclarations", counts.RootsWithoutApplicationObservations),
                Add("declaredApplicationPlacementCount", counts.DistinctPlacements),
                Add("rootsWithMultipleDeclaredApplications", counts.RootsWithMultipleApplications),
                Add("rejectedApplicationDeclarationCount", hints.RejectedDeclarations),
                Add("ambiguousApplicationDeclarationCount", hints.AmbiguousDeclarations)
            ]));

        Observation Add(string field, int count) =>
            new("applicationDiscovery.iisApprovedRoots", field, count, "Inert supplied IIS XML and operator-approved roots",
                now, Unit: "count", EvidenceType: "Configured", Classification: DataClassification.Restricted);
    }
}
