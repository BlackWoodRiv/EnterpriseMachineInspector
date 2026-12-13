using EMI.Abstractions;
using EMI.Application;
using EMI.Application.Analysis;
using EMI.Domain;
using EMI.Infrastructure.Windows.Collectors;

internal static class ScopedPortableSoftwareScan
{
    internal static OperationRequest[] Validate(Guid scope, string root, IReadOnlyList<string> markers)
    {
        if (markers.Count is < 1 or > WindowsPortableMarkerProvider.MaximumMarkers)
            throw new ArgumentException("Expected a bounded list of portable executable markers.");
        var requests = markers.Select(marker => WindowsPortableMarkerProvider.CreateRequest(scope, root, marker)).ToArray();
        if (requests.Select(r => r.Scope.ResourceId).Distinct(StringComparer.OrdinalIgnoreCase).Count() != requests.Length)
            throw new ArgumentException("Expected distinct portable markers.");
        return requests;
    }

    internal static ICollector Create(ICollector baseline, string root, IReadOnlyList<string> markers, TimeProvider clock)
    {
        var scope = Guid.NewGuid();
        var snapshot = Guid.NewGuid();
        var now = clock.GetUtcNow();
        var expires = now.AddMinutes(2);
        var names = markers.ToArray();
        var requests = Validate(scope, root, names);
        var authorizer = new ScanOperationConsent(scope, requests.Select(request =>
            new OperationApproval(Guid.NewGuid(), request.Scope, request.Budget, now, expires)).ToArray(), clock);
        var approval = new ApprovedSoftwareInventoryScope(scope, snapshot, now, expires,
            ApprovedSoftwareInventorySources.PortableMarkers);
        var scoped = new ScopedSoftwareInventoryCollector(approval, (_, token) =>
        {
            var results = new List<SuppliedPortableMarker>();
            foreach (var name in names)
            {
                token.ThrowIfCancellationRequested();
                var result = WindowsPortableMarkerProvider.Read(scope, root, name, authorizer, token);
                var state = result switch
                {
                    PortableMarkerReadStatus.Present => PortableMarkerState.Present,
                    PortableMarkerReadStatus.Missing => PortableMarkerState.Missing,
                    PortableMarkerReadStatus.AccessDenied => PortableMarkerState.AccessDenied,
                    PortableMarkerReadStatus.Unsupported => PortableMarkerState.Unsupported,
                    _ => PortableMarkerState.NotCollected
                };
                results.Add(new(Guid.NewGuid(), state));
            }
            return ValueTask.FromResult(new SuppliedSoftwareInventoryInputs(PortableMarkerBatch:
                new(scope, snapshot, clock.GetUtcNow(), results.AsReadOnly())));
        }, clock, reportPortableMarkerSlots: true);
        return Combine(baseline, scoped);
    }

    internal static ICollector Combine(ICollector baseline, ICollector portable) =>
        new CombinedCollector(baseline, portable);

    private sealed class CombinedCollector(ICollector baseline, ICollector portable) : ICollector
    {
        public CollectorDescriptor Descriptor => baseline.Descriptor;

        public async Task<Collection> CollectAsync(CancellationToken token)
        {
            // Use the frozen exact marker grants before the independent registry sample
            // can exhaust their window. Neither collector can broaden the other's scope.
            token.ThrowIfCancellationRequested();
            var evidence = await portable.CollectAsync(token).ConfigureAwait(false);
            token.ThrowIfCancellationRequested();
            var standard = await baseline.CollectAsync(token).ConfigureAwait(false);
            token.ThrowIfCancellationRequested();
            if (standard.Status == RunStatus.Cancelled) return standard;

            return standard with
            {
                Status = standard.Status == RunStatus.Success || evidence.Observations.Count > 0
                    ? RunStatus.Partial : standard.Status,
                Coverage = $"Registry: {standard.Status}. {standard.Coverage} Approved portable markers: {evidence.Status}. " +
                    evidence.Coverage + " Marker metadata is not proof of installation.",
                Observations = standard.Observations.Concat(evidence.Observations.Select(row =>
                    row with { Source = "Attributes-only check of explicitly approved local executable markers" })).ToArray(),
                ErrorCode = standard.ErrorCode ?? evidence.ErrorCode
            };
        }
    }
}
