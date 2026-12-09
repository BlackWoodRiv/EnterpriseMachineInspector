using EMI.Application.Analysis;
using EMI.Domain;
using EMI.Infrastructure.Windows;
using EMI.Infrastructure.Windows.Collectors;
using Entry = EMI.Infrastructure.Windows.Collectors.WindowsShareCollector.ShareEntry;
using Snapshot = EMI.Infrastructure.Windows.Collectors.WindowsShareCollector.ShareSnapshot;

internal static class WindowsShareTests
{
    internal static async Task RunAsync(Action<bool, string> check)
    {
        CheckScopedShareMetadata(check);
        var collector = new WindowsShareCollector(() => true, _ => new Snapshot(
            [new Entry("Fixture", 0), new Entry("IPC$", 0x80000003), new Entry("Future", 71)], true));
        var result = await collector.CollectAsync(default);
        Observation Find(string entity, string field) =>
            result.Observations.Single(item => item.Entity == entity && item.Field == field);

        check(result.Status == RunStatus.Partial && result.ErrorCode == "ShareInventoryLimit" &&
            Find("localShares", "observedShareCount").Value is 3,
            "Bounded inventory reports observed count and explicit truncation");
        check(Find("share:Fixture", "type").Value is "Disk" &&
            Find("share:IPC$", "type").Value is "IPC" && Find("share:IPC$", "specialShare").Value is true &&
            Find("share:IPC$", "typeCode").Value is 0x80000003u,
            "Share type flags stay separate from the base type");
        check(Find("share:Future", "type").ValueStatus == "Unresolved" &&
            result.Observations.All(item => item.Classification == DataClassification.Restricted),
            "Unknown types remain explicit and share metadata is Restricted");

        var offline = await new WindowsShareCollector(() => true, _ => new Snapshot([], false, false))
            .CollectAsync(default);
        check(offline.ErrorCode == "ShareServiceUnavailable" &&
            offline.Observations.Single() is { Value: null, ValueStatus: "NotAccessible" },
            "An unavailable service is distinct from an empty inventory");

        var emptyComplete = await new WindowsShareCollector(() => true, _ => new Snapshot([], false))
            .CollectAsync(default);
        var emptyLimited = await new WindowsShareCollector(() => true, _ => new Snapshot([], true))
            .CollectAsync(default);
        check(emptyComplete.ErrorCode is null && emptyLimited.ErrorCode == "ShareInventoryLimit" &&
            emptyComplete.Observations.Single() is { Field: "observedShareCount", Value: 0, ValueStatus: "Present" } &&
            emptyLimited.Observations.Single() is { Field: "observedShareCount", Value: 0, ValueStatus: "Present" },
            "An empty observed page retains an explicit pagination limit instead of establishing complete inventory");
        var expectedShareFields = new[] { "name", "specialShare", "type", "typeCode" };
        check(result.Observations.Where(item => item.Entity.StartsWith("share:", StringComparison.Ordinal))
            .GroupBy(item => item.Entity).All(rows =>
                rows.Select(row => row.Field).Order(StringComparer.Ordinal).SequenceEqual(expectedShareFields)),
            "A truncated local-share sample still exposes only existing name and type metadata");

        var unsupported = new WindowsShareCollector(() => false, _ => throw new InvalidOperationException());
        check((await unsupported.CollectAsync(default)).Status == RunStatus.NotSupported &&
            WindowsInventory.CreateCollectors().Single(module => module.Descriptor.Id == "24") is WindowsShareCollector,
            "Module 24 is independently registered and platform-guarded");
    }
    private static void CheckScopedShareMetadata(Action<bool, string> check)
    {
        var scope = Guid.Parse("247a0feb-42f3-4848-bccf-92397390d34b");
        var share = Guid.Parse("956e3194-b535-4029-a724-d5d37b049f6c");
        var observed = new ShareMetadataObservation(scope, share, ShareFieldEvidence.ObservedPresent,
            ShareFieldEvidence.ObservedAbsent);
        var path = ShareMetadataScope.Assess(new(scope, share, ApprovedShareFields.Path), observed);
        var description = ShareMetadataScope.Assess(new(scope, share, ApprovedShareFields.Description), observed);
        check(path == new ShareMetadataCoverage(ShareFieldCoverage.ObservedPresent, ShareFieldCoverage.NotApproved) &&
            description == new ShareMetadataCoverage(ShareFieldCoverage.NotApproved, ShareFieldCoverage.ObservedAbsent),
            "An approval for one metadata field cannot disclose presence or absence of the other field");
        var denial = ShareMetadataScope.Assess(new(scope, share, ApprovedShareFields.Path | ApprovedShareFields.Description),
            observed with { PathPresence = ShareFieldEvidence.AccessDenied, DescriptionPresence = ShareFieldEvidence.Unavailable });
        check(denial == new ShareMetadataCoverage(ShareFieldCoverage.AccessDenied, ShareFieldCoverage.Unavailable) &&
            ShareMetadataScope.Assess(new(share, scope, ApprovedShareFields.Path), observed) ==
                new ShareMetadataCoverage(ShareFieldCoverage.NotApproved, ShareFieldCoverage.NotApproved),
            "A different scope exposes neither field, and scoped access denial is not absence");
        bool rejected = false;
        try { _ = ShareMetadataScope.Assess(new(scope, share, (ApprovedShareFields)64), observed); }
        catch (ArgumentException) { rejected = true; }
        check(rejected, "Unrecognized approvals cannot broaden the share metadata allowlist");
    }

}
