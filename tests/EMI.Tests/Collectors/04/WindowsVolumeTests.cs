using EMI.Domain;
using EMI.Infrastructure.Windows;
using EMI.Infrastructure.Windows.Collectors;

internal static class WindowsVolumeTests
{
    internal static async Task RunAsync(Action<bool, string> check)
    {
        const string guid = @"\\?\Volume{d58debd1-06c4-48da-8a38-089d7bcf8eca}\";
        var fixedVolume = new WindowsVolumeCollector.VolumeProbe(@"C:\", DriveType.Fixed,
            () => "NTFS", () => "", () => guid, () => 1000L, () => 400L, () => 200L);
        var restricted = fixedVolume with { Path = @"D:\", Label = () => throw new UnauthorizedAccessException(), GuidPath = () => null };
        var unavailable = fixedVolume with { Path = @"E:\", Capacity = () => throw new IOException(), Free = () => 1500L };
        var network = fixedVolume with { Path = @"Z:\", Type = DriveType.Network,
            FileSystem = () => throw new InvalidOperationException("Network drive metadata must not be queried.") };
        var collector = new WindowsVolumeCollector(() => true, () => [fixedVolume, restricted, unavailable, network]);
        var result = await collector.CollectAsync(default);
        Observation Find(string volume, string field) =>
            result.Observations.Single(item => item.Entity == volume && item.Field == field);

        check(result.Status == RunStatus.Partial && result.Observations.All(item => item.Entity != @"Z:\"),
            "Fixed-volume scope excludes network drives");
        check(Find(@"C:\", "volumeGuidPath") is { Value: string path, Source: "GetVolumeNameForVolumeMountPointW" } && path == guid,
            "Volume GUID path retains native provenance");
        check(Find(@"C:\", "volumeLabel") is { Value: "", ValueStatus: "Present" },
            "An unlabeled volume retains its observed empty label");
        check(Find(@"C:\", "used") is { Value: 600L, Unit: "bytes", EvidenceType: "Inferred" } &&
            Find(@"C:\", "availableToCaller") is { Value: 200L, Unit: "bytes" },
            "Used bytes and caller-available space are separate");
        check(Find(@"D:\", "volumeLabel").ValueStatus == "NotAccessible" &&
            Find(@"D:\", "volumeGuidPath").ValueStatus == "NotAccessible" && Find(@"D:\", "capacity").Value is 1000L,
            "A restricted field does not discard other metrics");
        check(Find(@"E:\", "capacity").ValueStatus == "NotAccessible" &&
            result.Observations.All(item => item.Entity != @"E:\" || item.Field != "used"),
            "Used space is omitted when capacity is unavailable");

        var inconsistent = new WindowsVolumeCollector(() => true, () => [fixedVolume with { Free = () => 1100L }]);
        check((await inconsistent.CollectAsync(default)).Observations.All(item => item.Field != "used"),
            "Inconsistent samples do not generate negative used bytes");

        var unsupported = new WindowsVolumeCollector(() => false, () => throw new InvalidOperationException());
        check((await unsupported.CollectAsync(default)).Status == RunStatus.NotSupported &&
            WindowsInventory.CreateCollectors().Single(module => module.Descriptor.Id == "04") is WindowsVolumeCollector,
            "Module 04 registers a platform-guarded collector");
    }
}
