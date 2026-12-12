using EMI.Domain;
using EMI.Application;
using EMI.Application.Analysis;
using EMI.Reporting;
using EMI.Infrastructure.Windows;
using EMI.Infrastructure.Windows.Collectors;

internal static class WindowsVolumeTests
{
    private static async Task CheckNativeStorageLayoutAsync(Action<bool, string> check)
    {
        var now = DateTimeOffset.UtcNow;
        var key = Guid.NewGuid();
        string path = @"\\?\Volume{" + key.ToString("D") + @"}\";
        check(WindowsStorageLayout.VolumeKey(path) == key &&
            WindowsStorageLayout.VolumeKey(@"C:\private") is null &&
            WindowsStorageLayout.VolumeKeys(new[] { path, @"C:\", path }) is { Count: 1 },
            "Only exact volume GUID roots are used as in-memory association keys");
        check(WindowsStorageLayout.Offset(0UL) == 0 && WindowsStorageLayout.Offset("0") == 0 &&
            WindowsStorageLayout.Offset(-1) is null && WindowsStorageLayout.VolumeKeys(new string[33]) is null,
            "Zero offsets are valid, invalid offsets and over-budget path arrays remain unknown");

        var disks = new WindowsCpuDimmInventory.Sample<WindowsStorageLayout.Disk>("Observed", [new(0, 1000, 2)]);
        var partition = new WindowsStorageLayout.Partition(0, 1, 0, 400, [key]);
        var parts = new WindowsCpuDimmInventory.Sample<WindowsStorageLayout.Partition>("Observed", [partition]);
        var volumes = new WindowsCpuDimmInventory.Sample<WindowsStorageLayout.Volume>("Observed", [new(key)]);
        IReadOnlyList<Observation> Project(WindowsCpuDimmInventory.Sample<WindowsStorageLayout.Disk> d,
            WindowsCpuDimmInventory.Sample<WindowsStorageLayout.Partition> p,
            WindowsCpuDimmInventory.Sample<WindowsStorageLayout.Volume> v) =>
            WindowsStorageLayout.Project(d, p, v, now, now, now, default);
        Observation Find(IReadOnlyList<Observation> rows, string entity, string field) =>
            rows.Single(row => row.Entity == entity && row.Field == field);
        const string entity = "storage:layout:partition:1";
        var good = Project(disks, parts, volumes);
        check(Find(good, "storage:layout:disk:1", "partitionStyle").Value is "GPT" &&
            Find(good, entity, "diskAssociationState").Value is "Resolved" &&
            Find(good, entity, "diskOrdinal").Value is 1 &&
            Find(good, entity, "associatedVolumeOrdinals").Value is "1",
            "A unique disk and fitting partition extent correlate with an exact observed volume");
        check(good.All(row => !Convert.ToString(row.Value)!.Contains(key.ToString("D"), StringComparison.OrdinalIgnoreCase)) &&
            good.All(row => row.Classification == DataClassification.Restricted),
            "Raw correlation keys never enter report observations");
        var denied = Project(new("AccessDenied", []), parts, volumes);
        check(Find(denied, "storage:layout:disks", "observedRecordCount") is { Value: null, ValueStatus: "NotAccessible" } &&
            Find(denied, entity, "diskAssociationState").Value is "PartialSource" &&
            Find(denied, entity, "lengthBytes").Value is 400UL,
            "Denied disk metadata does not discard observed partition extents or manufacture a link");
        var duplicate = Project(new("Observed", [new(0, 1000, 2), new(0, 1000, 2)]), parts, volumes);
        check(Find(duplicate, entity, "diskAssociationState").Value is "DiskNotUniquelyObserved" &&
            duplicate.All(row => row.Field != "diskOrdinal"), "Duplicate disk keys cannot resolve an association");
        var overlap = Project(disks, new("Observed", [partition, new(0, 2, 300, 400, [])]), volumes);
        check(Find(overlap, entity, "diskAssociationState").Value is "OverlappingExtent" &&
            overlap.All(row => row.Field != "diskOrdinal"), "Overlapping extents are not trusted as flat layout");
        var invalid = Project(disks, new("Observed", [partition with { Offset = 999 }]), volumes);
        check(Find(invalid, entity, "diskAssociationState").Value is "InvalidOrUnverifiedExtent",
            "Extents cannot extend beyond the observed disk");
        var missing = Project(disks, parts, new("Observed", []));
        check(Find(missing, entity, "volumeAssociationState").Value is "IncompleteAssociations" &&
            missing.All(row => row.Field != "associatedVolumeOrdinals"),
            "Missing volumes do not produce guessed links");
        var stale = WindowsStorageLayout.Project(disks, parts, volumes, now, now.AddMinutes(3), now, default);
        check(Find(stale, entity, "diskAssociationState").Value is "OutsideComparisonWindow",
            "Non-atomic samples outside the comparison window cannot establish links");
        var bounded = Project(new("Observed", Enumerable.Repeat(new WindowsStorageLayout.Disk(0, 1000, 2),
            WindowsCpuDimmInventory.MaximumRows + 1).ToArray()), parts, volumes);
        check(Find(bounded, "storage:layout:disks", "inventoryCoverage").Value is "Partial" &&
            bounded.Count(row => row.Field == "partitionStyle") == WindowsCpuDimmInventory.MaximumRows,
            "Disk layout inventory retains explicit bounded coverage");
        using var cancel = new CancellationTokenSource();
        cancel.Cancel();
        bool cancelled = false;
        try { WindowsStorageLayout.Project(disks, parts, volumes, now, now, now, cancel.Token); }
        catch (OperationCanceledException) { cancelled = true; }
        check(cancelled, "Layout projection observes cancellation");
        var integrated = await new WindowsVolumeCollector(() => true, () => [], readLayout: _ => good).CollectAsync(default);
        check(integrated.Observations.Any(row => row.Field == "associatedVolumeOrdinals") &&
            integrated.Observations.Any(row => row.Field == "driveCandidateCoverage"),
            "Native layout evidence integrates independently of existing drive-letter coverage");
    }

    private static void CheckNativeStorageBacking(Action<bool, string> check)
    {
        var now = DateTimeOffset.UtcNow;
        const string disk = "MSFT_Disk.ObjectId=\"fixture-disk\"";
        const string virt = "MSFT_VirtualDisk.ObjectId=\"fixture-virtual\"";
        const string p1 = "MSFT_PhysicalDisk.ObjectId=\"fixture-physical-one\"";
        const string p2 = "MSFT_PhysicalDisk.ObjectId=\"fixture-physical-two\"";
        check(WindowsStorageBacking.Key(@"\\HOST\root\Microsoft\Windows\Storage:" + disk, "MSFT_Disk", "HOST") == disk &&
            WindowsStorageBacking.Key(@"\\OTHER\root\Microsoft\Windows\Storage:" + disk, "MSFT_Disk", "HOST") is null &&
            WindowsStorageBacking.Key(p1, "MSFT_Disk", "HOST") is null,
            "Reference keys accept only the expected class and local namespace");
        var disks = new WindowsCpuDimmInventory.Sample<WindowsStorageLayout.Disk>("Observed",
            [new(0, 1000, 2, disk, "shared-id", 8, 16)]);
        var physical = new WindowsCpuDimmInventory.Sample<WindowsStorageBacking.Physical>("Observed",
            [new(p1, "physical-one", 8, 2000, 17), new(p2, "physical-two", 8, 2000, 17)]);
        var dLinks = new WindowsCpuDimmInventory.Sample<WindowsStorageBacking.Link>("Observed", [new(virt, disk)]);
        var pLinks = new WindowsCpuDimmInventory.Sample<WindowsStorageBacking.Link>("Observed", [new(virt, p1), new(virt, p2)]);
        IReadOnlyList<Observation> Project(WindowsCpuDimmInventory.Sample<WindowsStorageLayout.Disk> d,
            WindowsCpuDimmInventory.Sample<WindowsStorageBacking.Physical> p,
            WindowsCpuDimmInventory.Sample<WindowsStorageBacking.Link> a,
            WindowsCpuDimmInventory.Sample<WindowsStorageBacking.Link> b) =>
            WindowsStorageBacking.Project(d, p, a, b, now, now, now, now, default);
        const string entity = "storage:layout:disk:1";
        Observation Find(IReadOnlyList<Observation> rows, string field) =>
            rows.Single(row => row.Entity == entity && row.Field == field);
        var resolved = Project(disks, physical, dLinks, pLinks);
        check(Find(resolved, "physicalBackingCoverage").Value is "ProviderBackingAssociations" &&
            Find(resolved, "physicalBackingOrdinals").Value is "1,2",
            "Virtual-disk provider associations connect one OS disk with two observed physical records");
        check(resolved.All(row => !Convert.ToString(row.Value)!.Contains("fixture-", StringComparison.Ordinal) &&
            !Convert.ToString(row.Value)!.Contains("shared-id", StringComparison.Ordinal)),
            "No raw provider correlation keys appear in the report");
        var partial = Project(disks, physical, dLinks, new("Observed", [new(virt, p1), new(virt, "missing")]));
        check(Find(partial, "physicalBackingCoverage").Value is "IncompleteBackingAssociations" &&
            Find(partial, "physicalBackingOrdinals").Value is "1",
            "A missing target does not manufacture a complete association");
        var denied = Project(disks, physical, dLinks, new("AccessDenied", []));
        check(Find(denied, "physicalBackingCoverage").Value is "PartialAssociationSource" &&
            denied.All(row => row.Field != "physicalBackingOrdinals"), "Denied association sources cannot prove backing");
        var ambiguous = Project(disks, physical, new("Observed", [new(virt, disk), new("other-virtual", disk)]), pLinks);
        check(Find(ambiguous, "physicalBackingCoverage").Value is "VirtualDiskNotUniquelyAssociated",
            "Ambiguous virtual disk mappings do not produce physical links");
        var directDisk = new WindowsCpuDimmInventory.Sample<WindowsStorageLayout.Disk>("Observed",
            [new(0, 2000, 2, disk, "physical-one", 8, 17)]);
        var direct = Project(directDisk, physical, new("Observed", []), new("Observed", []));
        check(Find(direct, "physicalBackingCoverage").Value is "SharedProviderIdentity" &&
            Find(direct, "physicalBackingOrdinals").Value is "1",
            "Direct provider correlation requires exact unique identity, format, size and bus");
        var raid = Project(new("Observed", [directDisk.Rows[0] with { Bus = 8 }]),
            physical, new("Observed", []), new("Observed", []));
        check(Find(raid, "physicalBackingCoverage").Value is "ControllerOrBusTopologyUnknown" &&
            raid.All(row => row.Field != "physicalBackingOrdinals"), "Opaque RAID topology is never guessed");
        var stale = WindowsStorageBacking.Project(disks, physical, dLinks, pLinks, now, now,
            now.AddMinutes(3), now, default);
        check(Find(stale, "physicalBackingCoverage").Value is "OutsideComparisonWindow", "Stale association evidence is rejected");
        var duplicate = Project(disks, new("Observed", [physical.Rows[0], physical.Rows[0], physical.Rows[1]]),
            dLinks, pLinks);
        check(Find(duplicate, "physicalBackingCoverage").Value is "IncompleteBackingAssociations" &&
            Find(duplicate, "physicalBackingOrdinals").Value is "3", "Duplicate provider keys remain unresolved");
    }

    private static void CheckNativeVolumePosture(Action<bool, string> check)
    {
        var now = DateTimeOffset.UtcNow;
        var key = Guid.NewGuid();
        var volumes = new WindowsCpuDimmInventory.Sample<WindowsStorageLayout.Volume>("Observed", [new(key, "NTFS")]);
        var part = new WindowsStorageLayout.Partition(0, 1, 0, 1000, [key], false);
        var partitions = new WindowsCpuDimmInventory.Sample<WindowsStorageLayout.Partition>("Observed", [part]);
        var protection = new WindowsCpuDimmInventory.Sample<WindowsVolumePosture.Protection>("Observed", [new(key, 1)]);
        IReadOnlyList<Observation> Project(WindowsCpuDimmInventory.Sample<WindowsStorageLayout.Volume> v,
            WindowsCpuDimmInventory.Sample<WindowsStorageLayout.Partition> p,
            WindowsCpuDimmInventory.Sample<WindowsVolumePosture.Protection> b) =>
            WindowsVolumePosture.Project(v, p, b, now, now, now, default);
        const string entity = "storage:layout:volume:1";
        Observation Find(IReadOnlyList<Observation> rows, string field) =>
            rows.Single(row => row.Entity == entity && row.Field == field);
        var ok = Project(volumes, partitions, protection);
        check(Find(ok, "observedFileSystem").Value is "NTFS" &&
            Find(ok, "associatedPartitionOnlineState").Value is "Online" &&
            Find(ok, "bitLockerProtectionState").Value is "On",
            "Independent filesystem, partition and protection observations correlate by exact local volume key");
        var off = Project(volumes, new("Observed", [part with { Offline = true }]), new("Observed", [new(key, 0)]));
        check(Find(off, "associatedPartitionOnlineState").Value is "Offline" &&
            Find(off, "bitLockerProtectionState").Value is "Off" &&
            Find(off, "bitLockerConversionState") is { Value: null, ValueStatus: "NotCollected" },
            "Protection off does not infer a decrypted or suspended state");
        var denied = Project(volumes, new("AccessDenied", []), new("AccessDenied", []));
        check(Find(denied, "observedFileSystem").Value is "NTFS" &&
            Find(denied, "associatedPartitionOnlineState") is { Value: null, ValueStatus: "NotAccessible" } &&
            Find(denied, "bitLockerProtectionState") is { Value: null, ValueStatus: "NotAccessible" },
            "Denied independent sources preserve filesystem evidence");
        var unknown = Project(volumes, new("Observed", [part with { Offline = null }]), new("Observed", [new(key, 2)]));
        check(Find(unknown, "associatedPartitionOnlineState").ValueStatus == "Unresolved" &&
            Find(unknown, "bitLockerProtectionState").ValueStatus == "Unresolved",
            "Unknown provider values are not interpreted as online or unprotected");
        var mixed = Project(volumes, new("Observed", [part, part with { Number = 2, Offline = true }]), protection);
        check(Find(mixed, "associatedPartitionOnlineState") is { Value: null, ValueStatus: "MixedPartitionState" },
            "Mixed partition states do not imply volume accessibility");
        var duplicate = Project(volumes, new("Observed", [part, part]), new("Observed", [new(key, 1), new(key, 0)]));
        check(Find(duplicate, "associatedPartitionOnlineState").ValueStatus == "AmbiguousPartition" &&
            Find(duplicate, "bitLockerProtectionState").ValueStatus == "AmbiguousProtectionRecord",
            "Duplicate source keys cannot manufacture certainty");
        var absent = Project(volumes, new("Observed", []), new("Observed", []));
        check(Find(absent, "bitLockerProtectionState").ValueStatus == "NotObserved" &&
            Find(absent, "associatedPartitionOnlineState").ValueStatus == "NoAssociatedPartition",
            "A missing record is not proof of unsupported protection or offline status");
        var stale = WindowsVolumePosture.Project(volumes, partitions, protection, now, now.AddMinutes(3), now, default);
        check(Find(stale, "associatedPartitionOnlineState").ValueStatus == "OutsideComparisonWindow" &&
            Find(stale, "bitLockerProtectionState").Value is "On", "Staleness affects only the associated source");
        check(ok.All(row => !Convert.ToString(row.Value)!.Contains(key.ToString("D"), StringComparison.OrdinalIgnoreCase)) &&
            WindowsVolumePosture.FileSystem("private/path") is null && WindowsVolumePosture.FileSystem("ReFS") == "REFS",
            "No raw volume keys or arbitrary filesystem path strings are exported");
        var bounded = Project(volumes, partitions, new("Observed",
            Enumerable.Repeat(new WindowsVolumePosture.Protection(key, 1), WindowsCpuDimmInventory.MaximumRows + 1).ToArray()));
        check(Find(bounded, "bitLockerProtectionState").ValueStatus == "PartialSource",
            "Over-budget protection source cannot claim complete coverage");
        var availability = new WindowsCpuDimmInventory.Sample<WindowsVolumePosture.Availability>("Observed", [new(key, 3)]);
        var current = WindowsVolumePosture.Project(volumes, partitions, new("Observed", [new(key, 0, 1)]),
            now, now, now, default, availability, now);
        check(Find(current, "volumeAvailability").Value is "RunningOrFullPower" &&
            Find(current, "volumeOnlineState").Value is "RunningReported" &&
            Find(current, "bitLockerProtectionState").Value is "Off" &&
            Find(current, "bitLockerConversionState").Value is "FullyEncrypted",
            "Provider running state and protection off with encrypted conversion remain independent");
        var offline = WindowsVolumePosture.Project(volumes, partitions, new("Observed", [new(key, 2, 0)]),
            now, now, now, default, new("Observed", [new(key, 8)]), now);
        check(Find(offline, "volumeOnlineState").Value is "OfflineReported" &&
            Find(offline, "bitLockerProtectionState").ValueStatus == "Unresolved" &&
            Find(offline, "bitLockerConversionState").Value is "FullyDecrypted",
            "Explicit offline and valid conversion survive unknown protection; partition state does not override them");
        var notReady = WindowsVolumePosture.Project(volumes, partitions, protection,
            now, now, now, default, new("Observed", [new(key, 19)]), now);
        check(Find(notReady, "volumeAvailability").Value is "NotReady" &&
            Find(notReady, "volumeOnlineState").ValueStatus == "Unresolved",
            "Not-ready is not interpreted as offline");
        var unavailable = WindowsVolumePosture.Project(volumes, partitions, protection,
            now, now, now, default, new("AccessDenied", []), now);
        check(Find(unavailable, "volumeOnlineState").ValueStatus == "NotAccessible" &&
            Find(unavailable, "associatedPartitionOnlineState").Value is "Online",
            "Independent availability denial does not erase partition evidence");
        var old = WindowsVolumePosture.Project(volumes, partitions, protection,
            now, now, now, default, availability, now.AddMinutes(3));
        check(Find(old, "volumeAvailability").ValueStatus == "OutsideComparisonWindow",
            "Stale availability cannot establish volume state");
        var ambiguous = WindowsVolumePosture.Project(volumes, partitions, protection,
            now, now, now, default, new("Observed", [new(key, 3), new(key, 8)]), now);
        check(Find(ambiguous, "volumeAvailability").ValueStatus == "AmbiguousAvailabilityRecord",
            "Duplicate availability records are not guessed");
        check(WindowsVolumePosture.ConversionLabel(2) == "Encrypting" &&
            WindowsVolumePosture.ConversionLabel(3) == "Decrypting" &&
            WindowsVolumePosture.ConversionLabel(4) == "EncryptionPaused" &&
            WindowsVolumePosture.ConversionLabel(5) == "DecryptionPaused" &&
            WindowsVolumePosture.ConversionLabel(6) is null && WindowsVolumePosture.AvailabilityLabel(2) is null,
            "Provider code tables preserve direction and unknown values");
    }

    private static async Task CheckNativeStorageActivityAsync(Action<bool, string> check)
    {
        var now = DateTimeOffset.UtcNow;
        var start = new WindowsStorageActivity.Counter("fixture-instance", 1000, 1000, 100, 200, 10, 4, 1);
        var end = start with { Timestamp = 2000, Read = 1100, Write = 200, Timer = 30, Transfers = 6, Queue = 0 };
        var first = new WindowsCpuDimmInventory.Sample<WindowsStorageActivity.Counter>("Observed", [start]);
        var last = new WindowsCpuDimmInventory.Sample<WindowsStorageActivity.Counter>("Observed", [end]);
        var snapshots = new WindowsCpuDimmInventory.Sample<WindowsStorageActivity.Snapshot>("Observed",
            [new(now.AddDays(-1), true, false), new(now.AddDays(1), null, true)]);
        IReadOnlyList<Observation> Project(WindowsCpuDimmInventory.Sample<WindowsStorageActivity.Counter> a,
            WindowsCpuDimmInventory.Sample<WindowsStorageActivity.Counter> b,
            WindowsCpuDimmInventory.Sample<WindowsStorageActivity.Snapshot> s) =>
            WindowsStorageActivity.Project(a, b, s, now, now, default);
        Observation Find(IReadOnlyList<Observation> rows, string entity, string field) =>
            rows.Single(row => row.Entity == entity && row.Field == field);
        const string id = "storage:activity:counter:1";
        var good = Project(first, last, snapshots);
        check(Find(good, id, "sampleSeconds").Value is 1m &&
            Find(good, id, "readBytesPerSecond").Value is 1000m &&
            Find(good, id, "writeBytesPerSecond").Value is 0m &&
            Find(good, id, "averageTransferLatencyMilliseconds").Value is 10m &&
            Find(good, id, "currentQueueLength").Value is 0UL,
            "Raw counter deltas preserve idle zero and use provider frequency for latency");
        var reset = Project(first, new("Observed", [end with { Read = 1, Transfers = 1 }]), snapshots);
        check(Find(reset, id, "readBytesPerSecond").ValueStatus == "MissingOrResetCounter" &&
            Find(reset, id, "averageTransferLatencyMilliseconds").Value is null &&
            Find(reset, id, "writeBytesPerSecond").Value is 0m, "Reset counters do not erase independent valid samples");
        var idle = Project(first, new("Observed", [end with { Transfers = 4, Timer = 10 }]), snapshots);
        check(Find(idle, id, "averageTransferLatencyMilliseconds") is { Value: null, ValueStatus: "NoTransfers" },
            "No transfers cannot establish zero latency");
        var invalid = Project(first, new("Observed", [end with { Timestamp = 1000 }]), snapshots);
        check(Find(invalid, id, "windowCoverage").Value is "InvalidCounterWindow" &&
            Find(invalid, id, "currentQueueLength").Value is 0UL, "Invalid time window preserves point queue evidence");
        var renamed = Project(first, new("Observed", [end with { Instance = "other" }]), snapshots);
        check(Find(renamed, id, "windowCoverage").Value is "InstanceNotUniquelyMatched" &&
            Find(renamed, id, "readBytesPerSecond").Value is null, "Changed instance names cannot establish a counter interval");
        var denied = Project(new("AccessDenied", []), last, new("AccessDenied", []));
        check(Find(denied, id, "windowCoverage").Value is "PartialSource" &&
            Find(denied, "storage:activity:snapshots", "observedSnapshotCount") is { Value: null, ValueStatus: "NotAccessible" },
            "Denied providers cannot manufacture rates or zero snapshots");
        check(Find(good, "storage:activity:snapshots", "observedSnapshotCount").Value is 2 &&
            Find(good, "storage:activity:snapshot:1", "persistent").Value is true &&
            Find(good, "storage:activity:snapshot:2", "createdUtc").Value is null &&
            good.All(row => !Convert.ToString(row.Value)!.Contains("fixture-instance", StringComparison.Ordinal)),
            "Existing snapshot metadata excludes invalid future dates and raw instance names");
        check(WindowsStorageActivity.ParseDate("20261212090000.000000+120") ==
            new DateTimeOffset(2026, 12, 12, 7, 0, 0, TimeSpan.Zero) &&
            WindowsStorageActivity.ParseDate("20261212090000.000000+***") is null &&
            WindowsStorageActivity.Unsigned("0") == 0 && WindowsStorageActivity.Unsigned(-1) is null,
            "DMTF time and unsigned provider data are validated without guessing");
        var bounded = Project(first, last, new("Observed", Enumerable.Repeat(
            new WindowsStorageActivity.Snapshot(null, null, null), WindowsCpuDimmInventory.MaximumRows + 1).ToArray()));
        check(Find(bounded, "storage:activity:snapshots", "inventoryCoverage").Value is "Partial" &&
            bounded.Count(row => row.Field == "persistent") == WindowsCpuDimmInventory.MaximumRows,
            "Over-budget existing metadata is bounded and partial");
        using var cancel = new CancellationTokenSource();
        cancel.Cancel();
        bool cancelled = false;
        try { WindowsStorageActivity.Project(first, last, snapshots, now, now, cancel.Token); }
        catch (OperationCanceledException) { cancelled = true; }
        check(cancelled, "Activity projection observes cancellation");
        var integrated = await new WindowsVolumeCollector(() => true, () => [],
            readActivity: _ => Task.FromResult(good)).CollectAsync(default);
        check(integrated.Observations.Any(row => row.Field == "averageTransferLatencyMilliseconds") &&
            integrated.Observations.Any(row => row.Field == "driveCandidateCoverage"),
            "Activity collector integrates with existing volume metadata");
    }

    internal static async Task RunAsync(Action<bool, string> check)
    {
        CheckApprovedStorageTopology(check);
        CheckApprovedVolumeMounts(check);
        await CheckNativeVolumeMountsAsync(check);
        await CheckNativeStorageLayoutAsync(check);
        CheckNativeStorageBacking(check);
        CheckNativeVolumePosture(check);
        await CheckNativeStorageActivityAsync(check);
        await CheckScopedStorageScan(check);
        CheckApprovedVolumeProtection(check);
        CheckApprovedStorageActivity(check);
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
        Func<object?> notAllowed = () => throw new InvalidOperationException("Non-fixed root details must not be read.");
        var external = new WindowsVolumeCollector.VolumeProbe(@"F:\", DriveType.Removable,
            notAllowed, notAllowed, notAllowed, notAllowed, notAllowed, notAllowed,
            () => throw new InvalidOperationException(), () => throw new InvalidOperationException(),
            () => throw new InvalidOperationException());
        var listed = await new WindowsVolumeCollector(() => true, () =>
            [fixedVolume, external, external with { Path = @"G:\", Type = DriveType.CDRom },
             external with { Path = @"Z:\", Type = DriveType.Network }]).CollectAsync(default);
        check(listed.Observations.Any(item => item is { Field: "listedDriveLetterCount", Value: 4 }) &&
            listed.Observations.Any(item => item is { Entity: "storage:driveLetter:Z", Field: "listedDriveType", Value: "Network" }) &&
            listed.Observations.Any(item => item is { Entity: "storage:driveLetter:F", Field: "listedDriveType", Value: "Removable" }) &&
            listed.Observations.Any(item => item is { Entity: "storage:driveLetter:G", Field: "driveDetailScope", Value: "ListOnlyNoRootAccess" }) &&
            listed.Observations.Where(item => item.Field == "capacity").Count() == 1,
            "The inventory includes mapped, optical and removable drive letters without opening their roots.");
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

        var readiness = await new WindowsVolumeCollector(() => true, () =>
            [fixedVolume with { ReadRootReady = () => true },
                restricted with { ReadRootReady = () => false },
                unavailable with { ReadRootReady = () => throw new UnauthorizedAccessException() },
                network with { ReadRootReady = () => throw new InvalidOperationException("Network readiness not allowed.") }])
            .CollectAsync(default);
        Observation ReadyField(string scope, string field) =>
            readiness.Observations.Single(item => item.Entity == scope && item.Field == field);
        check(ReadyField(fixedVolume.Path, "driveRootReady") is
                { Value: true, ValueStatus: "Present", Source: "System.IO.DriveInfo.IsReady" } &&
            ReadyField(restricted.Path, "driveRootReady") is { Value: false, ValueStatus: "Present" } &&
            ReadyField(unavailable.Path, "driveRootReady") is { Value: null, ValueStatus: "NotAccessible" } &&
            Find(fixedVolume.Path, "driveRootReady") is { Value: null, ValueStatus: "NotCollected" },
            "Fixed drive readiness preserves true, false, access denial and no observation without accessing network roots");
        check(readiness.Observations.Where(item =>
                item.Field is "volumeOnlineState" or "bitLockerProtectionState").Count() == 6 &&
            readiness.Observations.Where(item =>
                item.Field is "volumeOnlineState" or "bitLockerProtectionState").All(item =>
                item is { Value: null, ValueStatus: "NotCollected", EvidenceType: "NotChecked" }),
            "Ready and non-ready roots cannot infer volume state or BitLocker protection");

        var inconsistent = new WindowsVolumeCollector(() => true, () => [fixedVolume with { Free = () => 1100L }]);
        check((await inconsistent.CollectAsync(default)).Observations.All(item => item.Field != "used"),
            "Inconsistent samples do not generate negative used bytes");

        check(Find(fixedVolume.Path, "freeGiB") is
                { Value: double freeGiB, Unit: "GiB", ValueStatus: "Present", EvidenceType: "Inferred" } &&
            freeGiB == 400d / 1_073_741_824d &&
            Find(fixedVolume.Path, "freePercent") is { Value: 40d, Unit: "percent", ValueStatus: "Present" } &&
            Find(unavailable.Path, "freeGiB") is { Value: null, ValueStatus: "Unresolved" },
            "Gibibytes and percentage come from comparable total capacity and free evidence, not caller quota");
        foreach (long free in new long[] { 0, 1000, 1001 })
        {
            var projection = await new WindowsVolumeCollector(() => true, () =>
                [fixedVolume with { Free = () => free }]).CollectAsync(default);
            var pct = projection.Observations.Single(item => item.Field == "freePercent");
            var expected = free is 0 or 1000 ? (double?)free / 10 : null;
            check(Equals(pct.Value, expected) && pct.ValueStatus == (expected.HasValue ? "Present" : "Unresolved"),
                "Zero and complete free capacity are valid; contradictory capacity does not produce a percentage");
        }

        var crossSource = await new WindowsVolumeCollector(() => true, () =>
        [
            fixedVolume with { Path = "caller-exceeds-total", AvailableToCaller = () => 1200L },
            fixedVolume with { Path = "total-free-exceeds-total", Free = () => 1100L, AvailableToCaller = () => 50L }
        ]).CollectAsync(default);
        Observation CrossField(string volume, string field) =>
            crossSource.Observations.Single(item => item.Entity == volume && item.Field == field);
        check(CrossField("caller-exceeds-total", "availableToCaller") is { Value: 1200L, Unit: "bytes" } &&
            CrossField("caller-exceeds-total", "capacityEvidence").Value is "Comparable" &&
            CrossField("caller-exceeds-total", "used").Value is 600L,
            "The caller quota sample stays independent of used bytes derived from capacity and total free");
        check(CrossField("total-free-exceeds-total", "availableToCaller").Value is 50L &&
            CrossField("total-free-exceeds-total", "capacityEvidence").Value is "Inconsistent" &&
            crossSource.Observations.All(item => item.Entity != "total-free-exceeds-total" || item.Field != "used"),
            "A caller quota sample does not repair conflicting capacity and total free evidence");

        check(Find("storage:fixedDriveLetters", "driveCandidateCoverage").Value is "Complete" &&
            Find("storage:fixedDriveLetters", "driveCandidatesSampled").Value is 4 &&
            Find("storage:fixedDriveLetters", "fixedDriveLettersSampled").Value is 3,
            "Candidate enumeration coverage is separate from individual field access");
        var empty = await new WindowsVolumeCollector(() => true, () => []).CollectAsync(default);
        check(empty.Observations.Any(item => item.Field == "driveCandidateCoverage" && item.Value is "Complete") &&
            empty.Observations.Any(item => item.Field == "fixedDriveLettersSampled" && item.Value is 0),
            "An actually empty candidate list is distinguished from inaccessible enumeration");

        IEnumerable<WindowsVolumeCollector.VolumeProbe> Interrupted()
        {
            yield return fixedVolume;
            throw new UnauthorizedAccessException("synthetic access denial");
        }
        var interrupted = await new WindowsVolumeCollector(() => true, Interrupted).CollectAsync(default);
        check(interrupted.Observations.Any(item => item.Field == "driveCandidateCoverage" && item.Value is "NotAccessible") &&
            interrupted.Observations.Any(item => item.Field == "capacity" && item.Value is 1000L),
            "Enumeration access denial preserves already discovered fixed volumes");

        var visited = 0;
        IEnumerable<WindowsVolumeCollector.VolumeProbe> Oversized()
        {
            for (var index = 0; index < 32; index++)
            {
                visited++;
                yield return index < WindowsVolumeCollector.MaximumDriveCandidates ? network : network with
                {
                    Type = DriveType.Fixed,
                    FileSystem = () => throw new InvalidOperationException("Lookahead fields must not be queried.")
                };
            }
        }
        var bounded = await new WindowsVolumeCollector(() => true, Oversized).CollectAsync(default);
        check(visited == WindowsVolumeCollector.MaximumDriveCandidates + 1 &&
            bounded.Observations.Any(item => item.Field == "driveCandidateCoverage" && item.Value is "Truncated") &&
            bounded.Observations.Any(item => item.Field == "driveCandidatesSampled" && item.Value is 26),
            "Oversized provider is bounded to 26 samples plus one detection step");

        using var cancellation = new CancellationTokenSource();
        IEnumerable<WindowsVolumeCollector.VolumeProbe> Cancelled()
        {
            cancellation.Cancel();
            yield return fixedVolume with
            {
                FileSystem = () => throw new InvalidOperationException("Cancelled sampling must not query metadata.")
            };
        }
        try
        {
            await new WindowsVolumeCollector(() => true, Cancelled).CollectAsync(cancellation.Token);
            check(false, "Cancelled drive candidate sampling should propagate cancellation");
        }
        catch (OperationCanceledException ex)
        {
            check(ex.CancellationToken == cancellation.Token, "Drive candidate cancellation propagates its token");
        }

        var twoCoverageKinds = await new WindowsVolumeCollector(() => true, () =>
            [fixedVolume, restricted with { FileSystem = () => throw new UnauthorizedAccessException() },
                unavailable with { FileSystem = () => "" }, network]).CollectAsync(default);
        Observation ScopeField(string field) => twoCoverageKinds.Observations.Single(item =>
            item.Entity == "storage:fixedDriveLetters" && item.Field == field);
        check(ScopeField("fileSystemsReported") is { Value: 1, Unit: "count", EvidenceType: "Inferred" } &&
            ScopeField("fileSystemsUnavailable").Value is 2 &&
            ScopeField("positiveCapacitiesReported").Value is 2 &&
            ScopeField("positiveCapacitiesUnavailable").Value is 1,
            "Filesystem and positive capacity coverage have separate counts over the same fixed-drive sample");
        check(bounded.Observations.Single(item => item.Field == "fileSystemsReported").Value is 0 &&
            bounded.Observations.Single(item => item.Field == "driveCandidateCoverage").Value is "Truncated",
            "A zero sampled filesystem count does not turn truncated enumeration into complete coverage");
        check(Find(fixedVolume.Path, "capacityEvidence") is { Value: "Comparable", EvidenceType: "Inferred" } &&
            Find(unavailable.Path, "capacityEvidence").Value is "Incomplete" &&
            (await inconsistent.CollectAsync(default)).Observations.Single(item =>
                item.Field == "capacityEvidence").Value is "Inconsistent",
            "The report distinguishes available capacity pairs from unavailable or conflicting samples");
        var zeroCapacity = await new WindowsVolumeCollector(() => true, () =>
            [fixedVolume with { Capacity = () => 0L, Free = () => 0L }]).CollectAsync(default);
        check(zeroCapacity.Observations.Single(item => item.Field == "capacityEvidence").Value is "Inconsistent" &&
            !zeroCapacity.Observations.Any(item => item.Field == "used"),
            "A zero-capacity fixed-volume sample does not yield invented zero usage");

        var capabilityFixture = await new WindowsVolumeCollector(() => true, () =>
        [
            fixedVolume with { ReadFileSystemFlags = () => 0x00000004u | 0x00000040u },
            restricted with { ReadFileSystemFlags = () => throw new UnauthorizedAccessException() },
            network with { ReadFileSystemFlags = () => throw new InvalidOperationException("Nonfixed volumes must not be queried.") }
        ]).CollectAsync(default);
        Observation Capability(string drive, string field) => capabilityFixture.Observations.Single(item =>
            item.Entity == drive && item.Field == field);
        check(Capability(fixedVolume.Path, "fileSystemSupportsUnicodeNames") is
                { Value: true, ValueStatus: "Present", Source: "GetVolumeInformationW.lpFileSystemFlags" } &&
            Capability(fixedVolume.Path, "fileSystemSupportsSparseFiles").Value is true &&
            Capability(fixedVolume.Path, "fileSystemSupportsFileCompression").Value is false &&
            Capability(restricted.Path, "fileSystemSupportsFileCompression") is { Value: null, ValueStatus: "NotAccessible" } &&
            Find(fixedVolume.Path, "fileSystemSupportsFileCompression") is { Value: null, ValueStatus: "NotCollected" },
            "File-system capability bits distinguish present, explicit false, unreadable, and uncollected without accessing files");

        check(capabilityFixture.Observations.Single(item => item.Field == "volumesWithFileSystemFlags") is
                { Value: 1, Unit: "count", EvidenceType: "Inferred" } &&
            capabilityFixture.Observations.Single(item => item.Field == "volumesWithUnreadableFileSystemFlags").Value is 1 &&
            capabilityFixture.Observations.Single(item => item.Field == "volumesWithoutFileSystemFlagProbe").Value is 0 &&
            Find("storage:fixedDriveLetters", "volumesWithoutFileSystemFlagProbe").Value is 3,
            "Aggregate counts distinguish a completed flag read, unreadable flags and absent probes exactly once per fixed volume");

        int readChecks = 0;
        var intersections = await new WindowsVolumeCollector(() => true, () =>
        [
            fixedVolume with { FileSystem = () => { readChecks++; return "NTFS"; }, Capacity = () => { readChecks++; return 100L; } },
            restricted with { FileSystem = () => "NTFS", Capacity = () => 0L },
            unavailable with { FileSystem = () => throw new UnauthorizedAccessException(), Capacity = () => 100L },
            fixedVolume with { Path = "other", FileSystem = () => " ", Capacity = () => throw new IOException() },
            network
        ]).CollectAsync(default);
        int Intersection(string field) => (int)intersections.Observations.Single(item =>
            item.Entity == "storage:fixedDriveLetters" && item.Field == field).Value!;
        check(new[] { "volumesWithFileSystemAndPositiveCapacity", "volumesWithFileSystemOnly",
                "volumesWithPositiveCapacityOnly", "volumesWithoutFileSystemOrPositiveCapacity" }
                .All(field => Intersection(field) == 1) &&
            Intersection("fixedDriveLettersSampled") == 4 && readChecks == 2,
            "The four storage coverage buckets partition the fixed-drive sample without repeating metadata reads");

        var memoryGeometry = await new WindowsVolumeCollector(() => true, () =>
        [
            fixedVolume with { Path = "geometry-not-requested", ReadAllocationGeometry = null },
            fixedVolume with { Path = "geometry-native-no-result", ReadAllocationGeometry = () => null },
            fixedVolume with { Path = "geometry-failed-read", ReadAllocationGeometry = () => throw new IOException() }
        ]).CollectAsync(default);
        var geometryFields = memoryGeometry.Observations.Where(item => item.Field == "allocationUnitBytes").ToArray();
        check(geometryFields.Length == 3 && geometryFields.All(item => item.Value is null && item.Unit == "bytes") &&
            geometryFields.Single(item => item.Entity == "geometry-not-requested").ValueStatus == "NotCollected" &&
            geometryFields.Single(item => item.Entity == "geometry-native-no-result").ValueStatus == "NotAccessible" &&
            geometryFields.Single(item => item.Entity == "geometry-failed-read").ValueStatus == "NotAccessible",
            "A native probe without usable geometry is unavailable, not an unrequested probe or a zero allocation unit");
        check(memoryGeometry.Observations.Single(item => item.Field == "allocationUnitNotAccessibleVolumeCount").Value is 2 &&
            memoryGeometry.Observations.Single(item => item.Field == "allocationUnitNotCollectedVolumeCount").Value is 1,
            "The volume summary keeps unavailable geometry separate from geometry that was never requested");

        var allocation = await new WindowsVolumeCollector(() => true, () =>
        [
            fixedVolume with { ReadAllocationGeometry = () => (8, 512) },
            restricted with { ReadAllocationGeometry = () => throw new UnauthorizedAccessException() },
            unavailable with { ReadAllocationGeometry = () => (0, 512) },
            fixedVolume with { Path = "unprobed" },
            network with { ReadAllocationGeometry = () => throw new InvalidOperationException("Nonfixed geometry read.") }
        ]).CollectAsync(default);
        var allocationRows = allocation.Observations.Where(item => item.Field == "allocationUnitBytes").ToArray();
        check(allocationRows.Length == 4 &&
            allocationRows.Single(item => item.Entity == fixedVolume.Path) is { Value: 4096UL, Unit: "bytes", EvidenceType: "Inferred" } &&
            allocationRows.Single(item => item.Entity == restricted.Path) is { Value: null, ValueStatus: "NotAccessible" } &&
            allocationRows.Single(item => item.Entity == unavailable.Path) is { Value: null, ValueStatus: "Unresolved" } &&
            allocationRows.Single(item => item.Entity == "unprobed") is { Value: null, ValueStatus: "NotCollected" },
            "Allocation units use only positive geometry and retain denied, unavailable, and uncollected states for fixed roots");
        check(new[] { "Present", "NotAccessible", "Unresolved", "NotCollected" }.All(status =>
            allocation.Observations.Single(item => item.Entity == "storage:fixedDriveLetters" &&
                item.Field == "allocationUnit" + status + "VolumeCount").Value is 1),
            "Allocation-unit coverage partitions the bounded fixed-root sample");

        var unsupported = new WindowsVolumeCollector(() => false, () => throw new InvalidOperationException());
        check((await unsupported.CollectAsync(default)).Status == RunStatus.NotSupported &&
            WindowsInventory.CreateCollectors().Single(module => module.Descriptor.Id == "04") is WindowsVolumeCollector,
            "Module 04 registers a platform-guarded collector");
    }

    private static void CheckApprovedStorageTopology(Action<bool, string> check)
    {
        Guid scope = Guid.NewGuid(), snapshot = Guid.NewGuid(), disk1 = Guid.NewGuid(), disk2 = Guid.NewGuid(),
            first = Guid.NewGuid(), second = Guid.NewGuid(), volume = Guid.NewGuid(), foreign = Guid.NewGuid();
        var now = new DateTimeOffset(2026, 12, 9, 20, 0, 0, TimeSpan.FromHours(3.5));
        var approved = new ApprovedStorageTopologyScope(scope, snapshot, [disk1, disk2], [first, second], [volume]);
        var disks = new SuppliedStorageCapture<SuppliedStorageDisk>(scope, snapshot, now, SuppliedStorageCoverage.Complete,
            [new(disk1, SuppliedStorageKind.Physical, 1024), new(disk2, SuppliedStorageKind.Virtual, 4096)]);
        var partitions = new SuppliedStorageCapture<SuppliedStoragePartition>(scope, snapshot, now, SuppliedStorageCoverage.Complete,
            [new(first, disk1, 200, 300), new(second, disk2, 1000, 1024)]);
        var links = new SuppliedStorageCapture<SuppliedStorageVolumeLink>(scope, snapshot, now, SuppliedStorageCoverage.Complete,
            [new(volume, first), new(volume, second), new(volume, first), new(foreign, foreign)]);
        Collection Project(SuppliedStorageCapture<SuppliedStorageDisk>? d, SuppliedStorageCapture<SuppliedStoragePartition>? p,
            SuppliedStorageCapture<SuppliedStorageVolumeLink>? v) => ApprovedStorageTopologyReport.Project(approved, now, d, p, v);
        Observation Get(Collection report, string suffix, string field) =>
            report.Observations.Single(item => item.Entity.EndsWith(suffix, StringComparison.Ordinal) && item.Field == field);

        var valid = Project(disks, partitions, links);
        check(valid.Status == RunStatus.Success && Get(valid, ".disk:1", "diskKind").Value is "Physical" &&
            Get(valid, ".disk:2", "diskKind").Value is "Virtual" &&
            Get(valid, ".partition:2", "diskOrdinal").Value is 2 &&
            Get(valid, ".volume:1", "associatedPartitionOrdinals").Value is "1,2" &&
            valid.Observations.All(item => item.ObservedAtUtc.Offset == TimeSpan.Zero),
            "Approved volume evidence can span independently identified physical and virtual disk extents.");
        var overlaps = Project(disks, partitions with { Rows = [partitions.Rows[0], new(second, disk1, 300, 128)] }, links);
        var overflow = Project(disks, partitions with { Rows = [new(first, disk1, 1, ulong.MaxValue), partitions.Rows[1]] }, links);
        check(overlaps.Status == RunStatus.Partial &&
            Get(overlaps, ".partition:1", "partitionState").Value is "OverlappingExtent" &&
            Get(overlaps, ".partition:2", "partitionState").Value is "OverlappingExtent" &&
            Get(overflow, ".partition:1", "partitionState").Value is "ExtentOutsideDisk" &&
            Get(overflow, ".volume:1", "associatedPartitionOrdinals").Value is "2",
            "Overlapping and overflow-sized extents cannot resolve into a volume layout.");
        var denied = Project(disks, partitions, links with { Coverage = SuppliedStorageCoverage.AccessDenied, Rows = [] });
        var empty = Project(disks, partitions, links with { Rows = [] });
        check(denied.Status == RunStatus.Partial && Get(denied, ".volume:1", "volumeAssociationState").Value is "AccessDenied" &&
            !denied.Observations.Any(item => item.Field == "associatedPartitionOrdinals") &&
            empty.Status == RunStatus.Success && Get(empty, ".volume:1", "volumeAssociationState").Value is "NoAssociationsInCompleteScope",
            "Denied volume evidence cannot be treated as an observed empty source.");
        var datedPartition = Project(disks, partitions with { ObservedAt = now.AddMinutes(-11) }, links);
        var datedLink = Project(disks, partitions, links with { ObservedAt = now.AddMinutes(-11) });
        check(Get(datedPartition, ".partition:1", "partitionState").Value is "OutsideComparisonWindow" &&
            Get(datedLink, ".volume:1", "volumeAssociationState").Value is "OutsideComparisonWindow" &&
            datedLink.Observations.All(item => item.Field != "associatedPartitionOrdinals"),
            "The same snapshot reference does not override the time window for comparing supplied sources.");
        var foreignDisk = Project(disks with { Snapshot = foreign }, partitions, links);
        check(Get(foreignDisk, "approvedTopology", "diskCoverage").Value is "ScopeMismatch" &&
            Get(foreignDisk, ".partition:1", "partitionState").Value is "DiskNotVerified" &&
            Get(foreignDisk, ".volume:1", "unresolvedAssociationCount").Value is 2,
            "Foreign snapshots do not substantiate same-scope partitions or their dependent volumes.");
        check(Get(foreignDisk, ".partition:1", "suppliedOffsetBytes").Value is 200UL &&
            Get(foreignDisk, ".partition:1", "suppliedLengthBytes").Value is 300UL &&
            Get(foreignDisk, ".volume:1", "suppliedApprovedAssociationCount").Value is 2 &&
            foreignDisk.Observations.All(item => item.Field is not ("diskOrdinal" or "associatedPartitionOrdinals")),
            "Missing disk verification retains valid supplied extent and association evidence without resolving the layout.");
        var unverifiedOverflow = Project(null,
            partitions with { Rows = [new(first, disk1, 1, ulong.MaxValue), partitions.Rows[1]] }, links);
        check(unverifiedOverflow.Observations.All(item => item.Entity != "storage.approvedTopology.partition:1" ||
            item.Field != "suppliedLengthBytes"),
            "A missing disk capture cannot permit an overflowing extent to appear even as unverified evidence.");

        var destination = Directory.CreateTempSubdirectory("emi-approved-storage-layout-");
        try
        {
            var scan = new ScanReport("0.1.0", "0.1.0", Guid.NewGuid(), "fixture", "custom", now, now, valid.Status,
                [new(Guid.NewGuid(), new("04", "Storage"), now, now, 0, valid)]);
            ReportWriter.Write(scan, destination);
            var validation = ReportValidator.LoadSnapshot(destination);
            string html = File.ReadAllText(Path.Combine(destination.FullName, "index.html"));
            string json = File.ReadAllText(Path.Combine(destination.FullName, "summary.json"));
            check(validation is { Validation.Valid: true, Classification: DataClassification.Restricted } &&
                html.Contains("associatedPartitionOrdinals", StringComparison.Ordinal) &&
                json.Contains("diskKind", StringComparison.Ordinal) &&
                new[] {scope, snapshot, disk1, disk2, first, second, volume, foreign}.All(id =>
                    !html.Contains(id.ToString("D"), StringComparison.OrdinalIgnoreCase) &&
                    !json.Contains(id.ToString("D"), StringComparison.OrdinalIgnoreCase)),
                "Standard reports contain layout and provenance but no approved storage identity tokens.");
        }
        finally { destination.Delete(recursive: true); }
    }

    private static void CheckApprovedVolumeMounts(Action<bool, string> check)
    {
        Guid scope = Guid.NewGuid(), snapshot = Guid.NewGuid(), volume = Guid.NewGuid(),
            second = Guid.NewGuid(), mount = Guid.NewGuid(), other = Guid.NewGuid();
        var now = new DateTimeOffset(2026, 12, 9, 20, 0, 0, TimeSpan.FromHours(3.5));
        const SuppliedStorageCoverage complete = SuppliedStorageCoverage.Complete;
        var letters = new SuppliedMountCapture(scope, snapshot, volume, SuppliedMountSource.DriveLetters, now, complete);
        var directories = letters with { Source = SuppliedMountSource.DirectoryMounts };
        var directory = new SuppliedMountLink(scope, snapshot, volume, SuppliedMountSource.DirectoryMounts, mount);
        var letter = directory with { Source = SuppliedMountSource.DriveLetters, Mount = other };
        var type = new SuppliedMountedVolumeType(scope, snapshot, volume, now, complete, SuppliedMountedVolumeKind.Fixed);
        Collection Project(SuppliedMountCapture[] captures, SuppliedMountLink[] links,
            params SuppliedMountedVolumeType[] types) =>
            ApprovedVolumeMountReport.Project(scope, snapshot, now, [volume], captures, links, types);
        Observation Get(Collection report, string field) => report.Observations.Single(item => item.Field == field);

        var valid = Project([letters, directories], [directory, directory, letter with { Snapshot = other }], type);
        check(valid.Status == RunStatus.Success && Get(valid, "volumeType").Value is "Fixed" &&
            Get(valid, "driveLetterCount").Value is 0 && Get(valid, "directoryMountCount").Value is 1 &&
            Get(valid, "mountPattern").Value is "DirectoryMountOnly",
            "A supplied directory-only volume requires complete independent evidence that no drive letter exists.");
        check(Get(Project([letters, directories], [letter], type), "mountPattern").Value is "DriveLetterOnly" &&
            Get(Project([letters, directories], [letter, directory], type), "mountPattern").Value is "DriveLetterAndDirectory" &&
            Get(Project([letters, directories], [], type), "mountPattern").Value is "NoMountsInCompleteScope",
            "An observed empty source differs from both mount types and from single-kind mounts.");
        var limited = Project([letters with { Coverage = SuppliedStorageCoverage.AccessDenied }, directories], [directory], type);
        var partial = Project([letters with { Coverage = SuppliedStorageCoverage.Partial }, directories], [directory], type);
        check(limited.Status == RunStatus.Partial && Get(limited, "driveLetterCoverage").Value is "AccessDenied" &&
            !limited.Observations.Any(item => item.Field == "driveLetterCount") &&
            Get(partial, "mountPattern").Value is "MountEvidenceIncomplete",
            "Denied or partial drive-letter evidence cannot prove a volume is directory-only.");
        var conflicting = ApprovedVolumeMountReport.Project(scope, snapshot, now, [volume, second],
            [letters, directories, directories with { Volume = second }], [directory, directory with { Volume = second }], [type]);
        check(conflicting.Status == RunStatus.Partial &&
            conflicting.Observations.Count(item => item.Field == "directoryMountCoverage" && item.Value is "Ambiguous") == 2 &&
            Get(Project([letters, directories with { ObservedAt = now.AddMinutes(-11) }], [directory], type),
                "mountPattern").Value is "OutsideComparisonWindow",
            "Aliases shared by different volumes or measured outside the comparison window cannot substantiate a mount pattern.");
        var unknownType = Project([letters, directories], [directory],
            type with { Coverage = SuppliedStorageCoverage.Unavailable, VolumeKind = null });
        check(unknownType.Status == RunStatus.Partial && Get(unknownType, "mountPattern").Value is "DirectoryMountOnly" &&
            Get(unknownType, "volumeTypeCoverage").Value is "Unavailable",
            "Unavailable volume type does not erase independently established mount evidence.");
        var partialEmpty = Project([letters with { Coverage = SuppliedStorageCoverage.Partial }, directories], [], type);
        var invalidEmpty = Project([letters with { ObservedAt = now.AddTicks(1) }, directories], [], type);
        check(Get(partialEmpty, "driveLetterCoverage").Value is "Partial" &&
            Get(invalidEmpty, "driveLetterCoverage").Value is "InvalidEvidence" &&
            new[] {partialEmpty, invalidEmpty}.All(result =>
                Get(result, "mountPattern").Value is "MountEvidenceIncomplete" &&
                Get(result, "directoryMountCount").Value is 0 &&
                result.Observations.All(item => item.Field != "driveLetterCount")),
            "An incomplete or malformed mount source reports no zero even when an independently complete source proves zero.");
        var tooManyTypes = Project([letters, directories], [directory], Enumerable.Repeat(type, 257).ToArray());
        var tooManyLinks = Project([letters, directories], Enumerable.Repeat(directory, 513).ToArray(), type);
        check(tooManyTypes.Status == RunStatus.Partial &&
            Get(tooManyTypes, "volumeTypeCoverage").Value is "LimitExceeded" &&
            Get(tooManyTypes, "mountPattern").Value is "DirectoryMountOnly" &&
            tooManyLinks.Status == RunStatus.Partial &&
            Get(tooManyLinks, "volumeType").Value is "Fixed" &&
            Get(tooManyLinks, "directoryMountCoverage").Value is "LimitExceeded" &&
            Get(tooManyLinks, "mountPattern").Value is "MountEvidenceIncomplete" &&
            tooManyLinks.Observations.All(item => item.Field is not ("driveLetterCount" or "directoryMountCount")),
            "Mount and volume type limits are applied only to the affected evidence.");

        var destination = Directory.CreateTempSubdirectory("emi-approved-volume-mount-");
        try
        {
            var scan = new ScanReport("0.1.0", "0.1.0", Guid.NewGuid(), "fixture", "custom", now, now, valid.Status,
                [new(Guid.NewGuid(), new("04", "Storage"), now, now, 0, valid)]);
            ReportWriter.Write(scan, destination);
            var validation = ReportValidator.LoadSnapshot(destination);
            string html = File.ReadAllText(Path.Combine(destination.FullName, "index.html"));
            string json = File.ReadAllText(Path.Combine(destination.FullName, "summary.json"));
            check(validation is { Validation.Valid: true, Classification: DataClassification.Restricted } &&
                html.Contains("DirectoryMountOnly", StringComparison.Ordinal) &&
                json.Contains("volumeTypeCoverage", StringComparison.Ordinal) &&
                new[] {scope, snapshot, volume, mount, other}.All(id =>
                    !html.Contains(id.ToString("D"), StringComparison.OrdinalIgnoreCase) &&
                    !json.Contains(id.ToString("D"), StringComparison.OrdinalIgnoreCase)),
                "Standard reports preserve mount pattern and volume type without exposing supplied identity tokens.");
        }
        finally { destination.Delete(recursive: true); }
    }

    private static async Task CheckScopedStorageScan(Action<bool, string> check)
    {
        Guid scopeId = Guid.NewGuid(), snapshot = Guid.NewGuid(), disk = Guid.NewGuid(), partition = Guid.NewGuid(),
            volume = Guid.NewGuid(), mount = Guid.NewGuid(), foreign = Guid.NewGuid();
        var now = new DateTimeOffset(2026, 12, 9, 20, 0, 0, TimeSpan.Zero);
        var clock = new StorageFixtureClock(now);
        var expiry = now.AddMinutes(2);
        Guid[] volumeApproval = [volume];
        var scope = new ApprovedStorageTopologyScope(scopeId, snapshot, [disk], [partition], volumeApproval);
        const SuppliedStorageCoverage full = SuppliedStorageCoverage.Complete;
        var evidence = new SuppliedStorageScanInputs(
            new(scopeId, snapshot, now, full, [new(disk, SuppliedStorageKind.Physical, 4096)]),
            new(scopeId, snapshot, now, full, [new(partition, disk, 128, 512)]),
            new(scopeId, snapshot, now, full, [new(volume, partition)]),
            [new(scopeId, snapshot, volume, SuppliedMountSource.DriveLetters, now, full),
             new(scopeId, snapshot, volume, SuppliedMountSource.DirectoryMounts, now, full)],
            [new(scopeId, snapshot, volume, SuppliedMountSource.DirectoryMounts, mount)],
            [new(scopeId, snapshot, volume, now, full, SuppliedMountedVolumeKind.Fixed)]);
        int calls = 0;
        bool receivedOriginalScope = false;
        ValueTask<SuppliedStorageScanInputs> Supply(ApprovedStorageTopologyScope approved, CancellationToken token)
        {
            token.ThrowIfCancellationRequested();
            receivedOriginalScope = approved.Scope == scopeId && approved.Snapshot == snapshot &&
                approved.Volumes.SequenceEqual([volume]);
            calls++;
            return ValueTask.FromResult(evidence);
        }

        var valid = new ScopedStorageEvidenceCollector(scope, expiry, Supply, clock);
        var bad = new ScopedStorageEvidenceCollector(scope with { Volumes = [volume, volume] }, expiry, Supply, clock);
        var expired = new ScopedStorageEvidenceCollector(scope, now, Supply, clock);
        check((await bad.CollectAsync(default)).Status == RunStatus.Skipped &&
            (await expired.CollectAsync(default)).Status == RunStatus.Skipped && calls == 0,
            "Duplicate or expired storage scopes cannot invoke the injected provider.");
        volumeApproval[0] = foreign;

        var scanner = new Scanner(new CollectorRegistry([valid]), clock);
        var scan = await scanner.ScanAsync("fixture-machine", "custom", [valid.Descriptor], default);
        var output = scan.Runs.Single().Result.Observations;
        check(scan.Status == RunStatus.Success && receivedOriginalScope && calls == 1 &&
            output.Any(row => row is { Entity: "storage.approvedTopology.volume:1", Field: "associatedPartitionOrdinals", Value: "1" }) &&
            output.Any(row => row is { Entity: "storage.approvedMounts.volume:1", Field: "mountPattern", Value: "DirectoryMountOnly" }),
            "The standard scanner uses one frozen approved volume ordering for topology and mount observations.");

        var foreignMounts = new ScopedStorageEvidenceCollector(scope with { Volumes = [volume] }, expiry, (_, _) =>
            ValueTask.FromResult(evidence with { MountCaptures = [], MountLinks = [] }), clock);
        var partial = await foreignMounts.CollectAsync(default);
        check(partial.Status == RunStatus.Partial &&
            partial.Observations.Any(item => item is { Field: "volumeAssociationState", Value: "Resolved" }) &&
            partial.Observations.Any(item => item is { Field: "mountPattern", Value: "MountEvidenceIncomplete" }),
            "Unavailable mount coverage does not erase the independent volume-to-partition relationship.");

        var directory = Directory.CreateTempSubdirectory("emi-approved-scoped-storage-");
        try
        {
            ReportWriter.Write(scan, directory);
            var bundle = ReportValidator.LoadSnapshot(directory);
            string html = File.ReadAllText(Path.Combine(directory.FullName, "index.html"));
            string json = File.ReadAllText(Path.Combine(directory.FullName, "summary.json"));
            check(bundle is { Validation.Valid: true, Classification: DataClassification.Restricted } &&
                html.Contains("DirectoryMountOnly", StringComparison.Ordinal) &&
                html.Contains("associatedPartitionOrdinals", StringComparison.Ordinal) &&
                new[] {scopeId, snapshot, disk, partition, volume, mount, foreign}.All(id =>
                    !html.Contains(id.ToString("D"), StringComparison.OrdinalIgnoreCase) &&
                    !json.Contains(id.ToString("D"), StringComparison.OrdinalIgnoreCase)),
                "One validated standard bundle contains both approved evidence groups without raw storage identities.");
        }
        finally { directory.Delete(recursive: true); }

        var instance = Guid.NewGuid();
        var supplemental = evidence with
        {
            Posture = new([new(scopeId, snapshot, volume, now, full, SuppliedVolumeFileSystem.Refs)],
                [new(scopeId, snapshot, volume, now, full, SuppliedVolumeOnlineState.Online)],
                [new(scopeId, snapshot, volume, now, SuppliedStorageCoverage.AccessDenied)]),
            Activity = new([new(scopeId, snapshot, volume, now, full,
                new(instance, instance, now.AddSeconds(-2), now, new(40, 100), new(100, 100)))],
                [new(scopeId, snapshot, volume, now, SuppliedStorageCoverage.AccessDenied)], [])
        };
        ValueTask<SuppliedStorageScanInputs> SupplyExtra(ApprovedStorageTopologyScope _, CancellationToken token)
        {
            token.ThrowIfCancellationRequested();
            return ValueTask.FromResult(supplemental);
        }
        var stable = scope with { Volumes = [volume] };
        var defaultScope = new ScopedStorageEvidenceCollector(stable, expiry, SupplyExtra, clock);
        var both = new ScopedStorageEvidenceCollector(stable, expiry, SupplyExtra, clock,
            ApprovedStorageExtraSources.VolumePosture | ApprovedStorageExtraSources.Activity);
        var defaultResult = await defaultScope.CollectAsync(default);
        var extraScan = await new Scanner(new CollectorRegistry([both]), clock)
            .ScanAsync("fixture-machine", "custom", [both.Descriptor], default);
        var extra = extraScan.Runs.Single().Result;
        check(defaultResult.Status == RunStatus.Success && defaultResult.Observations.All(item =>
            !item.Entity.StartsWith("storage.approvedPosture", StringComparison.Ordinal) &&
            !item.Entity.StartsWith("storage.approvedActivity", StringComparison.Ordinal)),
            "Supplemental observations are excluded unless the operator explicitly opts in.");
        check(extraScan.Status == RunStatus.Partial &&
            extra.Observations.Any(item => item is { Field: "mountPattern", Value: "DirectoryMountOnly" }) &&
            extra.Observations.Any(item => item is { Field: "observedFileSystem", Value: "Refs" }) &&
            extra.Observations.Any(item => item is { Field: "bitLockerCoverage", Value: "AccessDenied" }) &&
            extra.Observations.Any(item => item is { Field: "readBytesPerSecond", Value: 30m }) &&
            extra.Observations.Any(item => item is { Field: "existingSnapshotCoverage", Value: "AccessDenied" }) &&
            extra.Observations.All(item => item.Field != "observedSnapshotCount"),
            "Independent denial keeps coverage partial without erasing permitted topology, posture and rate evidence.");

        var isolated = new ScopedStorageEvidenceCollector(stable, expiry, (_, _) =>
            ValueTask.FromResult(supplemental with
            {
                Disks = null,
                MountCaptures = [evidence.MountCaptures![0] with { Coverage = SuppliedStorageCoverage.Partial },
                    evidence.MountCaptures[1]],
                Posture = supplemental.Posture! with
                {
                    BitLocker = Enumerable.Repeat(supplemental.Posture!.BitLocker![0], 257).ToArray()
                },
                Activity = supplemental.Activity! with
                {
                    ExistingSnapshots = Enumerable.Repeat(
                        new SuppliedExistingStorageSnapshot(scopeId, snapshot, volume, Guid.NewGuid(), now), 513).ToArray()
                }
            }), clock, ApprovedStorageExtraSources.VolumePosture | ApprovedStorageExtraSources.Activity);
        var isolatedScan = await new Scanner(new CollectorRegistry([isolated]), clock)
            .ScanAsync("fixture-machine", "custom", [isolated.Descriptor], default);
        var isolatedRows = isolatedScan.Runs.Single().Result.Observations;
        check(isolatedScan.Status == RunStatus.Partial &&
            isolatedRows.Any(item => item is { Field: "suppliedLengthBytes", Value: 512UL }) &&
            isolatedRows.Any(item => item is { Field: "suppliedApprovedAssociationCount", Value: 1 }) &&
            isolatedRows.Any(item => item is { Field: "existingSnapshotCoverage", Value: "LimitExceeded" }) &&
            isolatedRows.Any(item => item is { Field: "readBytesPerSecond", Value: 30m }) &&
            isolatedRows.Any(item => item is { Field: "mountPattern", Value: "MountEvidenceIncomplete" }) &&
            isolatedRows.Any(item => item is { Field: "bitLockerCoverage", Value: "LimitExceeded" }) &&
            isolatedRows.Any(item => item is { Field: "observedFileSystem", Value: "Refs" }) &&
            isolatedRows.All(item => item.Field is not ("diskOrdinal" or "associatedPartitionOrdinals" or "observedSnapshotCount" or "driveLetterCount")),
            "The supplied scan retains valid independent topology and activity evidence without resolving unverified relationships.");

        var extraFolder = Directory.CreateTempSubdirectory("emi-approved-scoped-storage-extra-");
        try
        {
            ReportWriter.Write(extraScan, extraFolder);
            var bundle = ReportValidator.LoadSnapshot(extraFolder);
            string html = File.ReadAllText(Path.Combine(extraFolder.FullName, "index.html"));
            string json = File.ReadAllText(Path.Combine(extraFolder.FullName, "summary.json"));
            check(bundle is { Validation.Valid: true, Classification: DataClassification.Restricted } &&
                html.Contains("bitLockerCoverage", StringComparison.Ordinal) && json.Contains("readBytesPerSecond", StringComparison.Ordinal) &&
                new[] {scopeId, snapshot, disk, partition, volume, instance, mount}.All(id =>
                    !html.Contains(id.ToString(), StringComparison.OrdinalIgnoreCase) &&
                    !json.Contains(id.ToString(), StringComparison.OrdinalIgnoreCase)),
                "Standard exports preserve opt-in evidence and omit all opaque volume and counter identities.");
        }
        finally { extraFolder.Delete(recursive: true); }

        var late = new ScopedStorageEvidenceCollector(scope with { Volumes = [volume] }, expiry, (_, _) =>
        {
            clock.Now = expiry;
            return ValueTask.FromResult(evidence);
        }, clock);
        var ignored = await late.CollectAsync(default);
        check(ignored.ErrorCode == "StorageEvidenceScopeExpired" && ignored.Observations.Count == 0,
            "Expiry during the read discards both supplied evidence groups.");
    }

    private sealed class StorageFixtureClock(DateTimeOffset now) : TimeProvider
    {
        public DateTimeOffset Now { get; set; } = now;
        public override DateTimeOffset GetUtcNow() => Now;
    }

    private static void CheckApprovedVolumeProtection(Action<bool, string> check)
    {
        Guid scope = Guid.NewGuid(), snapshot = Guid.NewGuid(), volume = Guid.NewGuid(), foreign = Guid.NewGuid();
        var now = new DateTimeOffset(2026, 12, 9, 20, 0, 0, TimeSpan.FromHours(3.5));
        const SuppliedStorageCoverage full = SuppliedStorageCoverage.Complete;
        var fs = new SuppliedVolumePostureEvidence<SuppliedVolumeFileSystem>(scope, snapshot, volume, now, full,
            SuppliedVolumeFileSystem.Ntfs);
        var online = new SuppliedVolumePostureEvidence<SuppliedVolumeOnlineState>(scope, snapshot, volume, now, full,
            SuppliedVolumeOnlineState.Offline);
        var encryption = new SuppliedVolumePostureEvidence<SuppliedBitLockerPosture>(scope, snapshot, volume, now, full,
            new(SuppliedBitLockerApplicability.Applicable, SuppliedBitLockerProtection.Off, SuppliedBitLockerConversion.FullyEncrypted));
        Collection Project(SuppliedVolumePostureEvidence<SuppliedVolumeFileSystem>[] first,
            SuppliedVolumePostureEvidence<SuppliedVolumeOnlineState>[] second, params SuppliedVolumePostureEvidence<SuppliedBitLockerPosture>[] third) =>
            ApprovedVolumeProtectionReport.Project(scope, snapshot, now, [volume], first, second, third);
        Observation Get(Collection report, string field) => report.Observations.Single(item => item.Field == field);

        var valid = Project([fs, fs with { Scope = foreign }], [online], encryption, encryption);
        check(valid.Status == RunStatus.Success && Get(valid, "observedFileSystem").Value is "Ntfs" &&
            Get(valid, "observedOnlineState").Value is "Offline" && Get(valid, "bitLockerProtection").Value is "Off" &&
            Get(valid, "bitLockerConversion").Value is "FullyEncrypted" &&
            valid.Observations.All(item => item.ObservedAtUtc.Offset == TimeSpan.Zero),
            "An offline volume with inactive protection can still have independently reported full encryption.");
        var limited = Project([fs], [online with { Coverage = SuppliedStorageCoverage.AccessDenied, Value = null }],
            encryption with { Coverage = SuppliedStorageCoverage.Partial,
                Value = new(SuppliedBitLockerApplicability.Applicable, SuppliedBitLockerProtection.On) });
        check(limited.Status == RunStatus.Partial && Get(limited, "onlineStateCoverage").Value is "AccessDenied" &&
            Get(limited, "bitLockerProtection").Value is "On" &&
            limited.Observations.All(item => item.Field is not ("bitLockerConversion" or "observedOnlineState")),
            "Denied online state and partial encryption metadata do not invent values.");
        var irrelevant = Project([fs], [online], encryption with { Value = new(SuppliedBitLockerApplicability.NotApplicable) });
        var failed = Project([fs], [online], encryption with { Coverage = SuppliedStorageCoverage.Unavailable, Value = null });
        check(irrelevant.Status == RunStatus.Success && Get(irrelevant, "bitLockerApplicability").Value is "NotApplicable" &&
            failed.Status == RunStatus.Partial && Get(failed, "bitLockerCoverage").Value is "Unavailable" &&
            failed.Observations.All(item => item.Field != "bitLockerApplicability"),
            "Explicit not-applicable status differs from an unavailable provider.");
        var malformed = Project([fs with { ObservedAt = now.AddTicks(1) }],
            [online, online with { Value = SuppliedVolumeOnlineState.Online }],
            encryption with { Snapshot = foreign });
        check(malformed.Status == RunStatus.Partial && Get(malformed, "fileSystemCoverage").Value is "InvalidEvidence" &&
            Get(malformed, "onlineStateCoverage").Value is "Ambiguous" &&
            Get(malformed, "bitLockerCoverage").Value is "NotCollected",
            "Future, contradictory and foreign evidence never become approved posture facts.");
        var tooManyFileSystems = Project(Enumerable.Repeat(fs, 257).ToArray(), [online], encryption);
        var tooManyBitLocker = Project([fs], [online], Enumerable.Repeat(encryption, 257).ToArray());
        check(tooManyFileSystems.Status == RunStatus.Partial &&
            Get(tooManyFileSystems, "fileSystemCoverage").Value is "LimitExceeded" &&
            Get(tooManyFileSystems, "bitLockerConversion").Value is "FullyEncrypted" &&
            Get(tooManyFileSystems, "observedOnlineState").Value is "Offline" &&
            tooManyFileSystems.Observations.All(item => item.Field != "observedFileSystem") &&
            tooManyBitLocker.Status == RunStatus.Partial &&
            Get(tooManyBitLocker, "bitLockerCoverage").Value is "LimitExceeded" &&
            Get(tooManyBitLocker, "observedFileSystem").Value is "Ntfs" &&
            tooManyBitLocker.Observations.All(item => item.Field != "bitLockerApplicability"),
            "A filesystem or BitLocker budget failure cannot erase posture observations from independent supplied sources.");

        var destination = Directory.CreateTempSubdirectory("emi-approved-volume-protection-");
        try
        {
            var scan = new ScanReport("0.1.0", "0.1.0", Guid.NewGuid(), "fixture", "custom", now, now, valid.Status,
                [new(Guid.NewGuid(), new("04", "Storage"), now, now, 0, valid)]);
            ReportWriter.Write(scan, destination);
            var validation = ReportValidator.LoadSnapshot(destination);
            string html = File.ReadAllText(Path.Combine(destination.FullName, "index.html"));
            string json = File.ReadAllText(Path.Combine(destination.FullName, "summary.json"));
            check(validation is { Validation.Valid: true, Classification: DataClassification.Restricted } &&
                html.Contains("bitLockerProtection", StringComparison.Ordinal) &&
                html.Contains("bitLockerConversion", StringComparison.Ordinal) &&
                new[] {scope, snapshot, volume, foreign}.All(id =>
                    !html.Contains(id.ToString("D"), StringComparison.OrdinalIgnoreCase) &&
                    !json.Contains(id.ToString("D"), StringComparison.OrdinalIgnoreCase)),
                "Standard reports preserve only scoped posture categories and exclude input identities.");
        }
        finally { destination.Delete(recursive: true); }
    }

    private static void CheckApprovedStorageActivity(Action<bool, string> check)
    {
        Guid scope = Guid.NewGuid(), snapshot = Guid.NewGuid(), volume = Guid.NewGuid(), instance = Guid.NewGuid(),
            old = Guid.NewGuid(), newer = Guid.NewGuid(), foreign = Guid.NewGuid();
        var now = new DateTimeOffset(2026, 12, 9, 20, 0, 0, TimeSpan.FromHours(3.5));
        const SuppliedStorageCoverage full = SuppliedStorageCoverage.Complete;
        var window = new SuppliedStorageCounterWindow(instance, instance, now.AddSeconds(-2), now, new(100, 50), new(220, 50));
        var counters = new SuppliedStoragePerformanceEvidence(scope, snapshot, volume, now, full, window);
        var inventory = new SuppliedStorageSnapshotCapture(scope, snapshot, volume, now, full);
        var earlier = new SuppliedExistingStorageSnapshot(scope, snapshot, volume, old, now.AddDays(-3));
        var recent = earlier with { Reference = newer, CreatedAt = now.AddDays(-1) };
        Collection Project(SuppliedStoragePerformanceEvidence[] a, SuppliedStorageSnapshotCapture[] b,
            params SuppliedExistingStorageSnapshot[] c) =>
            ApprovedStorageActivityReport.Project(scope, snapshot, now, [volume], a, b, c);
        Observation Get(Collection report, string field) => report.Observations.Single(item => item.Field == field);

        var valid = Project([counters, counters], [inventory], earlier, recent, earlier, recent with { Scope = foreign });
        check(valid.Status == RunStatus.Success && Get(valid, "readBytesPerSecond").Value is 60m &&
            Get(valid, "writeBytesPerSecond").Value is 0m && Get(valid, "observedSnapshotCount").Value is 2 &&
            Get(valid, "oldestObservedSnapshotUtc").Value is DateTimeOffset oldest && oldest == earlier.CreatedAt.ToUniversalTime(),
            "Normalized rate depends on elapsed time and existing snapshots are counted independently without alias inflation.");
        var reset = Project([counters with { Window = window with { After = new(20, 50) } }], [inventory], recent);
        check(reset.Status == RunStatus.Partial && Get(reset, "readCounterCoverage").Value is "ResetOrInvalidDelta" &&
            reset.Observations.All(item => item.Field != "readBytesPerSecond") &&
            Get(reset, "writeBytesPerSecond").Value is 0m && Get(reset, "observedSnapshotCount").Value is 1,
            "A counter reset does not erase the other counter or invent a negative rate.");
        var changed = Project([counters with { Window = window with { EndingInstance = foreign } }], [inventory]);
        check(Get(changed, "performanceCoverage").Value is "CounterInstanceChanged" &&
            changed.Observations.All(item => item.Field != "readBytesPerSecond") &&
            Get(changed, "observedSnapshotCount").Value is 0,
            "Counter instance replacement cannot yield rates; a complete empty inventory may still prove an observed zero.");
        var denied = Project([counters], [inventory with { Coverage = SuppliedStorageCoverage.AccessDenied }]);
        var conflict = Project([counters], [inventory], earlier, earlier with { CreatedAt = now.AddDays(-2) });
        check(denied.Status == RunStatus.Partial && Get(denied, "existingSnapshotCoverage").Value is "AccessDenied" &&
            denied.Observations.All(item => item.Field != "observedSnapshotCount") &&
            Get(conflict, "existingSnapshotCoverage").Value is "Ambiguous" &&
            conflict.Observations.All(item => item.Field != "observedSnapshotCount"),
            "Denied or contradictory snapshot evidence must not become an observed zero.");
        var tooManyCounters = Project(Enumerable.Repeat(counters, 257).ToArray(), [inventory], recent);
        var tooManySnapshots = Project([counters], [inventory], Enumerable.Repeat(earlier, 513).ToArray());
        var invalidSnapshot = Project([counters], [inventory], recent with { CreatedAt = now.AddTicks(1) });
        check(tooManyCounters.Status == RunStatus.Partial &&
            Get(tooManyCounters, "performanceCoverage").Value is "LimitExceeded" &&
            Get(tooManyCounters, "observedSnapshotCount").Value is 1 &&
            tooManyCounters.Observations.All(item => item.Field != "readBytesPerSecond"),
            "An oversized counter source is not enumerated or treated as complete, and snapshot observations remain available.");
        check(tooManySnapshots.Status == RunStatus.Partial &&
            Get(tooManySnapshots, "existingSnapshotCoverage").Value is "LimitExceeded" &&
            Get(tooManySnapshots, "readBytesPerSecond").Value is 60m &&
            tooManySnapshots.Observations.All(item => item.Field != "observedSnapshotCount") &&
            Get(invalidSnapshot, "existingSnapshotCoverage").Value is "InvalidEvidence" &&
            Get(invalidSnapshot, "readBytesPerSecond").Value is 60m,
            "Oversized and malformed snapshot evidence neither claims an empty inventory nor erases valid counters.");

        var destination = Directory.CreateTempSubdirectory("emi-approved-storage-activity-");
        try
        {
            var scan = new ScanReport("0.1.0", "0.1.0", Guid.NewGuid(), "fixture", "custom", now, now, valid.Status,
                [new(Guid.NewGuid(), new("04", "Storage"), now, now, 0, valid)]);
            ReportWriter.Write(scan, destination);
            var verification = ReportValidator.LoadSnapshot(destination);
            string html = File.ReadAllText(Path.Combine(destination.FullName, "index.html"));
            string json = File.ReadAllText(Path.Combine(destination.FullName, "summary.json"));
            check(verification is { Validation.Valid: true, Classification: DataClassification.Restricted } &&
                html.Contains("readBytesPerSecond", StringComparison.Ordinal) && json.Contains("observedSnapshotCount", StringComparison.Ordinal) &&
                new[] {scope, snapshot, volume, instance, old, newer, foreign}.All(id =>
                    !html.Contains(id.ToString("D"), StringComparison.OrdinalIgnoreCase) &&
                    !json.Contains(id.ToString("D"), StringComparison.OrdinalIgnoreCase)),
                "Standard reports preserve bounded rates and snapshot evidence without emitting identifiers.");
        }
        finally { destination.Delete(recursive: true); }
    }

    private static async Task CheckNativeVolumeMountsAsync(Action<bool, string> check)
    {
        var id = Guid.NewGuid();
        check(WindowsVolumeMountInventory.TryVolumeKey(
            $@"\\?\Volume{{{id:D}}}\", out Guid parsed) && parsed == id &&
            !WindowsVolumeMountInventory.TryVolumeKey(@"\\server\share\", out _),
            "Only local volume GUID paths enter the metadata adapter.");
        var mounts = WindowsVolumeMountInventory.ParseMounts("C:\\\0c:\\\0D:\\Owned\\\0\0");
        var directoryOnly = WindowsVolumeMountInventory.ParseMounts("D:\\Owned\\\0\0");
        check(mounts is { Coverage: "Complete", Letters: 1, Directories: 1 } &&
            directoryOnly is { Coverage: "Complete", Letters: 0, Directories: 1 } &&
            WindowsVolumeMountInventory.ParseMounts("\0") is { Coverage: "Complete", Letters: 0, Directories: 0 },
            "A complete multi-string distinguishes unique drive letters, directory mounts and empty mount sets.");
        check(WindowsVolumeMountInventory.ParseMounts("C:\\\0") is { Coverage: "InvalidEvidence", Letters: null } &&
            WindowsVolumeMountInventory.ParseMounts("\\\\server\\share\\\0\0").Coverage == "InvalidEvidence" &&
            WindowsVolumeMountInventory.ParseMounts("D:\\..\\\0\0").Coverage == "InvalidEvidence",
            "Missing final terminator, remote names and unsafe components cannot prove a mount pattern.");
        var excessive = string.Concat(Enumerable.Repeat("D:\\Owned\\\0", 257)) + "\0";
        check(WindowsVolumeMountInventory.ParseMounts(excessive) is { Coverage: "Truncated", Directories: null },
            "Mount count limits do not emit partial counts as complete.");
        var at = new DateTimeOffset(2026, 12, 12, 0, 0, 0, TimeSpan.Zero);
        var snapshot = new WindowsVolumeMountInventory.Snapshot("Complete",
            [new(id, DriveType.Fixed, directoryOnly), new(Guid.NewGuid(), DriveType.Removable, new("AccessDenied")),
             new(Guid.NewGuid(), DriveType.CDRom, new("Complete", 1, 0))]);
        var rows = WindowsVolumeMountInventory.Project(snapshot, at, default);
        check(rows.Any(o => o is { Entity: "storage:localVolume:1", Field: "mountPattern", Value: "DirectoryMountOnly" }) &&
            rows.Any(o => o is { Entity: "storage:localVolume:2", Field: "reportedVolumeType", Value: "Removable" }) &&
            rows.Any(o => o is { Entity: "storage:localVolume:2", Field: "observedDriveLetterMountCount", Value: null }) &&
            rows.Any(o => o is { Field: "sampledVolumeTypeCDRom", Value: 1 }),
            "The volume type remains available independently of mount denial and mount-only coverage.");
        var conflict = WindowsVolumeMountInventory.Project(new("Complete",
            [snapshot.Volumes[0], snapshot.Volumes[0] with { Mounts = new("Complete", 1, 0) }]), at, default);
        check(conflict.Any(o => o is { Field: "volumeEnumerationCoverage", Value: "Partial" }) &&
            conflict.Any(o => o is { Field: "mountPattern", Value: "MountEvidenceIncomplete" }),
            "Conflicting duplicate volume claims do not create extra volumes or prove mount-only evidence.");
        var unavailable = WindowsVolumeMountInventory.Project(new("AccessDenied", []), at, default);
        check(unavailable.Any(o => o is { Field: "observedDistinctVolumeCount", Value: null }) &&
            !unavailable.Any(o => o.Field.StartsWith("sampledVolumeType", StringComparison.Ordinal)),
            "A denied enumeration cannot become an observed empty disk inventory.");
        var combined = await new WindowsVolumeCollector(() => true, () => [], _ => rows).CollectAsync(default);
        check(combined.Observations.Any(o => o is { Field: "sampledDirectoryMountOnlyVolumeCount", Value: 1 }) &&
            rows.All(o => o.Classification == DataClassification.Restricted) &&
            !System.Text.Json.JsonSerializer.Serialize(rows).Contains(id.ToString(), StringComparison.OrdinalIgnoreCase),
            "Standard collector retains the local mount inventory without publishing native GUIDs.");
    }
}
