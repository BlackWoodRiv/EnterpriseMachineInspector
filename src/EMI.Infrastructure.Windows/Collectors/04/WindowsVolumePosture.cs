using EMI.Domain;

namespace EMI.Infrastructure.Windows.Collectors;

/// <summary>Read-only provider metadata; no volume opens, encryption operations,
/// recovery information or protector queries. Partition online state is not volume accessibility.</summary>
internal static class WindowsVolumePosture
{
    internal sealed record Protection(Guid? Key, uint? State);
    private const int Limit = WindowsCpuDimmInventory.MaximumRows;
    private const string VolumeSource = "Local WMI MSFT_Volume.FileSystem";
    private const string OnlineSource = "Local WMI MSFT_Partition.IsOffline and volume access-path association";
    private const string ProtectionSource = "Local WMI Win32_EncryptableVolume.ProtectionStatus (provider snapshot)";

    internal static IReadOnlyList<Observation> Read(
        WindowsCpuDimmInventory.Sample<WindowsStorageLayout.Volume> volumes,
        WindowsCpuDimmInventory.Sample<WindowsStorageLayout.Partition> partitions,
        DateTimeOffset volumeAt, DateTimeOffset partitionAt, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        if (!OperatingSystem.IsWindows()) return [];
        var protection = WindowsCpuDimmInventory.Query<Protection>(
            "SELECT DeviceID, ProtectionStatus FROM Win32_EncryptableVolume",
            row => new Protection(WindowsStorageLayout.VolumeKey((object?)row.DeviceID),
                WindowsDiskInventory.Code((object?)row.ProtectionStatus)), token,
            @"root\CIMV2\Security\MicrosoftVolumeEncryption");
        return Project(volumes, partitions, protection, volumeAt, partitionAt, DateTimeOffset.UtcNow, token);
    }

    internal static string? FileSystem(object? raw) => raw is string s && s.Length is > 0 and <= 32 &&
        s.All(c => char.IsAsciiLetterOrDigit(c) || c == '_' || c == '-') ? s.ToUpperInvariant() : null;

    internal static IReadOnlyList<Observation> Project(
        WindowsCpuDimmInventory.Sample<WindowsStorageLayout.Volume> volumes,
        WindowsCpuDimmInventory.Sample<WindowsStorageLayout.Partition> partitions,
        WindowsCpuDimmInventory.Sample<Protection> protection,
        DateTimeOffset volumeAt, DateTimeOffset partitionAt, DateTimeOffset protectionAt,
        CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        var rows = new List<Observation>();
        var vv = Bounded(volumes);
        var pp = Bounded(partitions);
        var bb = Bounded(protection);
        bool vc = Complete(volumes), pc = Complete(partitions), bc = Complete(protection);
        Add("storage:posture:coverage", "volumeSourceCoverage", Coverage(volumes), VolumeSource, volumeAt);
        Add("storage:posture:coverage", "partitionSourceCoverage", Coverage(partitions), OnlineSource, partitionAt);
        Add("storage:posture:coverage", "protectionSourceCoverage", Coverage(protection), ProtectionSource, protectionAt);
        for (int i = 0; i < vv.Length; i++)
        {
            token.ThrowIfCancellationRequested();
            var volume = vv[i];
            string entity = FormattableString.Invariant($"storage:layout:volume:{i + 1}");
            Add(entity, "observedFileSystem", FileSystem(volume.FileSystem), VolumeSource, volumeAt);
            bool unique = volume.Key is Guid key && key != Guid.Empty && vv.Count(v => v.Key == volume.Key) == 1;
            var linked = unique ? pp.Where(p => p.VolumeKeys?.Contains(volume.Key!.Value) == true).ToArray() : [];
            string? online = null;
            string onlineStatus = !vc || !pc ? Missing(Coverage(partitions)) :
                !Comparable(volumeAt, partitionAt) ? "OutsideComparisonWindow" :
                !unique ? "AmbiguousVolume" :
                linked.Length == 0 ? "NoAssociatedPartition" :
                linked.Any(p => !p.DiskNumber.HasValue || p.Number is not > 0 ||
                    pp.Count(q => q.DiskNumber == p.DiskNumber && q.Number == p.Number) != 1) ? "AmbiguousPartition" :
                linked.Any(p => !p.Offline.HasValue) ? "Unresolved" :
                linked.All(p => p.Offline == true) ? "Present" :
                linked.All(p => p.Offline == false) ? "Present" : "MixedPartitionState";
            if (onlineStatus == "Present")
                online = linked[0].Offline == true ? "Offline" : "Online";
            Add(entity, "associatedPartitionOnlineState", online, OnlineSource, partitionAt, onlineStatus,
                evidence: "Inferred");

            var candidates = unique ? bb.Where(b => b.Key == volume.Key).Take(2).ToArray() : [];
            string status = !vc ? "PartialVolumeSource" : !bc ? Missing(Coverage(protection)) :
                !Comparable(volumeAt, protectionAt) ? "OutsideComparisonWindow" :
                !unique ? "AmbiguousVolume" :
                candidates.Length == 0 ? "NotObserved" :
                candidates.Length != 1 ? "AmbiguousProtectionRecord" :
                candidates[0].State is 0 or 1 ? "Present" : "Unresolved";
            string? protectionState = status == "Present" ? candidates[0].State == 1 ? "On" : "Off" : null;
            Add(entity, "bitLockerProtectionState", protectionState, ProtectionSource, protectionAt, status);
            // Protection Off alone does not establish decrypted or suspended state.
            Add(entity, "bitLockerConversionState", null, ProtectionSource, protectionAt, "NotCollected");
        }
        token.ThrowIfCancellationRequested();
        return rows.AsReadOnly();

        void Add(string entity, string field, object? value, string source, DateTimeOffset at,
            string? status = null, string evidence = "Observed") =>
            rows.Add(new(entity, field, value, source, at.ToUniversalTime(),
                ValueStatus: status ?? (value is null ? "Unresolved" : "Present"),
                EvidenceType: value is null ? "NotChecked" : evidence, Classification: DataClassification.Restricted));
    }

    private static bool Comparable(DateTimeOffset a, DateTimeOffset b) =>
        (a - b).Duration() <= TimeSpan.FromMinutes(2);
    private static T[] Bounded<T>(WindowsCpuDimmInventory.Sample<T> sample) =>
        sample.Coverage is "Observed" or "Partial" ? sample.Rows.Take(Limit).ToArray() : [];
    private static bool Complete<T>(WindowsCpuDimmInventory.Sample<T> sample) =>
        sample.Coverage == "Observed" && sample.Rows.Count <= Limit;
    private static string Coverage<T>(WindowsCpuDimmInventory.Sample<T> sample) =>
        sample.Coverage == "Observed" && sample.Rows.Count > Limit ? "Partial" : sample.Coverage;
    private static string Missing(string coverage) => coverage switch
    {
        "AccessDenied" => "NotAccessible",
        "Unavailable" => "Unresolved",
        _ => "PartialSource"
    };
}
