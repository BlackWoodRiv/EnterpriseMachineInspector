using EMI.Domain;

namespace EMI.Infrastructure.Windows.Collectors;

/// <summary>Read-only provider metadata; no volume opens, encryption operations,
/// recovery information or protector queries. Partition online state is not volume accessibility.</summary>
internal static class WindowsVolumePosture
{
    internal sealed record Protection(Guid? Key, uint? State, uint? Conversion = null);
    internal sealed record Availability(Guid? Key, uint? State);
    private const string AvailabilitySource = "Local WMI Win32_Volume.Availability (provider reported)";
    private const string ConversionSource = "Local WMI Win32_EncryptableVolume.ConversionStatus (provider snapshot)";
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
            "SELECT DeviceID, ProtectionStatus, ConversionStatus FROM Win32_EncryptableVolume",
            row => new Protection(WindowsStorageLayout.VolumeKey((object?)row.DeviceID),
                WindowsDiskInventory.Code((object?)row.ProtectionStatus),
                WindowsDiskInventory.Code((object?)row.ConversionStatus)), token,
            @"root\CIMV2\Security\MicrosoftVolumeEncryption");
        var protectionAt = DateTimeOffset.UtcNow;
        var availability = WindowsCpuDimmInventory.Query<Availability>(
            "SELECT DeviceID, Availability FROM Win32_Volume",
            row => new Availability(WindowsStorageLayout.VolumeKey((object?)row.DeviceID),
                WindowsDiskInventory.Code((object?)row.Availability)), token);
        return Project(volumes, partitions, protection, volumeAt, partitionAt, protectionAt, token,
            availability, DateTimeOffset.UtcNow);
    }

    internal static string? FileSystem(object? raw) => raw is string s && s.Length is > 0 and <= 32 &&
        s.All(c => char.IsAsciiLetterOrDigit(c) || c == '_' || c == '-') ? s.ToUpperInvariant() : null;

    internal static IReadOnlyList<Observation> Project(
        WindowsCpuDimmInventory.Sample<WindowsStorageLayout.Volume> volumes,
        WindowsCpuDimmInventory.Sample<WindowsStorageLayout.Partition> partitions,
        WindowsCpuDimmInventory.Sample<Protection> protection,
        DateTimeOffset volumeAt, DateTimeOffset partitionAt, DateTimeOffset protectionAt,
        CancellationToken token, WindowsCpuDimmInventory.Sample<Availability>? availability = null,
        DateTimeOffset? availabilityAt = null)
    {
        token.ThrowIfCancellationRequested();
        var rows = new List<Observation>();
        var vv = Bounded(volumes);
        var pp = Bounded(partitions);
        var bb = Bounded(protection);
        bool vc = Complete(volumes), pc = Complete(partitions), bc = Complete(protection);
        var aa = availability is null ? [] : Bounded(availability);
        DateTimeOffset aaAt = availabilityAt ?? volumeAt;
        Add("storage:posture:coverage", "availabilitySourceCoverage",
            availability is null ? "NotCollected" : Coverage(availability), AvailabilitySource, aaAt);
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
            // A valid conversion sample is independent of the protection code.
            string? conversion = candidates.Length == 1 ? ConversionLabel(candidates[0].Conversion) : null;
            string conversionStatus = !vc ? "PartialVolumeSource" : !bc ? Missing(Coverage(protection)) :
                !Comparable(volumeAt, protectionAt) ? "OutsideComparisonWindow" :
                !unique ? "AmbiguousVolume" :
                candidates.Length == 0 ? "NotObserved" :
                candidates.Length != 1 ? "AmbiguousProtectionRecord" :
                candidates[0].Conversion is null ? "NotCollected" :
                conversion is null ? "Unresolved" : "Present";
            Add(entity, "bitLockerConversionState", conversionStatus == "Present" ? conversion : null,
                ConversionSource, protectionAt, conversionStatus);

            var available = unique ? aa.Where(a => a.Key == volume.Key).Take(2).ToArray() : [];
            string? availabilityLabel = available.Length == 1 ? AvailabilityLabel(available[0].State) : null;
            string availabilityStatus = !vc ? "PartialVolumeSource" :
                availability is null ? "NotCollected" :
                !Complete(availability) ? Missing(Coverage(availability)) :
                !availabilityAt.HasValue || !Comparable(volumeAt, aaAt) ? "OutsideComparisonWindow" :
                !unique ? "AmbiguousVolume" :
                available.Length == 0 ? "NotObserved" :
                available.Length != 1 ? "AmbiguousAvailabilityRecord" :
                availabilityLabel is null ? "Unresolved" : "Present";
            Add(entity, "volumeAvailability", availabilityStatus == "Present" ? availabilityLabel : null,
                AvailabilitySource, aaAt, availabilityStatus);
            // Running/full power is not proof of mount or caller access. Only the provider's
            // explicit offline code establishes reported offline state.
            string? onlineState = availabilityStatus == "Present" ? available[0].State switch
            {
                3 => "RunningReported", 8 => "OfflineReported", _ => null
            } : null;
            Add(entity, "volumeOnlineState", onlineState, AvailabilitySource, aaAt,
                onlineState is not null ? "Present" : availabilityStatus == "Present" ? "Unresolved" : availabilityStatus);
        }
        token.ThrowIfCancellationRequested();
        return rows.AsReadOnly();

        void Add(string entity, string field, object? value, string source, DateTimeOffset at,
            string? status = null, string evidence = "Observed") =>
            rows.Add(new(entity, field, value, source, at.ToUniversalTime(),
                ValueStatus: status ?? (value is null ? "Unresolved" : "Present"),
                EvidenceType: value is null ? "NotChecked" : evidence, Classification: DataClassification.Restricted));
    }

    // Microsoft Win32_Volume.Availability and Win32_EncryptableVolume.ConversionStatus.
    // These are snapshots; no method which mounts or changes encryption is invoked.
    internal static string? AvailabilityLabel(uint? code) => code switch
    {
        3 => "RunningOrFullPower", 4 => "Warning", 7 => "PowerOff", 8 => "Offline",
        9 => "OffDuty", 10 => "Degraded", 11 => "NotInstalled", 18 => "Paused",
        19 => "NotReady", 20 => "NotConfigured", 21 => "Quiesced", _ => null
    };

    internal static string? ConversionLabel(uint? code) => code switch
    {
        0 => "FullyDecrypted", 1 => "FullyEncrypted", 2 => "Encrypting",
        3 => "Decrypting", 4 => "EncryptionPaused", 5 => "DecryptionPaused", _ => null
    };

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
