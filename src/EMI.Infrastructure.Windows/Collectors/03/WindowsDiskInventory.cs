using EMI.Domain;

namespace EMI.Infrastructure.Windows.Collectors;

/// <summary>Local storage-provider inventory, without disk handles, serials, paths, or changes.</summary>
internal static class WindowsDiskInventory
{
    internal sealed record Disk(uint? Bus, ulong? Size, uint? Media = null, uint? Health = null);
    private const string StorageNamespace = @"root\Microsoft\Windows\Storage";
    private const string PhysicalSource = "Local Storage WMI MSFT_PhysicalDisk";
    private const string DeviceSource = "Local Storage WMI MSFT_Disk";

    internal static IReadOnlyList<Observation> Read(CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        if (!OperatingSystem.IsWindows()) return [];
        var physical = WindowsCpuDimmInventory.Query<Disk>(
            "SELECT BusType, Size, MediaType, HealthStatus FROM MSFT_PhysicalDisk",
            row => new Disk(Code(row.BusType), WindowsCpuDimmInventory.ToULong(row.Size),
                Code(row.MediaType), Code(row.HealthStatus)), token, StorageNamespace);
        var physicalAt = DateTimeOffset.UtcNow;
        token.ThrowIfCancellationRequested();
        var devices = WindowsCpuDimmInventory.Query<Disk>(
            "SELECT BusType, Size, HealthStatus FROM MSFT_Disk",
            row => new Disk(Code(row.BusType), WindowsCpuDimmInventory.ToULong(row.Size),
                Health: Code(row.HealthStatus)), token, StorageNamespace);
        return Project(physical, devices, physicalAt, DateTimeOffset.UtcNow, token);
    }

    // Zero is a legitimate provider code (e.g. healthy). It is not a missing value.
    internal static uint? Code(object? raw) => raw switch
    {
        byte n => n, ushort n => n, uint n => n, int n when n >= 0 => (uint)n,
        short n when n >= 0 => (uint)n,
        _ => null
    };

    internal static string? BusLabel(uint? code) => code switch
    {
        1 => "SCSI", 2 => "ATAPI", 3 => "ATA", 4 => "IEEE1394", 5 => "SSA",
        6 => "FibreChannel", 7 => "USB", 8 => "RAID", 9 => "iSCSI", 10 => "SAS",
        11 => "SATA", 12 => "SD", 13 => "MMC", 14 => "Virtual", 15 => "FileBackedVirtual",
        16 => "StorageSpaces", 17 => "NVMe", _ => null
    };

    internal static IReadOnlyList<Observation> Project(WindowsCpuDimmInventory.Sample<Disk> physical,
        WindowsCpuDimmInventory.Sample<Disk> devices, DateTimeOffset physicalAt, DateTimeOffset devicesAt,
        CancellationToken token)
    {
        var rows = new List<Observation>();
        ProjectSource(physical, "hardware:physicalDisk", PhysicalSource, physicalAt, true);
        ProjectSource(devices, "hardware:diskDevice", DeviceSource, devicesAt, false);
        return rows.AsReadOnly();

        void ProjectSource(WindowsCpuDimmInventory.Sample<Disk> sample, string entity,
            string source, DateTimeOffset at, bool physicalProvider)
        {
            token.ThrowIfCancellationRequested();
            bool usable = sample.Coverage is "Observed" or "Partial";
            var entries = usable ? sample.Rows.Take(WindowsCpuDimmInventory.MaximumRows).ToArray() : [];
            string coverage = sample.Coverage == "Observed" && sample.Rows.Count > entries.Length
                ? "Partial" : sample.Coverage;
            Add(entity, "inventoryCoverage", coverage);
            string countStatus = coverage switch
            {
                "Observed" => "Present", "Partial" => "Partial",
                "AccessDenied" => "NotAccessible", _ => "Unresolved"
            };
            Add(entity, "observedRecordCount", usable ? entries.Length : null, "count", countStatus);
            int virtualCount = 0, physicalReportedCount = 0, unknownCount = 0;
            for (int i = 0; i < entries.Length; i++)
            {
                token.ThrowIfCancellationRequested();
                var item = entries[i];
                string id = FormattableString.Invariant($"{entity}:{i + 1}");
                string? bus = BusLabel(item.Bus);
                // A nonvirtual bus alone cannot establish physical hardware (e.g. a guest's virtual SCSI controller).
                // A physical-provider record is provider-reported, not proof of bare-metal topology.
                string? kind = item.Bus is 14 or 15 or 16 ? "VirtualReported" :
                    physicalProvider && bus is not null ? "PhysicalProviderReported" : null;
                if (kind == "VirtualReported") virtualCount++;
                else if (kind == "PhysicalProviderReported") physicalReportedCount++;
                else unknownCount++;
                Add(id, "busType", bus);
                Add(id, "diskKind", kind);
                Add(id, "reportedSize", item.Size is > 0 ? item.Size : null, "bytes");
                Add(id, "reportedHealth", item.Health switch
                {
                    0 => "Healthy", 1 => "Warning", 2 => "Unhealthy", _ => null
                });
                if (physicalProvider)
                    Add(id, "mediaType", item.Media switch { 3 => "HDD", 4 => "SSD", 5 => "SCM", _ => null });
                // This inventory does not obtain independent reliability-counter measurements.
                Add(id, "temperatureCelsius", null, "Celsius", "NotCollected");
            }
            Add(entity, "virtualReportedCount", usable ? virtualCount : null, "count", countStatus);
            Add(entity, "physicalProviderReportedCount", usable ? physicalReportedCount : null, "count", countStatus);
            Add(entity, "unclassifiedCount", usable ? unknownCount : null, "count", countStatus);

            void Add(string id, string field, object? value, string? unit = null, string? status = null) =>
                rows.Add(new(id, field, value, source, at.ToUniversalTime(), unit,
                    ValueStatus: status ?? (value is null ? "Unresolved" : "Present"),
                    EvidenceType: value is null ? "NotChecked" : "Configured"));
        }
    }
}
