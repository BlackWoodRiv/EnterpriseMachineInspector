using System.Runtime.InteropServices;
using System.Security;
using EMI.Abstractions;
using EMI.Domain;

namespace EMI.Infrastructure.Windows.Collectors;

public sealed partial class WindowsVolumeCollector : ICollector
{
    private readonly Func<bool> isSupported;
    private readonly Func<IEnumerable<VolumeProbe>> enumerate;

    public WindowsVolumeCollector() : this(OperatingSystem.IsWindows, EnumerateDriveLetters)
    {
    }

    internal WindowsVolumeCollector(Func<bool> isSupported, Func<IEnumerable<VolumeProbe>> enumerate)
    {
        this.isSupported = isSupported;
        this.enumerate = enumerate;
    }

    public CollectorDescriptor Descriptor { get; } = new("04", "Storage");

    public Task<Collection> CollectAsync(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (!isSupported())
            return Task.FromResult(new Collection(RunStatus.NotSupported, "Live collection requires Windows.", []));

        var observations = new List<Observation>();
        foreach (var volume in enumerate())
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (volume.Type != DriveType.Fixed)
                continue;

            Read("fileSystem", volume.FileSystem);
            Read("volumeLabel", volume.Label);
            Read("volumeGuidPath", volume.GuidPath, source: "GetVolumeNameForVolumeMountPointW");
            var capacity = Read("capacity", volume.Capacity, "bytes");
            var free = Read("free", volume.Free, "bytes");
            Read("availableToCaller", volume.AvailableToCaller, "bytes");

            // Free space and capacity are separate samples. Avoid reporting negative usage if they disagree.
            if (capacity is long total && free is long remaining && remaining >= 0 && total >= remaining)
            {
                observations.Add(new Observation(volume.Path, "used", total - remaining,
                    "DriveInfo.TotalSize - DriveInfo.TotalFreeSpace", DateTimeOffset.UtcNow, "bytes",
                    EvidenceType: "Inferred", Confidence: "Medium"));
            }

            object? Read(string field, Func<object?> read, string? unit = null, string source = "System.IO.DriveInfo")
            {
                cancellationToken.ThrowIfCancellationRequested();
                object? value = null;
                string status;
                try
                {
                    value = read();
                    status = value is null ? "NotAccessible" : "Present";
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or SecurityException)
                {
                    status = "NotAccessible";
                }

                observations.Add(new Observation(volume.Path, field, value, source, DateTimeOffset.UtcNow, unit, status));
                return value;
            }
        }

        return Task.FromResult(new Collection(RunStatus.Partial,
            "Fixed drive letters only. Physical disks, partitions and mount-only volumes are pending.", observations));
    }

    private static IEnumerable<VolumeProbe> EnumerateDriveLetters() =>
        DriveInfo.GetDrives().Select(drive => new VolumeProbe(drive.Name, drive.DriveType,
            () => drive.DriveFormat, () => drive.VolumeLabel, () => ReadGuidPath(drive.Name),
            () => drive.TotalSize, () => drive.TotalFreeSpace, () => drive.AvailableFreeSpace));

    private static unsafe string? ReadGuidPath(string root)
    {
        // A volume GUID path is a fixed-format root such as \\?\Volume{GUID}\.
        const int length = 64;
        char* buffer = stackalloc char[length];
        return GetVolumeNameForVolumeMountPoint(root, buffer, length) ? new string(buffer) : null;
    }

    [LibraryImport("kernel32.dll", EntryPoint = "GetVolumeNameForVolumeMountPointW",
        StringMarshalling = StringMarshalling.Utf16)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static unsafe partial bool GetVolumeNameForVolumeMountPoint(string root, char* volumePath, uint length);

    internal sealed record VolumeProbe(string Path, DriveType Type, Func<object?> FileSystem, Func<object?> Label,
        Func<object?> GuidPath, Func<object?> Capacity, Func<object?> Free, Func<object?> AvailableToCaller);
}
