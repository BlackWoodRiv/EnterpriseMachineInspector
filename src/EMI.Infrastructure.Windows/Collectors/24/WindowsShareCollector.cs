using System.Runtime.InteropServices;
using EMI.Abstractions;
using EMI.Domain;

namespace EMI.Infrastructure.Windows.Collectors;

public sealed partial class WindowsShareCollector : ICollector
{
    private const int MaximumShares = 512;
    private const uint PreferredBufferBytes = 64 * 1024;
    private const uint ErrorAccessDenied = 5;
    private const uint ErrorMoreData = 234;
    private const uint ServerServiceNotStarted = 2114;
    private const uint ShareTypeMask = 0xff;
    private const uint SpecialShareFlag = 0x80000000;
    private const string Source = "NetShareEnum(LocalMachine, level 1)";

    private readonly Func<bool> isSupported;
    private readonly Func<CancellationToken, ShareSnapshot> snapshot;

    public WindowsShareCollector() : this(OperatingSystem.IsWindows, ReadLocalShares)
    {
    }

    internal WindowsShareCollector(Func<bool> isSupported, Func<CancellationToken, ShareSnapshot> snapshot)
    {
        this.isSupported = isSupported;
        this.snapshot = snapshot;
    }

    public CollectorDescriptor Descriptor { get; } = new("24", "Shared folders");

    public Task<Collection> CollectAsync(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (!isSupported())
            return Task.FromResult(new Collection(RunStatus.NotSupported, "Live collection requires Windows.", []));

        var result = snapshot(cancellationToken);
        var now = DateTimeOffset.UtcNow;
        var observations = new List<Observation>();
        var status = result.ServiceAvailable ? "Present" : "NotAccessible";
        observations.Add(new Observation("localShares", "observedShareCount",
            result.ServiceAvailable ? result.Entries.Count : null, Source, now, "count", status,
            Classification: DataClassification.Restricted));

        foreach (var share in result.Entries.OrderBy(entry => entry.Name, StringComparer.OrdinalIgnoreCase))
        {
            cancellationToken.ThrowIfCancellationRequested();
            string entity = $"share:{share.Name}";
            string? type = (share.Type & ShareTypeMask) switch
            {
                0 => "Disk",
                1 => "PrintQueue",
                2 => "Device",
                3 => "IPC",
                _ => null
            };

            observations.Add(new Observation(entity, "name", share.Name, Source, now,
                Classification: DataClassification.Restricted));
            observations.Add(new Observation(entity, "typeCode", share.Type, Source, now,
                Classification: DataClassification.Restricted));
            observations.Add(new Observation(entity, "type", type, Source, now,
                ValueStatus: type is null ? "Unresolved" : "Present", Classification: DataClassification.Restricted));
            observations.Add(new Observation(entity, "specialShare", (share.Type & SpecialShareFlag) != 0, Source, now,
                Classification: DataClassification.Restricted));
        }

        return Task.FromResult(new Collection(RunStatus.Partial,
            "Visible local share names and types. Paths, permissions and remote reachability were not queried.", observations,
            !result.ServiceAvailable ? "ShareServiceUnavailable" : result.Truncated ? "ShareInventoryLimit" : null));
    }

    private static ShareSnapshot ReadLocalShares(CancellationToken token)
    {
        uint resume = 0;
        // A null server name targets the local computer. One bounded page is sufficient for this inventory slice.
        uint result = NetShareEnum(null, 1, out IntPtr buffer, PreferredBufferBytes,
            out uint count, out _, ref resume);
        try
        {
            if (result == ServerServiceNotStarted)
                return new ShareSnapshot([], false, ServiceAvailable: false);
            if (result == ErrorAccessDenied)
                throw new UnauthorizedAccessException("Local share enumeration access was denied.");
            if (result is not (0 or ErrorMoreData))
                throw new IOException("Local share enumeration failed.");
            if (buffer == IntPtr.Zero && count != 0)
                throw new IOException("Local share enumeration did not return its entries.");

            int stride = Marshal.SizeOf<NativeShareEntry>();
            var entries = new List<ShareEntry>();
            for (int i = 0; i < Math.Min(count, MaximumShares); i++)
            {
                token.ThrowIfCancellationRequested();
                var native = Marshal.PtrToStructure<NativeShareEntry>(IntPtr.Add(buffer, i * stride));
                string? name = Marshal.PtrToStringUni(native.Name);
                if (!string.IsNullOrEmpty(name))
                    entries.Add(new ShareEntry(name, native.Type));
            }

            return new ShareSnapshot(entries, result == ErrorMoreData || count > MaximumShares);
        }
        finally
        {
            if (buffer != IntPtr.Zero)
                NetApiBufferFree(buffer);
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct NativeShareEntry
    {
        public IntPtr Name;
        public uint Type;
        public IntPtr Remark;
    }

    [LibraryImport("netapi32.dll", StringMarshalling = StringMarshalling.Utf16)]
    private static partial uint NetShareEnum(string? serverName, uint level, out IntPtr buffer, uint preferredMaximumLength,
        out uint entriesRead, out uint totalEntries, ref uint resumeHandle);

    [LibraryImport("netapi32.dll")]
    private static partial uint NetApiBufferFree(IntPtr buffer);

    internal sealed record ShareEntry(string Name, uint Type);
    internal sealed record ShareSnapshot(IReadOnlyList<ShareEntry> Entries, bool Truncated, bool ServiceAvailable = true);
}
