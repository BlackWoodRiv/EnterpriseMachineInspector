using System.Runtime.InteropServices;
using EMI.Abstractions;
using EMI.Domain;

namespace EMI.Infrastructure.Windows.Collectors;

public sealed partial class WindowsLocalGroupCollector : ICollector
{
    private const int MaximumGroups = 256;
    private const uint PreferredBufferBytes = 32 * 1024;
    private const uint ErrorAccessDenied = 5;
    private const uint ErrorMoreData = 234;
    private const string Source = "NetLocalGroupEnum(LocalMachine, level 0)";

    private readonly Func<bool> isSupported;
    private readonly Func<CancellationToken, GroupSnapshot> readGroups;

    public WindowsLocalGroupCollector() : this(OperatingSystem.IsWindows, ReadLocalGroups)
    {
    }

    internal WindowsLocalGroupCollector(Func<bool> isSupported, Func<CancellationToken, GroupSnapshot> readGroups)
    {
        this.isSupported = isSupported;
        this.readGroups = readGroups;
    }

    public CollectorDescriptor Descriptor { get; } = new("05", "Windows users and groups");

    public Task<Collection> CollectAsync(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (!isSupported())
            return Task.FromResult(new Collection(RunStatus.NotSupported, "Live collection requires Windows.", []));

        var snapshot = readGroups(cancellationToken);
        var observedAt = DateTimeOffset.UtcNow;
        var observations = new List<Observation>
        {
            new("localGroups", "observedGroupCount", snapshot.Status == "Present" ? snapshot.Names.Count : null,
                Source, observedAt, "count", snapshot.Status, Classification: DataClassification.Restricted)
        };
        foreach (string name in snapshot.Names.Order(StringComparer.OrdinalIgnoreCase))
        {
            cancellationToken.ThrowIfCancellationRequested();
            observations.Add(new Observation($"localGroup:{name}", "localGroupName", name, Source, observedAt,
                Classification: DataClassification.Restricted));
        }
        return Task.FromResult(new Collection(RunStatus.Partial, "Visible group names from the local Windows account database.",
            observations, snapshot.Truncated ? "LocalGroupInventoryLimit" : null));
    }

    private static GroupSnapshot ReadLocalGroups(CancellationToken cancellationToken)
    {
        nuint resumeHandle = 0;
        // A null server targets the local computer. Level 0 returns names only.
        uint result = NetLocalGroupEnum(null, 0, out nint buffer, PreferredBufferBytes,
            out uint count, out _, ref resumeHandle);
        try
        {
            if (result == ErrorAccessDenied)
                return new GroupSnapshot([], "NotAccessible");
            if (result is not (0 or ErrorMoreData) || (buffer == 0 && count != 0))
                return new GroupSnapshot([], "Unresolved");

            var names = new List<string>();
            // LOCALGROUP_INFO_0 consists of a single pointer to the group name.
            for (int index = 0; index < Math.Min(count, MaximumGroups); index++)
            {
                cancellationToken.ThrowIfCancellationRequested();
                nint namePointer = Marshal.ReadIntPtr(buffer, index * nint.Size);
                if (Marshal.PtrToStringUni(namePointer) is { Length: > 0 } name)
                    names.Add(name);
            }
            return new GroupSnapshot(names, "Present", result == ErrorMoreData || count > MaximumGroups);
        }
        finally
        {
            if (buffer != 0)
                NetApiBufferFree(buffer);
        }
    }

    [LibraryImport("netapi32.dll", StringMarshalling = StringMarshalling.Utf16)]
    private static partial uint NetLocalGroupEnum(string? serverName, uint level, out nint buffer,
        uint preferredMaximumLength, out uint entriesRead, out uint totalEntries, ref nuint resumeHandle);

    [LibraryImport("netapi32.dll")]
    private static partial uint NetApiBufferFree(nint buffer);

    internal sealed record GroupSnapshot(IReadOnlyList<string> Names, string Status, bool Truncated = false);
}
