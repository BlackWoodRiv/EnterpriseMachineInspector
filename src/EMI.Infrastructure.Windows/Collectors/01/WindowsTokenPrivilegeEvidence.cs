using System.Buffers.Binary;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using EMI.Domain;
using Microsoft.Win32.SafeHandles;

namespace EMI.Infrastructure.Windows.Collectors;

/// <summary>Read-only evidence from the current effective token; never adjusts token privileges.</summary>
internal static partial class WindowsTokenPrivilegeEvidence
{
    internal const int MaximumEntries = 256;
    private const int TokenPrivileges = 3;
    private const int EntrySize = 12;
    private const int MaximumBytes = 4 + MaximumEntries * EntrySize;
    private const uint Enabled = 2;
    private const uint Removed = 4;
    private const string Source = "GetTokenInformation(TokenPrivileges)";
    internal sealed record Entry(string? Name, uint Attributes);
    internal sealed record Snapshot(string Coverage, IReadOnlyList<Entry> Entries);

    [SupportedOSPlatform("windows")]
    internal static Snapshot Read(SafeAccessTokenHandle token)
    {
        if (Query(token, TokenPrivileges, IntPtr.Zero, 0, out int size))
            return new("Unresolved", []);
        int error = Marshal.GetLastPInvokeError();
        if (error == 5) return new("AccessDenied", []);
        if (error != 122 || size < 4) return new("Unresolved", []);
        if (size > MaximumBytes) return new("LimitExceeded", []);
        IntPtr buffer = Marshal.AllocHGlobal(size);
        try
        {
            if (!Query(token, TokenPrivileges, buffer, size, out int returned))
                return new(Marshal.GetLastPInvokeError() == 5 ? "AccessDenied" : "Unresolved", []);
            if (returned < 4 || returned > size)
                return new("InvalidEvidence", []);
            byte[] data = new byte[returned];
            Marshal.Copy(buffer, data, 0, returned);
            return Parse(data, LookupName);
        }
        finally { Marshal.FreeHGlobal(buffer); }
    }

    internal static Snapshot Parse(ReadOnlySpan<byte> data, Func<uint, int, string?> lookup)
    {
        if (data.Length < 4) return new("InvalidEvidence", []);
        uint count = BinaryPrimitives.ReadUInt32LittleEndian(data);
        if (count > MaximumEntries) return new("LimitExceeded", []);
        if (data.Length != 4 + (int)count * EntrySize) return new("InvalidEvidence", []);
        var entries = new List<Entry>((int)count);
        var identities = new HashSet<(uint, int)>();
        for (int i = 0; i < (int)count; i++)
        {
            var row = data.Slice(4 + i * EntrySize, EntrySize);
            uint low = BinaryPrimitives.ReadUInt32LittleEndian(row);
            int high = BinaryPrimitives.ReadInt32LittleEndian(row[4..]);
            uint attributes = BinaryPrimitives.ReadUInt32LittleEndian(row[8..]);
            if (!identities.Add((low, high)) || (attributes & Removed) != 0)
                return new("InvalidEvidence", []);
            string? name = lookup(low, high);
            if (name is not { Length: > 2 and <= 128 } || !name.All(char.IsAsciiLetterOrDigit))
                name = null;
            entries.Add(new(name, attributes));
        }
        return new(entries.Any(entry => entry.Name is null) ? "Partial" : "Observed", entries);
    }

    internal static IReadOnlyList<Observation> Project(Snapshot snapshot, DateTimeOffset at)
    {
        var rows = new List<Observation>();
        const string summary = "execution:tokenPrivileges";
        bool observed = snapshot.Coverage is "Observed" or "Partial";
        string missing = snapshot.Coverage switch
        {
            "AccessDenied" => "NotAccessible",
            "LimitExceeded" => "NotCollected",
            _ => "Unresolved"
        };
        void Add(string entity, string field, object? value, string? unit = null, string? status = null) =>
            rows.Add(new(entity, field, value, Source, at, unit,
                ValueStatus: status ?? (value is null ? missing : "Present"), Classification: DataClassification.Restricted));
        Add(summary, "privilegeCoverage", snapshot.Coverage);
        Add(summary, "availablePrivilegeCount", observed ? snapshot.Entries.Count : null, "count");
        Add(summary, "enabledPrivilegeCount", observed ? snapshot.Entries.Count(entry => (entry.Attributes & Enabled) != 0) : null, "count");
        if (observed)
            for (int i = 0; i < snapshot.Entries.Count; i++)
            {
                var entry = snapshot.Entries[i];
                string entity = FormattableString.Invariant($"execution:tokenPrivilege:{i + 1}");
                Add(entity, "privilegeName", entry.Name, status: entry.Name is null ? "Unresolved" : "Present");
                Add(entity, "privilegeEnabled", (entry.Attributes & Enabled) != 0);
            }
        return rows;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct Luid { internal uint Low; internal int High; }

    [SupportedOSPlatform("windows")]
    private static unsafe string? LookupName(uint low, int high)
    {
        Luid luid = new() { Low = low, High = high };
        char* buffer = stackalloc char[129];
        uint size = 129;
        if (!Lookup(IntPtr.Zero, &luid, buffer, ref size) || size is 0 or > 128)
            return null;
        return new string(buffer, 0, (int)size);
    }

    [LibraryImport("advapi32.dll", EntryPoint = "GetTokenInformation", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool Query(SafeAccessTokenHandle token, int informationClass, IntPtr buffer,
        int size, out int returnedSize);

    [LibraryImport("advapi32.dll", EntryPoint = "LookupPrivilegeNameW", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static unsafe partial bool Lookup(IntPtr system, Luid* luid, char* buffer, ref uint size);
}
