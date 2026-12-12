using System.Runtime.InteropServices;
using EMI.Domain;
using EMI.Infrastructure.Windows.Security;

namespace EMI.Infrastructure.Windows.Collectors;

/// <summary>Local volume-manager metadata only. Mounted folders are not opened or traversed.
/// Observations use report-local indices, never raw GUIDs or directory mount paths.</summary>
internal static partial class WindowsVolumeMountInventory
{
    internal const int MaximumVolumes = 256;
    internal const int MaximumPathCharacters = 32768;
    internal const int MaximumMountsPerVolume = 256;
    private const int NoMoreFiles = 18;
    private const int AccessDenied = 5;
    private const int MoreData = 234;
    internal sealed record MountCounts(string Coverage, int? Letters = null, int? Directories = null);
    internal sealed record Volume(Guid Key, DriveType Type, MountCounts Mounts);
    internal sealed record Snapshot(string Coverage, IReadOnlyList<Volume> Volumes);

    internal static IReadOnlyList<Observation> Project(Snapshot snapshot, DateTimeOffset at, CancellationToken token)
    {
        const string inventorySource = "Local FindFirstVolumeW/FindNextVolumeW";
        const string typeSource = "Local GetDriveTypeW on enumerated volume GUID root";
        const string mountSource = "Local GetVolumePathNamesForVolumeNameW (non-atomic mount metadata)";
        const string coverage = "storage:localVolumeMountCoverage";
        var rows = new List<Observation>();
        var candidates = snapshot.Volumes.Take(MaximumVolumes + 1).ToArray();
        var sample = candidates.Take(MaximumVolumes).Where(v => v.Key != Guid.Empty)
            .GroupBy(v => v.Key).Select(group => group.Distinct().Take(2).ToArray()).ToArray();
        int duplicatesOrInvalid = Math.Min(candidates.Length, MaximumVolumes) - sample.Length;
        bool known = snapshot.Coverage is "Complete" or "Partial" or "Truncated";
        bool complete = snapshot.Coverage == "Complete" && candidates.Length <= MaximumVolumes &&
            duplicatesOrInvalid == 0;
        var typeCounts = new Dictionary<DriveType, int>();
        var patterns = new Dictionary<string, int>(StringComparer.Ordinal);
        Add(coverage, "volumeEnumerationCoverage", !known ? snapshot.Coverage :
            complete ? "Complete" : snapshot.Coverage == "Truncated" || candidates.Length > MaximumVolumes
                ? "Truncated" : "Partial", inventorySource);
        Add(coverage, "observedDistinctVolumeCount", known ? sample.Length : null, inventorySource, "count");
        if (!known) return rows.AsReadOnly();
        Add(coverage, "duplicateOrInvalidVolumeRows", duplicatesOrInvalid, inventorySource, "count");
        for (int i = 0; i < sample.Length; i++)
        {
            token.ThrowIfCancellationRequested();
            string entity = FormattableString.Invariant($"storage:localVolume:{i + 1}");
            var group = sample[i];
            var v = group[0];
            var type = group.All(item => item.Type == v.Type) && Enum.IsDefined(v.Type) ? v.Type : DriveType.Unknown;
            var mounts = group.All(item => item.Mounts == v.Mounts) ? v.Mounts : new MountCounts("Ambiguous");
            bool mountComplete = mounts.Coverage == "Complete" &&
                mounts.Letters is >= 0 and <= 26 && mounts.Directories is >= 0 and <= MaximumMountsPerVolume &&
                mounts.Letters + mounts.Directories <= MaximumMountsPerVolume;
            string pattern = !mountComplete ? "MountEvidenceIncomplete" :
                (mounts.Letters > 0, mounts.Directories > 0) switch
                {
                    (true, true) => "DriveLetterAndDirectory",
                    (true, false) => "DriveLetterOnly",
                    (false, true) => "DirectoryMountOnly",
                    _ => "NoMountsInCompleteSample"
                };
            typeCounts[type] = typeCounts.GetValueOrDefault(type) + 1;
            patterns[pattern] = patterns.GetValueOrDefault(pattern) + 1;
            Add(entity, "reportedVolumeType", type.ToString(), typeSource);
            Add(entity, "mountMetadataCoverage", mountComplete ? "Complete" :
                mounts.Coverage == "Complete" ? "InvalidEvidence" : mounts.Coverage, mountSource);
            Add(entity, "observedDriveLetterMountCount", mountComplete ? mounts.Letters : null, mountSource, "count");
            Add(entity, "observedDirectoryMountCount", mountComplete ? mounts.Directories : null, mountSource, "count");
            Add(entity, "mountPattern", pattern, mountSource);
        }
        foreach (var type in Enum.GetValues<DriveType>())
            Add(coverage, "sampledVolumeType" + type, typeCounts.GetValueOrDefault(type), typeSource, "count");
        foreach (var pattern in new[] { "DriveLetterAndDirectory", "DriveLetterOnly", "DirectoryMountOnly",
            "NoMountsInCompleteSample", "MountEvidenceIncomplete" })
            Add(coverage, "sampled" + pattern + "VolumeCount", patterns.GetValueOrDefault(pattern), mountSource, "count");
        return rows.AsReadOnly();

        void Add(string entity, string field, object? value, string source, string? unit = null) =>
            rows.Add(new(entity, field, value, source, at.ToUniversalTime(), Unit: unit,
                ValueStatus: value is null ? "Unresolved" : "Present", EvidenceType: "Inferred",
                Classification: DataClassification.Restricted));
    }

    /// <summary>Only a complete, bounded MULTI_SZ can establish the absence of a mount kind.</summary>
    internal static MountCounts ParseMounts(ReadOnlySpan<char> buffer)
    {
        if (buffer.IsEmpty || buffer.Length > MaximumPathCharacters || buffer[^1] != '\0')
            return new("InvalidEvidence");
        if (buffer[0] == '\0')
            return buffer.ContainsAnyExcept('\0') ? new("InvalidEvidence") : new("Complete", 0, 0);
        var letters = new HashSet<char>();
        var directories = new HashSet<string>(StringComparer.Ordinal);
        int seen = 0;
        while (!buffer.IsEmpty && buffer[0] != '\0')
        {
            int end = buffer.IndexOf('\0');
            if (end < 0 || ++seen > MaximumMountsPerVolume) return new("Truncated");
            var path = buffer[..end];
            buffer = buffer[(end + 1)..];
            if (path.Length < 3 || !char.IsAsciiLetter(path[0]) || path[1] != ':' ||
                path[2] != '\\' || path[^1] != '\\')
                return new("InvalidEvidence");
            if (path.Length == 3)
                letters.Add(char.ToUpperInvariant(path[0]));
            else
            {
                if (!WindowsFileScope.TryNormalizeRoot(path.ToString(), out var normalized) || normalized.Length <= 3)
                    return new("InvalidEvidence");
                directories.Add(normalized);
            }
        }
        if (buffer.IsEmpty || buffer.ContainsAnyExcept('\0')) return new("InvalidEvidence");
        return new("Complete", letters.Count, directories.Count);
    }

    internal static bool TryVolumeKey(ReadOnlySpan<char> value, out Guid key)
    {
        const string prefix = @"\\?\Volume{";
        key = Guid.Empty;
        return value.Length == prefix.Length + 38 &&
            value.StartsWith(prefix, StringComparison.OrdinalIgnoreCase) && value[^2] == '}' &&
            value[^1] == '\\' && Guid.TryParseExact(value.Slice(prefix.Length, 36), "D", out key) && key != Guid.Empty;
    }

    internal static IReadOnlyList<Observation> Read(CancellationToken token)
    {
        if (!OperatingSystem.IsWindows()) return [];
        var snapshot = ReadLocal(token);
        return Project(snapshot, DateTimeOffset.UtcNow, token);
    }

    private static unsafe Snapshot ReadLocal(CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        const int nameLength = 64;
        char* name = stackalloc char[nameLength];
        new Span<char>(name, nameLength).Clear();
        nint search = FindFirstVolume(name, nameLength);
        if (search == -1)
        {
            int error = Marshal.GetLastPInvokeError();
            return new(error == NoMoreFiles ? "Complete" : error == AccessDenied ? "AccessDenied" : "Unavailable", []);
        }
        var rows = new List<Volume>();
        bool partial = false;
        int seen = 0;
        try
        {
            while (true)
            {
                token.ThrowIfCancellationRequested();
                if (++seen > MaximumVolumes) return new("Truncated", rows.AsReadOnly());
                var raw = new ReadOnlySpan<char>(name, nameLength);
                int terminator = raw.IndexOf('\0');
                if (terminator < 0 || !TryVolumeKey(raw[..terminator], out var key))
                    partial = true;
                else
                {
                    string root = raw[..terminator].ToString();
                    uint code = GetDriveType(root);
                    var type = code <= 6 ? (DriveType)code : DriveType.Unknown;
                    token.ThrowIfCancellationRequested();
                    rows.Add(new(key, type, ReadMounts(root)));
                }
                token.ThrowIfCancellationRequested();
                new Span<char>(name, nameLength).Clear();
                if (FindNextVolume(search, name, nameLength)) continue;
                int error = Marshal.GetLastPInvokeError();
                return new(error != NoMoreFiles || partial ? "Partial" : "Complete", rows.AsReadOnly());
            }
        }
        finally { FindVolumeClose(search); }
    }

    // https://learn.microsoft.com/windows/win32/api/fileapi/nf-fileapi-getvolumepathnamesforvolumenamew
    // A failed/short buffer may contain a partial list; never interpret it as complete.
    private static unsafe MountCounts ReadMounts(string volumeRoot)
    {
        var buffer = new char[MaximumPathCharacters];
        fixed (char* pointer = buffer)
        {
            if (!GetVolumePathNames(volumeRoot, pointer, MaximumPathCharacters, out uint used))
            {
                int error = Marshal.GetLastPInvokeError();
                return new(error == MoreData ? "Truncated" : error == AccessDenied ? "AccessDenied" : "Unavailable");
            }
            if (used == 0 || used > buffer.Length) return new("InvalidEvidence");
            return ParseMounts(buffer.AsSpan(0, (int)used));
        }
    }

    [LibraryImport("kernel32.dll", EntryPoint = "FindFirstVolumeW", SetLastError = true)]
    private static unsafe partial nint FindFirstVolume(char* volumeName, uint length);

    [LibraryImport("kernel32.dll", EntryPoint = "FindNextVolumeW", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static unsafe partial bool FindNextVolume(nint handle, char* volumeName, uint length);

    [LibraryImport("kernel32.dll", EntryPoint = "FindVolumeClose", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool FindVolumeClose(nint handle);

    [LibraryImport("kernel32.dll", EntryPoint = "GetDriveTypeW", StringMarshalling = StringMarshalling.Utf16)]
    private static partial uint GetDriveType(string root);

    [LibraryImport("kernel32.dll", EntryPoint = "GetVolumePathNamesForVolumeNameW", SetLastError = true,
        StringMarshalling = StringMarshalling.Utf16)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static unsafe partial bool GetVolumePathNames(string root, char* paths, uint length, out uint returnedLength);
}
