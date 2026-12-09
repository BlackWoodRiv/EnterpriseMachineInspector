using EMI.Domain;

namespace EMI.Application.Analysis;

public enum BackupFileMetadataState { NotSampled, Missing, AccessDenied, Locked, Unavailable, Observed }

public readonly record struct ScopedBackupFileMetadata(Guid FileKey, BackupFileMetadataState State,
    DateTimeOffset? CapturedAt = null, ulong? LengthBytes = null, DateTimeOffset? LastWriteAt = null);

/// <summary>Reports only bounded supplied backup metadata. It never opens a file or reads a payload.</summary>
public static class BackupFileMetadataReportEvidence
{
    public const int MaximumFiles = 128;
    public const int MaximumRows = 512;

    public static Collection Project(IReadOnlyList<Guid> expectedFiles, IReadOnlyList<ScopedBackupFileMetadata> supplied,
        DateTimeOffset asOf)
    {
        ArgumentNullException.ThrowIfNull(expectedFiles);
        ArgumentNullException.ThrowIfNull(supplied);
        const string entity = "backup.fileMetadata";
        var at = asOf.ToUniversalTime();
        Observation Field(string name, object? value, string? unit = null) =>
            new(entity, name, value, "Scoped supplied backup-file metadata", at, unit,
                value is null ? "Unresolved" : "Present", "Inferred", Classification: DataClassification.Restricted);

        if (expectedFiles.Count > MaximumFiles || supplied.Count > MaximumRows)
            return new(RunStatus.Partial, "Backup metadata budget exceeded before producing evidence.", [Field("limitExceeded", true)]);
        var expected = new HashSet<Guid>();
        foreach (var key in expectedFiles)
            if (key == Guid.Empty || !expected.Add(key))
                throw new ArgumentException("Expected unique approved file identities.", nameof(expectedFiles));

        var rows = new Dictionary<Guid, ScopedBackupFileMetadata>();
        var conflicts = new HashSet<Guid>();
        var invalid = new HashSet<Guid>();
        int rejectedForeign = 0;
        foreach (var entry in supplied)
        {
            if (!expected.Contains(entry.FileKey)) { rejectedForeign++; continue; }
            if (!Valid(entry, asOf))
            {
                invalid.Add(entry.FileKey);
                continue;
            }
            if (!rows.TryAdd(entry.FileKey, entry) && rows[entry.FileKey] != entry)
                conflicts.Add(entry.FileKey);
        }

        int observed = 0, missing = 0, denied = 0, locked = 0, unavailable = 0, unsampled = 0;
        bool overflow = false;
        ulong bytes = 0;
        DateTimeOffset? oldest = null, newest = null;
        foreach (var key in expected)
        {
            if (conflicts.Contains(key) || invalid.Contains(key))
                continue;
            if (!rows.TryGetValue(key, out var entry)) { unsampled++; continue; }
            switch (entry.State)
            {
                case BackupFileMetadataState.NotSampled: unsampled++; break;
                case BackupFileMetadataState.Missing: missing++; break;
                case BackupFileMetadataState.AccessDenied: denied++; break;
                case BackupFileMetadataState.Locked: locked++; break;
                case BackupFileMetadataState.Unavailable: unavailable++; break;
                case BackupFileMetadataState.Observed:
                    observed++;
                    ulong length = entry.LengthBytes!.Value;
                    if (ulong.MaxValue - bytes < length)
                        overflow = true;
                    if (!overflow)
                        bytes += length;
                    var timestamp = entry.LastWriteAt!.Value.ToUniversalTime();
                    if (oldest is null || timestamp < oldest) oldest = timestamp;
                    if (newest is null || timestamp > newest) newest = timestamp;
                    break;
            }
        }

        bool complete = expected.Count > 0 && observed + missing == expected.Count && rejectedForeign == 0 && !overflow;
        return new(complete ? RunStatus.Success : RunStatus.Partial,
            "Approved backup-file metadata only. File presence and modification age do not establish restore readiness.",
            Array.AsReadOnly(new[]
            {
                Field("expectedFiles", expected.Count, "count"),
                Field("observedFiles", observed, "count"),
                Field("explicitlyMissingFiles", missing, "count"),
                Field("deniedFiles", denied, "count"),
                Field("lockedFiles", locked, "count"),
                Field("unavailableFiles", unavailable, "count"),
                Field("notSampledFiles", unsampled, "count"),
                Field("conflictingFiles", conflicts.Count, "count"),
                Field("invalidFiles", invalid.Count, "count"),
                Field("rejectedForeignClaims", rejectedForeign, "count"),
                Field("observedByteSubtotal", observed > 0 && !overflow ? bytes : null, "bytes"),
                Field("byteSubtotalOverflow", overflow),
                Field("oldestObservedLastWriteUtc", oldest),
                Field("newestObservedLastWriteUtc", newest),
                Field("newestObservedWriteAgeAtAssessment", newest is { } time
                    ? (decimal)(asOf - time).Ticks / TimeSpan.TicksPerSecond : null, "seconds")
            }));
    }

    private static bool Valid(ScopedBackupFileMetadata entry, DateTimeOffset asOf)
    {
        if (!Enum.IsDefined(entry.State) || (entry.CapturedAt is { } captured && (captured == default || captured > asOf)))
            return false;
        if (entry.State != BackupFileMetadataState.Observed)
            return entry.LengthBytes is null && entry.LastWriteAt is null;
        return entry.CapturedAt is { } capture && entry.LengthBytes is not null &&
            entry.LastWriteAt is { } lastWrite && lastWrite != default && lastWrite <= capture;
    }
}
