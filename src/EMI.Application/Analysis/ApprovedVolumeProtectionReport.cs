using System.Globalization;
using EMI.Domain;

namespace EMI.Application.Analysis;

public enum SuppliedVolumeFileSystem { Ntfs, Refs, Fat32, ExFat, Other }
public enum SuppliedVolumeOnlineState { Online, Offline }
public enum SuppliedBitLockerApplicability { Applicable, NotApplicable }
public enum SuppliedBitLockerProtection { On, Off, Suspended }
public enum SuppliedBitLockerConversion { FullyEncrypted, FullyDecrypted, Encrypting, Decrypting, Paused }
public readonly record struct SuppliedBitLockerPosture(SuppliedBitLockerApplicability Applicability,
    SuppliedBitLockerProtection? Protection = null, SuppliedBitLockerConversion? Conversion = null);
public readonly record struct SuppliedVolumePostureEvidence<T>(Guid Scope, Guid Snapshot, Guid Volume,
    DateTimeOffset ObservedAt, SuppliedStorageCoverage Coverage, T? Value = null) where T : struct;

/// <summary>Projects independent, supplied volume metadata without reading or changing BitLocker,
/// exporting key material, or inferring encryption from protection or online state.</summary>
public static class ApprovedVolumeProtectionReport
{
    private const int MaximumVolumes = 64, MaximumRows = 256;
    private const string CoverageText = "Approved supplied filesystem, online state and BitLocker posture only. No path, protector, recovery key, or configuration access.";

    public static Collection Project(Guid scope, Guid snapshot, DateTimeOffset asOf,
        IReadOnlyList<Guid> approvedVolumes,
        IReadOnlyList<SuppliedVolumePostureEvidence<SuppliedVolumeFileSystem>> filesystems,
        IReadOnlyList<SuppliedVolumePostureEvidence<SuppliedVolumeOnlineState>> online,
        IReadOnlyList<SuppliedVolumePostureEvidence<SuppliedBitLockerPosture>> bitLocker)
    {
        ArgumentNullException.ThrowIfNull(approvedVolumes);
        ArgumentNullException.ThrowIfNull(filesystems);
        ArgumentNullException.ThrowIfNull(online);
        ArgumentNullException.ThrowIfNull(bitLocker);
        if (scope == Guid.Empty || snapshot == Guid.Empty || asOf == default ||
            approvedVolumes.Count is 0 or > MaximumVolumes ||
            approvedVolumes.Contains(Guid.Empty) || approvedVolumes.Distinct().Count() != approvedVolumes.Count)
            return new(RunStatus.Partial, CoverageText, [], "VolumePostureScopeOrLimit");

        DateTimeOffset reportAt = asOf.ToUniversalTime();
        var rows = new List<Observation>();
        var (byFilesystem, filesystemLimited) = Index(filesystems);
        var (byOnline, onlineLimited) = Index(online);
        var (byBitLocker, bitLockerLimited) = Index(bitLocker);
        bool complete = true;

        for (int i = 0; i < approvedVolumes.Count; i++)
        {
            Guid volume = approvedVolumes[i];
            string entity = "storage.approvedPosture.volume:" + (i + 1).ToString(CultureInfo.InvariantCulture);
            Assess(byFilesystem[volume], filesystemLimited, "fileSystemCoverage", "Approved supplied filesystem observation",
                (value, _) => Enum.IsDefined(value),
                (value, source, at) => Add(entity, "observedFileSystem", value.ToString(), source, at));
            Assess(byOnline[volume], onlineLimited, "onlineStateCoverage", "Approved supplied online-state observation",
                (value, _) => Enum.IsDefined(value),
                (value, source, at) => Add(entity, "observedOnlineState", value.ToString(), source, at));
            Assess(byBitLocker[volume], bitLockerLimited, "bitLockerCoverage", "Independent approved supplied BitLocker posture observation",
                ValidBitLocker, (value, source, at) =>
                {
                    Add(entity, "bitLockerApplicability", value.Applicability.ToString(), source, at);
                    if (value.Protection is { } protection)
                        Add(entity, "bitLockerProtection", protection.ToString(), source, at);
                    if (value.Conversion is { } conversion)
                        Add(entity, "bitLockerConversion", conversion.ToString(), source, at);
                });

            void Assess<T>(IEnumerable<SuppliedVolumePostureEvidence<T>> options, bool limited, string field, string source,
                Func<T, SuppliedStorageCoverage, bool> valid, Action<T, string, DateTimeOffset> project) where T : struct
            {
                var candidates = options.Distinct().Take(2).ToArray();
                var item = candidates.Length == 1 ? candidates[0] : default;
                string state = limited ? "LimitExceeded" : candidates.Length switch
                {
                    0 => "NotCollected",
                    2 => "Ambiguous",
                    _ when !Valid(item, valid) => "InvalidEvidence",
                    _ => item.Coverage.ToString()
                };
                var at = candidates.Length == 1 && state != "InvalidEvidence"
                    ? item.ObservedAt.ToUniversalTime() : reportAt;
                Add(entity, field, state, source, at);
                if ((state is "Complete" or "Partial") && item.Value is { } value)
                    project(value, source, at);
                complete &= state == "Complete";
            }
        }

        return new(complete ? RunStatus.Success : RunStatus.Partial, CoverageText, rows.AsReadOnly(),
            filesystemLimited || onlineLimited || bitLockerLimited ? "VolumePostureScopeOrLimit" : null);

        (ILookup<Guid, SuppliedVolumePostureEvidence<T>> Rows, bool Limited) Index<T>(
            IReadOnlyList<SuppliedVolumePostureEvidence<T>> source) where T : struct
        {
            bool limited = source.Count > MaximumRows;
            return ((limited ? [] : source).Where(item => item.Scope == scope && item.Snapshot == snapshot)
                .ToLookup(item => item.Volume), limited);
        }

        bool Valid<T>(SuppliedVolumePostureEvidence<T> item, Func<T, SuppliedStorageCoverage, bool> valid) where T : struct =>
            item.ObservedAt != default && item.ObservedAt <= asOf && (item.Coverage switch
            {
                SuppliedStorageCoverage.Complete => item.Value is { } value && valid(value, item.Coverage),
                SuppliedStorageCoverage.Partial => item.Value is not { } value || valid(value, item.Coverage),
                SuppliedStorageCoverage.AccessDenied or SuppliedStorageCoverage.Unavailable => item.Value is null,
                _ => false
            });

        void Add(string group, string field, string value, string source, DateTimeOffset at) =>
            rows.Add(new(group, field, value, source, at, ValueStatus: "Present",
                EvidenceType: "Observed", Classification: DataClassification.Restricted));
    }

    private static bool ValidBitLocker(SuppliedBitLockerPosture value, SuppliedStorageCoverage coverage)
    {
        if (!Enum.IsDefined(value.Applicability) ||
            (value.Protection is { } protection && !Enum.IsDefined(protection)) ||
            (value.Conversion is { } conversion && !Enum.IsDefined(conversion)))
            return false;
        return value.Applicability == SuppliedBitLockerApplicability.NotApplicable
            ? value.Protection is null && value.Conversion is null
            : coverage != SuppliedStorageCoverage.Complete || (value.Protection.HasValue && value.Conversion.HasValue);
    }
}
