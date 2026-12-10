using System.Globalization;
using EMI.Domain;

namespace EMI.Application.Analysis;

public enum SuppliedMountSource { DriveLetters, DirectoryMounts }
public enum SuppliedMountedVolumeKind { Fixed, Removable, Optical, RamDisk, Other }
public readonly record struct SuppliedMountCapture(Guid Scope, Guid Snapshot, Guid Volume, SuppliedMountSource Source,
    DateTimeOffset ObservedAt, SuppliedStorageCoverage Coverage);
public readonly record struct SuppliedMountLink(Guid Scope, Guid Snapshot, Guid Volume, SuppliedMountSource Source, Guid Mount);
public readonly record struct SuppliedMountedVolumeType(Guid Scope, Guid Snapshot, Guid Volume, DateTimeOffset ObservedAt,
    SuppliedStorageCoverage Coverage, SuppliedMountedVolumeKind? VolumeKind = null);

/// <summary>Reports independent supplied drive-letter, directory-mount and volume-kind evidence. No path or volume reads.</summary>
public static class ApprovedVolumeMountReport
{
    private const int MaximumVolumes = 64, MaximumCaptures = 256, MaximumLinks = 512;
    private const string CoverageText = "Approved supplied mounted-volume evidence only. No volume discovery, directory access, or mount path output.";

    public static Collection Project(Guid scope, Guid snapshot, DateTimeOffset asOf, IReadOnlyList<Guid> approvedVolumes,
        IReadOnlyList<SuppliedMountCapture> captures, IReadOnlyList<SuppliedMountLink> links,
        IReadOnlyList<SuppliedMountedVolumeType> types)
    {
        ArgumentNullException.ThrowIfNull(approvedVolumes);
        ArgumentNullException.ThrowIfNull(captures);
        ArgumentNullException.ThrowIfNull(links);
        ArgumentNullException.ThrowIfNull(types);
        if (scope == Guid.Empty || snapshot == Guid.Empty || asOf == default ||
            approvedVolumes.Count is 0 or > MaximumVolumes ||
            approvedVolumes.Contains(Guid.Empty) || approvedVolumes.Distinct().Count() != approvedVolumes.Count)
            return new(RunStatus.Partial, CoverageText, [], "VolumeMountScopeOrLimit");

        DateTimeOffset reportAt = asOf.ToUniversalTime();
        var rows = new List<Observation>();
        var approved = approvedVolumes.ToHashSet();
        bool mountsLimited = captures.Count > MaximumCaptures || links.Count > MaximumLinks;
        bool typesLimited = types.Count > MaximumCaptures;
        var observations = (mountsLimited ? [] : captures).Where(c => c.Scope == scope && c.Snapshot == snapshot && approved.Contains(c.Volume))
            .ToLookup(c => (c.Volume, c.Source));
        var aliases = (mountsLimited ? [] : links).Where(c => c.Scope == scope && c.Snapshot == snapshot && approved.Contains(c.Volume))
            .ToLookup(c => (c.Volume, c.Source));
        var classes = (typesLimited ? [] : types).Where(c => c.Scope == scope && c.Snapshot == snapshot && approved.Contains(c.Volume))
            .ToLookup(c => c.Volume);
        var conflicts = aliases.SelectMany(group => group).GroupBy(link => (link.Source, link.Mount))
            .Where(group => group.Select(link => link.Volume).Distinct().Take(2).Count() == 2)
            .Select(group => group.Key).ToHashSet();
        bool complete = observations.All(group => Enum.IsDefined(group.Key.Source)) &&
            aliases.All(group => Enum.IsDefined(group.Key.Source));
        if (!complete) Add("storage.approvedMounts", "sourceCoverage", "UnsupportedSource", "Approved supplied mount scope", reportAt);

        for (int i = 0; i < approvedVolumes.Count; i++)
        {
            Guid volume = approvedVolumes[i];
            string entity = "storage.approvedMounts.volume:" + (i + 1).ToString(CultureInfo.InvariantCulture);
            var (letterState, letters, letterAt) = AssessMount(SuppliedMountSource.DriveLetters, 26);
            var (directoryState, directories, directoryAt) = AssessMount(SuppliedMountSource.DirectoryMounts, 128);
            var classOptions = classes[volume].Distinct().Take(2).ToArray();
            var known = classOptions.Length == 1 ? classOptions[0] : default;
            string typeState = typesLimited ? "LimitExceeded" : classOptions.Length switch
            {
                0 => "NotCollected",
                2 => "Ambiguous",
                _ when !Valid(known.ObservedAt, known.Coverage) || !ValidKind(known) => "InvalidEvidence",
                _ => known.Coverage.ToString()
            };
            var typeAt = classOptions.Length == 1 && typeState != "InvalidEvidence"
                ? known.ObservedAt.ToUniversalTime() : reportAt;
            Add(entity, "volumeTypeCoverage", typeState, "Approved supplied volume type", typeAt);
            if ((typeState is "Complete" or "Partial") && known.VolumeKind is { } kind)
                Add(entity, "volumeType", kind.ToString(), "Approved supplied volume type", typeAt);

            string pattern = letters is null || directories is null ? "MountEvidenceIncomplete" :
                (letterAt - directoryAt).Duration() > TimeSpan.FromMinutes(10) ? "OutsideComparisonWindow" :
                (letters, directories) switch
                {
                    (> 0, > 0) => "DriveLetterAndDirectory",
                    (0, > 0) when letterState == "Complete" => "DirectoryMountOnly",
                    (> 0, 0) when directoryState == "Complete" => "DriveLetterOnly",
                    (0, 0) when letterState == "Complete" && directoryState == "Complete" => "NoMountsInCompleteScope",
                    _ => "MountEvidenceIncomplete"
                };
            Add(entity, "mountPattern", pattern, "Approved supplied mount source comparison", reportAt, "Inferred");
            complete &= typeState == "Complete" && letterState == "Complete" && directoryState == "Complete" &&
                pattern is not ("MountEvidenceIncomplete" or "OutsideComparisonWindow");

            (string State, int? Count, DateTimeOffset At) AssessMount(SuppliedMountSource source, int limit)
            {
                string name = source == SuppliedMountSource.DriveLetters ? "driveLetter" : "directoryMount";
                string sourceLabel = "Approved supplied " + name + " inventory";
                var options = observations[(volume, source)].Distinct().Take(2).ToArray();
                var capture = options.Length == 1 ? options[0] : default;
                Guid[] refs = aliases[(volume, source)].Select(item => item.Mount).Distinct().ToArray();
                string state = mountsLimited ? "LimitExceeded" : options.Length switch
                {
                    0 when refs.Length == 0 => "NotCollected",
                    0 => "InvalidEvidence",
                    2 => "Ambiguous",
                    _ when !Valid(capture.ObservedAt, capture.Coverage) ||
                        ((capture.Coverage is SuppliedStorageCoverage.AccessDenied or SuppliedStorageCoverage.Unavailable) && refs.Length > 0) ||
                        refs.Contains(Guid.Empty) => "InvalidEvidence",
                    _ when refs.Length > limit => "LimitExceeded",
                    _ when refs.Any(key => conflicts.Contains((source, key))) => "Ambiguous",
                    _ => capture.Coverage.ToString()
                };
                var at = state is "Complete" or "Partial" or "AccessDenied" or "Unavailable"
                    ? capture.ObservedAt.ToUniversalTime() : reportAt;
                Add(entity, name + "Coverage", state, sourceLabel, at);
                int? count = state == "Complete" || (state == "Partial" && refs.Length > 0) ? refs.Length : null;
                if (count.HasValue) Add(entity, name + "Count", count.Value, sourceLabel, at);
                return (state, count, at);
            }
        }

        return new(complete ? RunStatus.Success : RunStatus.Partial, CoverageText, rows.AsReadOnly(),
            mountsLimited || typesLimited ? "VolumeMountScopeOrLimit" : null);

        bool Valid(DateTimeOffset captured, SuppliedStorageCoverage coverage) =>
            captured != default && captured <= asOf && Enum.IsDefined(coverage);
        void Add(string group, string field, object value, string source, DateTimeOffset at, string evidence = "Observed") =>
            rows.Add(new(group, field, value, source, at, ValueStatus: "Present",
                EvidenceType: evidence, Classification: DataClassification.Restricted));
    }

    private static bool ValidKind(SuppliedMountedVolumeType item) =>
        (item.VolumeKind is not { } kind || Enum.IsDefined(kind)) &&
        item.Coverage switch
        {
            SuppliedStorageCoverage.Complete => item.VolumeKind.HasValue,
            SuppliedStorageCoverage.Partial => true,
            _ => !item.VolumeKind.HasValue
        };
}
