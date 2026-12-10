using EMI.Domain;

namespace EMI.Application.Analysis;

public enum SuppliedHardwareDriveKind { Physical, Virtual, Unknown }
public enum DriveClassificationCoverage { Observed, Unsupported, AccessDenied, NotCollected }
public enum DriveTemperatureCoverage { Observed, Unsupported, AccessDenied, NotCollected }

public sealed record SuppliedHardwareDrive(Guid Scope, Guid Drive, DateTimeOffset CapturedAt, SuppliedHardwareDriveKind Kind)
{
    public DriveClassificationCoverage Coverage { get; init; } = DriveClassificationCoverage.Observed;
}
public sealed record SuppliedDriveTemperature(Guid Scope, Guid Drive, DateTimeOffset CapturedAt,
    DriveTemperatureCoverage Coverage, double? Celsius = null);

/// <summary>Projects already supplied disk classification and independent temperature evidence. Never opens a device.</summary>
public static class HardwareDriveEvidenceReport
{
    private const int MaxDrives = 64;
    private const int MaxRows = 128;

    public static Collection Project(Guid scope, DateTimeOffset from, DateTimeOffset through,
        IReadOnlyList<Guid> approvedDrives, IReadOnlyList<SuppliedHardwareDrive> kinds,
        IReadOnlyList<SuppliedDriveTemperature> sensors)
    {
        if (scope == Guid.Empty || from == default || through < from ||
            approvedDrives is not { Count: > 0 and <= MaxDrives } ||
            approvedDrives.Contains(Guid.Empty) || approvedDrives.Distinct().Count() != approvedDrives.Count)
            return new(RunStatus.Skipped, "An explicit bounded hardware evidence scope is required.", [], "DriveEvidenceScopeInvalid");

        var allowed = approvedDrives.ToHashSet();
        bool complete = true;
        var report = new List<Observation>();
        int observedPhysical = 0, observedVirtual = 0;
        var kindByDrive = Index(kinds, row => (row.Scope, row.Drive, row.CapturedAt), out string kindSource);
        var sensorByDrive = Index(sensors, row => (row.Scope, row.Drive, row.CapturedAt), out string sensorSource);
        AddSource("classificationSourceCoverage", kindSource);
        AddSource("temperatureSourceCoverage", sensorSource);
        for (int i = 0; i < approvedDrives.Count; i++)
        {
            var drive = approvedDrives[i];
            string entity = FormattableString.Invariant($"hardware.approvedDrive:{i + 1}");
            var kind = kindByDrive.GetValueOrDefault(drive);
            var sensor = sensorByDrive.GetValueOrDefault(drive);
            string kindStatus = kind.Item switch
            {
                _ when kind.Conflict => "Unresolved",
                null => MissingStatus(kindSource),
                { Coverage: DriveClassificationCoverage.Observed,
                    Kind: SuppliedHardwareDriveKind.Physical or SuppliedHardwareDriveKind.Virtual } => "Present",
                { Coverage: DriveClassificationCoverage.Unsupported, Kind: SuppliedHardwareDriveKind.Unknown } => "NotSupported",
                { Coverage: DriveClassificationCoverage.AccessDenied, Kind: SuppliedHardwareDriveKind.Unknown } => "NotAccessible",
                { Coverage: DriveClassificationCoverage.NotCollected, Kind: SuppliedHardwareDriveKind.Unknown } => "NotCollected",
                _ => "Unresolved"
            };
            bool knownKind = kindStatus == "Present";
            if (knownKind)
            {
                if (kind.Item!.Kind == SuppliedHardwareDriveKind.Physical) observedPhysical++;
                else observedVirtual++;
            }
            Add("driveKind", knownKind ? kind.Item!.Kind.ToString() : null, kindStatus,
                "Supplied drive classification", kind.Item?.CapturedAt ?? through);

            var sample = sensor.Item;
            string state = sample switch
            {
                _ when sensor.Conflict => "Unresolved",
                null => MissingStatus(sensorSource),
                { Coverage: DriveTemperatureCoverage.Unsupported, Celsius: null } => "NotSupported",
                { Coverage: DriveTemperatureCoverage.AccessDenied, Celsius: null } => "NotAccessible",
                { Coverage: DriveTemperatureCoverage.NotCollected, Celsius: null } => "NotCollected",
                { Coverage: DriveTemperatureCoverage.Observed, Celsius: >= -100 and <= 200 } => "Present",
                _ => "Unresolved"
            };
            Add("temperatureCelsius", state == "Present" ? sample!.Celsius : null, state,
                "Supplied independent temperature sample", sample?.CapturedAt ?? through, "Celsius");
            complete &= knownKind && state is "Present" or "NotSupported";

            void Add(string field, object? value, string status, string source, DateTimeOffset at, string? unit = null) =>
                report.Add(new(entity, field, value, source, at.ToUniversalTime(), unit, status,
                    status == "Present" ? "Observed" : "NotChecked", Classification: DataClassification.Restricted));
        }

        AddCount("approvedDriveCount", approvedDrives.Count);
        AddCount("observedPhysicalDriveCount", observedPhysical);
        AddCount("observedVirtualDriveCount", observedVirtual);
        AddCount("unclassifiedApprovedDriveCount", approvedDrives.Count - observedPhysical - observedVirtual);

        return new(complete ? RunStatus.Success : RunStatus.Partial,
            "Approved supplied drive kinds and temperature coverage only. No native device access.",
            report.AsReadOnly());

        void AddSource(string field, string state) =>
            report.Add(new("hardware.approvedDriveCoverage", field, state, "Supplied drive source coverage",
                through.ToUniversalTime(), EvidenceType: "Inferred", Classification: DataClassification.Restricted));

        void AddCount(string field, int count) =>
            report.Add(new("hardware.approvedDriveCoverage", field, count, "Counts within approved drive evidence only",
                through.ToUniversalTime(), Unit: "count", EvidenceType: "Inferred", Classification: DataClassification.Restricted));

        static string MissingStatus(string sourceStatus) => sourceStatus == "LimitExceeded" ? "Unresolved" : "NotCollected";

        Dictionary<Guid, (T? Item, bool Conflict)> Index<T>(IReadOnlyList<T> rows,
            Func<T, (Guid Scope, Guid Drive, DateTimeOffset At)> select, out string coverage) where T : class
        {
            var index = new Dictionary<Guid, (T? Item, bool Conflict)>();
            coverage = "NotSupplied";
            if (rows is null || rows.Count == 0)
                return index;
            if (rows.Count > MaxRows)
            {
                coverage = "LimitExceeded";
                complete = false;
                return index;
            }

            coverage = "Supplied";
            int seen = 0;
            foreach (var row in rows)
            {
                if (++seen > MaxRows)
                {
                    coverage = "LimitExceeded";
                    complete = false;
                    index.Clear();
                    break;
                }
                if (row is null)
                {
                    coverage = "RecordsRejected";
                    complete = false;
                    continue;
                }

                var (rowScope, drive, timestamp) = select(row);
                if (rowScope != scope || !allowed.Contains(drive) || timestamp < from || timestamp > through)
                {
                    coverage = "RecordsRejected";
                    complete = false;
                    continue;
                }
                if (!index.TryGetValue(drive, out var previous))
                    index.Add(drive, (row, false));
                else if (!EqualityComparer<T>.Default.Equals(previous.Item, row))
                    index[drive] = previous with { Conflict = true };
            }
            return index;
        }
    }
}
