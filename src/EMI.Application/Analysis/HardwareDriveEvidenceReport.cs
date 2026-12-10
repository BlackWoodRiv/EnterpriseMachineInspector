using EMI.Domain;

namespace EMI.Application.Analysis;

public enum SuppliedHardwareDriveKind { Physical, Virtual }
public enum DriveTemperatureCoverage { Observed, Unsupported, AccessDenied, NotCollected }

public sealed record SuppliedHardwareDrive(Guid Scope, Guid Drive, DateTimeOffset CapturedAt, SuppliedHardwareDriveKind Kind);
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
        var kindByDrive = Index(kinds, row => (row.Scope, row.Drive, row.CapturedAt));
        var sensorByDrive = Index(sensors, row => (row.Scope, row.Drive, row.CapturedAt));
        var report = new List<Observation>();
        for (int i = 0; i < approvedDrives.Count; i++)
        {
            var drive = approvedDrives[i];
            string entity = FormattableString.Invariant($"hardware.approvedDrive:{i + 1}");
            var kind = kindByDrive.GetValueOrDefault(drive);
            var sensor = sensorByDrive.GetValueOrDefault(drive);
            bool knownKind = kind.Item is { } typed && !kind.Conflict && Enum.IsDefined(typed.Kind);
            Add("driveKind", knownKind ? kind.Item!.Kind.ToString() : null,
                knownKind ? "Present" : kind.Item is null ? "NotCollected" : "Unresolved",
                "Supplied drive classification", kind.Item?.CapturedAt ?? through);

            var sample = sensor.Item;
            string state = sample switch
            {
                _ when sensor.Conflict => "Unresolved",
                null => "NotCollected",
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

        return new(complete ? RunStatus.Success : RunStatus.Partial,
            "Approved supplied drive kinds and temperature coverage only. No native device access.",
            report.AsReadOnly());

        Dictionary<Guid, (T? Item, bool Conflict)> Index<T>(IReadOnlyList<T> rows,
            Func<T, (Guid Scope, Guid Drive, DateTimeOffset At)> select) where T : class
        {
            var index = new Dictionary<Guid, (T? Item, bool Conflict)>();
            if (rows is null || rows.Count > MaxRows)
            {
                complete = false;
                return index;
            }
            int seen = 0;
            foreach (var row in rows)
            {
                if (++seen > MaxRows)
                {
                    complete = false;
                    index.Clear();
                    break;
                }
                if (row is null)
                {
                    complete = false;
                    continue;
                }

                var (rowScope, drive, timestamp) = select(row);
                if (rowScope != scope || !allowed.Contains(drive) || timestamp < from || timestamp > through)
                {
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
