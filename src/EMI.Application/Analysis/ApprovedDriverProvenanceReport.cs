using EMI.Domain;

namespace EMI.Application.Analysis;

public enum DriverProvenanceSource { InstalledRecord, PackageDeclaration }
public enum DriverProvenanceCoverage { Observed, AccessDenied, Unsupported, NotCollected }

public sealed record SuppliedDriverProvenance(Guid Scope, Guid Snapshot, Guid Driver, DateTimeOffset CapturedAt,
    DriverProvenanceSource Source, DriverProvenanceCoverage Coverage, string? Provider = null,
    Version? Version = null, DateOnly? DeclaredDate = null)
{
    /// <summary>Installed-record metadata only. It is not the package declaration date.</summary>
    public DateOnly? InstalledDate { get; init; }
}

/// <summary>Independently bounded source batches. A producer must not partition unchecked mixed input into arbitrary buckets.</summary>
public sealed record SuppliedDriverProvenanceSources(
    IReadOnlyList<SuppliedDriverProvenance>? InstalledRecords = null,
    IReadOnlyList<SuppliedDriverProvenance>? PackageDeclarations = null);

/// <summary>Compares already supplied installed and declared facts; does not open devices or infer trust.</summary>
public static class ApprovedDriverProvenanceReport
{
    private const int MaxDrivers = 64;
    private const int MaxRows = 256;
    private const string CoverageText =
        "Comparison of supplied installed and declared driver metadata only; no native queries or trust checks.";
    private static readonly TimeSpan MaximumComparisonSkew = TimeSpan.FromMinutes(10);

    public static Collection Project(Guid scope, Guid snapshot, DateTimeOffset windowStart, DateTimeOffset asOf,
        IReadOnlyList<Guid> approvedDrivers, IReadOnlyList<SuppliedDriverProvenance> samples)
    {
        if (!ValidScope(scope, snapshot, windowStart, asOf, approvedDrivers))
            return InvalidScope();
        if (samples is null || samples.Count > MaxRows)
            return new(RunStatus.Partial, CoverageText, [], "DriverProvenanceLimit");

        // A legacy mixed batch has no independent source boundary: reject the whole batch above.
        var bounded = samples.Take(MaxRows + 1).ToArray();
        if (bounded.Length > MaxRows)
            return new(RunStatus.Partial, CoverageText, [], "DriverProvenanceLimit");
        return ProjectCore(scope, snapshot, windowStart, asOf, approvedDrivers, bounded, bounded, mixed: true);
    }

    public static Collection ProjectSources(Guid scope, Guid snapshot, DateTimeOffset windowStart, DateTimeOffset asOf,
        IReadOnlyList<Guid> approvedDrivers, SuppliedDriverProvenanceSources sources)
    {
        ArgumentNullException.ThrowIfNull(sources);
        if (!ValidScope(scope, snapshot, windowStart, asOf, approvedDrivers))
            return InvalidScope();
        return ProjectCore(scope, snapshot, windowStart, asOf, approvedDrivers,
            sources.InstalledRecords, sources.PackageDeclarations, mixed: false);
    }

    private static Collection ProjectCore(Guid scope, Guid snapshot, DateTimeOffset windowStart, DateTimeOffset asOf,
        IReadOnlyList<Guid> approvedDrivers, IReadOnlyList<SuppliedDriverProvenance>? installedRecords,
        IReadOnlyList<SuppliedDriverProvenance>? packageDeclarations, bool mixed)
    {
        var approved = approvedDrivers.ToHashSet();
        bool complete = true, overLimit = false;
        var installed = Index(installedRecords, DriverProvenanceSource.InstalledRecord);
        var package = Index(packageDeclarations, DriverProvenanceSource.PackageDeclaration);
        var observations = new List<Observation>();

        for (int i = 0; i < approvedDrivers.Count; i++)
        {
            Guid driver = approvedDrivers[i];
            string entity = FormattableString.Invariant($"drivers.approvedProvenance:{i + 1}");
            var leftRows = installed.Valid[driver];
            var rightRows = package.Valid[driver];
            string leftStatus = SourceStatus(installed, leftRows, driver);
            string rightStatus = SourceStatus(package, rightRows, driver);
            Add("installedSourceCoverage", leftStatus, "Supplied installed driver record", "Inferred");
            Add("packageSourceCoverage", rightStatus, "Supplied driver package declaration", "Inferred");
            complete &= leftStatus == "Observed" && rightStatus == "Observed";

            Compare("provider", row => row.Provider, value => value is { Length: > 0 and <= 128 } &&
                value == value.Trim() && !value.Any(char.IsControl) && value.IndexOfAny(['/', '\\']) < 0,
                StringComparer.OrdinalIgnoreCase);
            Compare("version", row => row.Version, _ => true, EqualityComparer<Version?>.Default);
            Compare("declaredDate", row => row.DeclaredDate, ValidDate, EqualityComparer<DateOnly?>.Default);

            var installedDate = Resolve(leftRows, leftStatus, row => row.InstalledDate, ValidDate,
                EqualityComparer<DateOnly?>.Default);
            Add("installedDateCoverage", installedDate.Status, "Supplied installed date; not the package declaration date", "Inferred");
            if (installedDate.Status == "Present")
                Add("installedDate", installedDate.Value!.Value.ToString("yyyy-MM-dd", System.Globalization.CultureInfo.InvariantCulture),
                    "Supplied installed driver record", "Observed", installedDate.At);

            bool ValidDate(DateOnly? value) => value is DateOnly date &&
                date > DateOnly.MinValue && date <= DateOnly.FromDateTime(asOf.UtcDateTime);

            void Compare<T>(string field, Func<SuppliedDriverProvenance, T> select, Func<T, bool> valid,
                IEqualityComparer<T> comparer)
            {
                var left = Resolve(leftRows, leftStatus, select, valid, comparer);
                var right = Resolve(rightRows, rightStatus, select, valid, comparer);
                Add("installed" + Capitalize(field) + "Coverage", left.Status, "Supplied installed driver record", "Inferred");
                Add("package" + Capitalize(field) + "Coverage", right.Status, "Supplied driver package declaration", "Inferred");
                string result = (left.Status, right.Status) switch
                {
                    ("Present", "Present") when (left.At - right.At).Duration() > MaximumComparisonSkew => "OutsideComparisonWindow",
                    ("Present", "Present") => comparer.Equals(left.Value, right.Value) ? "Agrees" : "Differs",
                    ("Ambiguous", _) or (_, "Ambiguous") => "AmbiguousField",
                    ("InvalidField", _) or (_, "InvalidField") => "InvalidField",
                    ("MissingField", "Present" or "MissingField") or ("Present", "MissingField") => "MissingField",
                    _ => "NotComparable"
                };
                complete &= result is "Agrees" or "Differs";
                Add(field + "Comparison", result, "Independent supplied driver-source comparison", "Inferred");
            }

            void Add(string field, string result, string source, string type, DateTimeOffset? captured = null) =>
                observations.Add(new(entity, field, result, source, (captured ?? asOf).ToUniversalTime(),
                    EvidenceType: type, Classification: DataClassification.Restricted));
        }

        return new(complete ? RunStatus.Success : RunStatus.Partial, CoverageText, observations.AsReadOnly(),
            overLimit ? "DriverProvenanceLimit" : null);

        SourceIndex Index(IReadOnlyList<SuppliedDriverProvenance>? samples, DriverProvenanceSource source)
        {
            var rejected = new Dictionary<Guid, string>();
            var accepted = new List<SuppliedDriverProvenance>();
            var bounded = samples is { Count: <= MaxRows } ? samples.Take(MaxRows + 1).ToArray() : null;
            bool exceeded = samples is not null && (bounded is null || bounded.Length > MaxRows);
            if (exceeded)
            {
                overLimit = true;
                complete = false;
                return new(accepted.ToLookup(row => row.Driver), rejected, true);
            }
            foreach (var row in bounded ?? [])
            {
                if (mixed && row is not null && Enum.IsDefined(row.Source) && row.Source != source)
                    continue;
                if (row is null || row.Scope != scope || row.Snapshot != snapshot ||
                    !approved.Contains(row.Driver) || row.Source != source)
                {
                    complete = false;
                    continue;
                }
                string? rejectedReason = row switch
                {
                    _ when row.CapturedAt < windowStart || row.CapturedAt > asOf => "OutsideCaptureWindow",
                    _ when !Enum.IsDefined(row.Coverage) => "InvalidEvidence",
                    { Coverage: not DriverProvenanceCoverage.Observed } when
                        row.Provider is not null || row.Version is not null || row.DeclaredDate is not null ||
                        row.InstalledDate is not null => "InvalidEvidence",
                    _ => null
                };
                if (rejectedReason is not null)
                {
                    complete = false;
                    if (!rejected.TryGetValue(row.Driver, out var existing) || existing != "InvalidEvidence")
                        rejected[row.Driver] = rejectedReason;
                    continue;
                }
                accepted.Add(source == DriverProvenanceSource.PackageDeclaration ? row with { InstalledDate = null } : row);
            }
            return new(accepted.ToLookup(row => row.Driver), rejected, false);
        }
    }

    private static (T Value, DateTimeOffset At, string Status) Resolve<T>(
        IEnumerable<SuppliedDriverProvenance> rows, string sourceStatus, Func<SuppliedDriverProvenance, T> select,
        Func<T, bool> valid, IEqualityComparer<T> comparer)
    {
        var observed = rows.Where(row => row.Coverage == DriverProvenanceCoverage.Observed)
            .Select(row => (Row: row, Value: select(row))).Where(candidate => candidate.Value is not null).ToArray();
        if (observed.Length == 0)
            return (default!, default, rows.Any() && rows.All(row => row.Coverage == DriverProvenanceCoverage.Observed)
                ? "MissingField" : sourceStatus);
        // Conflicting provider coverage cannot be promoted to an observed field.
        if (rows.Any(row => row.Coverage != DriverProvenanceCoverage.Observed))
            return (default!, default, "Ambiguous");

        var validValues = observed.Where(candidate => valid(candidate.Value)).ToArray();
        if (validValues.Length == 0)
            return (default!, default, "InvalidField");
        if (validValues.Any(candidate => !comparer.Equals(candidate.Value, validValues[0].Value)))
            return (default!, default, "Ambiguous");

        var selected = validValues.MaxBy(candidate => candidate.Row.CapturedAt);
        return (selected.Value, selected.Row.CapturedAt, "Present");
    }

    private static string SourceStatus(SourceIndex index, IEnumerable<SuppliedDriverProvenance> rows, Guid driver)
    {
        if (index.OverLimit)
            return "SourceLimitExceeded";
        var distinct = rows.Distinct().Take(2).ToArray();
        return distinct.Length switch
        {
            0 => index.Rejected.GetValueOrDefault(driver, "NotCollected"),
            1 => distinct[0].Coverage.ToString(),
            _ when distinct.All(row => row.Coverage == distinct[0].Coverage) &&
                rows.All(row => row.Coverage == distinct[0].Coverage) &&
                rows.Select(row => new { row.Provider, row.Version, row.DeclaredDate, row.InstalledDate }).Distinct().Count() == 1 =>
                distinct[0].Coverage.ToString(),
            _ => "Ambiguous"
        };
    }

    private static bool ValidScope(Guid scope, Guid snapshot, DateTimeOffset windowStart, DateTimeOffset asOf,
        IReadOnlyList<Guid> approvedDrivers) =>
        scope != Guid.Empty && snapshot != Guid.Empty && windowStart != default && asOf >= windowStart &&
        approvedDrivers is { Count: > 0 and <= MaxDrivers } && !approvedDrivers.Contains(Guid.Empty) &&
        approvedDrivers.Distinct().Count() == approvedDrivers.Count;

    private static Collection InvalidScope() => new(RunStatus.Skipped, CoverageText, [], "DriverProvenanceScopeInvalid");
    private static string Capitalize(string text) => char.ToUpperInvariant(text[0]) + text[1..];

    private sealed record SourceIndex(ILookup<Guid, SuppliedDriverProvenance> Valid, Dictionary<Guid, string> Rejected,
        bool OverLimit);
}
