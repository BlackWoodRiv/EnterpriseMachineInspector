using EMI.Domain;

namespace EMI.Application.Analysis;

public enum DriverProvenanceSource { InstalledRecord, PackageDeclaration }
public enum DriverProvenanceCoverage { Observed, AccessDenied, Unsupported, NotCollected }

public sealed record SuppliedDriverProvenance(Guid Scope, Guid Snapshot, Guid Driver, DateTimeOffset CapturedAt,
    DriverProvenanceSource Source, DriverProvenanceCoverage Coverage, string? Provider = null,
    Version? Version = null, DateOnly? DeclaredDate = null);

/// <summary>Compares already supplied installed and declared facts; does not open devices or infer trust.</summary>
public static class ApprovedDriverProvenanceReport
{
    private const int MaxDrivers = 64;
    private const int MaxRows = 256;
    private static readonly TimeSpan MaximumComparisonSkew = TimeSpan.FromMinutes(10);

    public static Collection Project(Guid scope, Guid snapshot, DateTimeOffset windowStart, DateTimeOffset asOf,
        IReadOnlyList<Guid> approvedDrivers, IReadOnlyList<SuppliedDriverProvenance> samples)
    {
        const string coverage = "Comparison of supplied installed and declared driver metadata only; no native queries or trust checks.";
        if (scope == Guid.Empty || snapshot == Guid.Empty || windowStart == default || asOf < windowStart ||
            approvedDrivers is not { Count: > 0 and <= MaxDrivers } || approvedDrivers.Contains(Guid.Empty) ||
            approvedDrivers.Distinct().Count() != approvedDrivers.Count)
            return new(RunStatus.Skipped, coverage, [], "DriverProvenanceScopeInvalid");
        if (samples is null || samples.Count > MaxRows)
            return new(RunStatus.Partial, coverage, [], "DriverProvenanceLimit");

        var approved = approvedDrivers.ToHashSet();
        var index = new Dictionary<(Guid, DriverProvenanceSource), (SuppliedDriverProvenance Row, bool Conflict)>();
        bool complete = true;
        int seen = 0;
        foreach (var row in samples)
        {
            if (++seen > MaxRows)
                return new(RunStatus.Partial, coverage, [], "DriverProvenanceLimit");
            if (row is null || row.Scope != scope || row.Snapshot != snapshot || !approved.Contains(row.Driver) ||
                !Enum.IsDefined(row.Source))
            {
                complete = false;
                continue;
            }

            var key = (row.Driver, row.Source);
            if (!index.TryGetValue(key, out var previous))
                index[key] = (row, false);
            else if (previous.Row != row)
                index[key] = (previous.Row, true);
        }

        var observations = new List<Observation>();
        for (int i = 0; i < approvedDrivers.Count; i++)
        {
            string entity = FormattableString.Invariant($"drivers.approvedProvenance:{i + 1}");
            var installed = index.GetValueOrDefault((approvedDrivers[i], DriverProvenanceSource.InstalledRecord));
            var declared = index.GetValueOrDefault((approvedDrivers[i], DriverProvenanceSource.PackageDeclaration));
            string installedStatus = GetCoverage(installed.Row, installed.Conflict);
            string declaredStatus = GetCoverage(declared.Row, declared.Conflict);
            Add("installedSourceCoverage", installedStatus, "Supplied installed driver record", "Observed");
            Add("packageSourceCoverage", declaredStatus, "Supplied driver package declaration", "Observed");

            Compare("provider", row => row.Provider, value => value is { Length: > 0 and <= 128 } &&
                value == value.Trim() && !value.Any(char.IsControl) && value.IndexOfAny(['/', '\\']) < 0,
                StringComparer.OrdinalIgnoreCase);
            Compare("version", row => row.Version, _ => true, EqualityComparer<Version?>.Default);
            Compare("declaredDate", row => row.DeclaredDate, value => value is DateOnly date &&
                date > DateOnly.MinValue && date <= DateOnly.FromDateTime(asOf.UtcDateTime),
                EqualityComparer<DateOnly?>.Default);

            void Compare<T>(string field, Func<SuppliedDriverProvenance, T> select, Func<T, bool> valid,
                IEqualityComparer<T> comparer)
            {
                var left = installedStatus == "Observed" ? select(installed.Row) : default;
                var right = declaredStatus == "Observed" ? select(declared.Row) : default;
                string result = installedStatus != "Observed" || declaredStatus != "Observed" ? "NotComparable" :
                    (installed.Row.CapturedAt - declared.Row.CapturedAt).Duration() > MaximumComparisonSkew ? "OutsideComparisonWindow" :
                    left is not null && !valid(left) || right is not null && !valid(right) ? "InvalidField" :
                    left is null || right is null ? "MissingField" :
                    comparer.Equals(left, right) ? "Agrees" : "Differs";
                complete &= result is "Agrees" or "Differs";
                Add(field + "Comparison", result, "Independent supplied driver-source comparison", "Inferred");
            }

            void Add(string field, string result, string source, string type) =>
                observations.Add(new(entity, field, result, source, asOf.ToUniversalTime(),
                    EvidenceType: type, Classification: DataClassification.Restricted));
        }

        return new(complete ? RunStatus.Success : RunStatus.Partial, coverage, observations.AsReadOnly());

        string GetCoverage(SuppliedDriverProvenance? row, bool conflict) => row switch
        {
            null => "NotCollected",
            _ when conflict => "Ambiguous",
            _ when row.CapturedAt < windowStart || row.CapturedAt > asOf => "OutsideCaptureWindow",
            _ when !Enum.IsDefined(row.Coverage) => "InvalidEvidence",
            { Coverage: not DriverProvenanceCoverage.Observed } when
                row.Provider is not null || row.Version is not null || row.DeclaredDate is not null => "InvalidEvidence",
            _ => row.Coverage.ToString()
        };
    }
}
