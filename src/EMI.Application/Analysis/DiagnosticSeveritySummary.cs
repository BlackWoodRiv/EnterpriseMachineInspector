namespace EMI.Application.Analysis;

public enum NormalizedDiagnosticSeverity { Unknown, Trace, Debug, Information, Warning, Error, Critical }

public readonly record struct DiagnosticSeverityCount(NormalizedDiagnosticSeverity Severity, long Count);

/// <summary>Counts supplied normalized diagnostic severities without reading or retaining messages.</summary>
public sealed class DiagnosticSeveritySummary
{
    public const int MaxEntries = 4096;

    private DiagnosticSeveritySummary(DiagnosticSeverityCount[] counts, long total)
    {
        Counts = Array.AsReadOnly(counts);
        Total = total;
    }

    public IReadOnlyList<DiagnosticSeverityCount> Counts { get; }
    public long Total { get; }

    /// <summary>Aggregates nonnegative counts; unmapped enum values contribute to Unknown.</summary>
    /// <exception cref="OverflowException">The total is too large to represent.</exception>
    public static DiagnosticSeveritySummary Aggregate(IEnumerable<DiagnosticSeverityCount> entries)
    {
        ArgumentNullException.ThrowIfNull(entries);
        var severities = Enum.GetValues<NormalizedDiagnosticSeverity>();
        var counts = new long[severities.Length];
        long total = 0;
        int seen = 0;
        foreach (var entry in entries)
        {
            if (++seen > MaxEntries)
                throw new ArgumentException("Diagnostic count entry limit exceeded.", nameof(entries));
            if (entry.Count < 0)
                throw new ArgumentOutOfRangeException(nameof(entries), "Diagnostic counts cannot be negative.");
            var severity = Enum.IsDefined(entry.Severity) ? entry.Severity : NormalizedDiagnosticSeverity.Unknown;
            total = checked(total + entry.Count);
            counts[(int)severity] = checked(counts[(int)severity] + entry.Count);
        }

        return new(severities.Select(severity => new DiagnosticSeverityCount(severity, counts[(int)severity]))
            .ToArray(), total);
    }
}
