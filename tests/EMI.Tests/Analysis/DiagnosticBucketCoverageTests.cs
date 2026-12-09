using System.Text.Json;
using EMI.Application.Analysis;

internal static class DiagnosticBucketCoverageTests
{
    public static void Run(Action<bool, string> check)
    {
        var t = new DateTimeOffset(2026, 12, 9, 0, 0, 0, TimeSpan.Zero);
        var interval = new DiagnosticTrendWindow(t.ToOffset(TimeSpan.FromHours(-3)),
            t.AddHours(4).ToOffset(TimeSpan.FromHours(4)));

        DiagnosticBucketCoverageResult Evaluate(IEnumerable<DateTimeOffset> events, IEnumerable<DateTimeOffset> covered) =>
            DiagnosticBucketCoverage.Evaluate(interval, events, covered);

        var mixed = Evaluate([t, t.AddTicks(1), t.AddHours(2).AddTicks(-1)], [t.AddHours(2)]);
        check(mixed == new DiagnosticBucketCoverageResult(true, 2, 1, 1),
            "An occupied hour, an explicitly covered empty hour and an unavailable hour remain distinct");
        check(Evaluate([], []) == new DiagnosticBucketCoverageResult(true, 0, 0, 4)
            && Evaluate([], [t, t.AddHours(1), t.AddHours(2), t.AddHours(3)]) ==
                new DiagnosticBucketCoverageResult(true, 0, 4, 0),
            "No events mark hours empty only with completed coverage evidence");
        check(Evaluate([t.AddTicks(-1), t.AddHours(4), t.AddHours(5)], [t]) ==
                new DiagnosticBucketCoverageResult(true, 0, 1, 3)
            && Evaluate([t, t.AddHours(4).AddTicks(-1)], []) ==
                new DiagnosticBucketCoverageResult(true, 2, 0, 2),
            "The beginning and last tick are included but out-of-window timestamps and the end are ignored");
        check(Evaluate([t.AddMinutes(36).ToOffset(TimeSpan.FromHours(-5))],
                [t.ToOffset(TimeSpan.FromHours(3)), t.AddHours(1).ToOffset(TimeSpan.FromHours(-2))]) ==
            new DiagnosticBucketCoverageResult(true, 1, 1, 2),
            "Different local offsets for the same UTC hour do not duplicate or misalign coverage");
        check(Evaluate([t, t, t], [t, t, t.AddHours(2), t.AddHours(2)]) ==
            new DiagnosticBucketCoverageResult(true, 1, 1, 2),
            "Repeated records are idempotent and occupied evidence takes precedence");
        check(!Evaluate([t], [t.AddMinutes(30)]).ValidEvidence
            && !Evaluate([t], [t.AddHours(4)]).ValidEvidence
            && Evaluate([t], [t, t.AddHours(-1)]) == default,
            "Malformed coverage markers invalidate the whole result rather than creating partial counts");
        check(DiagnosticBucketCoverage.Evaluate(new(t, t.AddHours(DiagnosticBucketCoverage.MaxHours)), [], []) ==
                new DiagnosticBucketCoverageResult(true, 0, 0, DiagnosticBucketCoverage.MaxHours)
            && Throws(() => DiagnosticBucketCoverage.Evaluate(new(t, t.AddHours(DiagnosticBucketCoverage.MaxHours + 1)), [], []))
            && Throws(() => DiagnosticBucketCoverage.Evaluate(new(t.AddTicks(1), t.AddHours(1)), [], []))
            && Throws(() => DiagnosticBucketCoverage.Evaluate(new(t, t), [], [])),
            "Hourly interval boundaries and the maximum time span are enforced");
        check(Evaluate(Enumerable.Repeat(t.AddDays(1), DiagnosticBucketCoverage.MaxEvidence), []).ValidEvidence
            && Evaluate(Enumerable.Repeat(t.AddDays(1), DiagnosticBucketCoverage.MaxEvidence + 1), []) == default
            && Evaluate(Enumerable.Repeat(t, DiagnosticBucketCoverage.MaxEvidence - 1), [t, t]) == default,
            "Both input sequences share one evidence limit, including ignored or repeated entries");
        using var json = JsonDocument.Parse(JsonSerializer.Serialize(mixed));
        check(json.RootElement.EnumerateObject().Select(property => property.Name).Order()
                .SequenceEqual(new[] { "Empty", "Occupied", "Unavailable", "ValidEvidence" }),
            "The serialized result contains only counts and validity, with no bucket details or rates");
    }

    private static bool Throws(Action action)
    {
        try { action(); return false; }
        catch (ArgumentException) { return true; }
    }
}
