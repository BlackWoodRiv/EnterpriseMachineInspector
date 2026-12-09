namespace EMI.Application.Analysis;

public enum DiagnosticBudgetOutcome { Unknown, WithinBudget, Exceeded, InvalidEvidence }

public readonly record struct DiagnosticSeverityLimit(NormalizedDiagnosticSeverity Severity, long MaximumCount);

public readonly record struct DiagnosticSeverityBudgetCheck(
    NormalizedDiagnosticSeverity Severity, long MaximumCount, long? ObservedCount, DiagnosticBudgetOutcome Outcome);

public sealed record DiagnosticSeverityBudgetResult(
    DiagnosticBudgetOutcome Outcome, IReadOnlyList<DiagnosticSeverityBudgetCheck> Checks);

public static class DiagnosticSeverityBudget
{
    /// <summary>
    /// Evaluates inclusive maxima for unique normalized severity counters from one caller-selected scope.
    /// Missing counters are not zero. Unclassified counts make a known severity indeterminate if they
    /// could consume more than its remaining allowance. Results do not imply source completeness.
    /// </summary>
    /// <exception cref="ArgumentException">Limits are empty, malformed or duplicated.</exception>
    public static DiagnosticSeverityBudgetResult Evaluate(
        IEnumerable<DiagnosticSeverityLimit> limits, IEnumerable<DiagnosticSeverityCount> counts)
    {
        ArgumentNullException.ThrowIfNull(limits);
        ArgumentNullException.ThrowIfNull(counts);

        var maxima = new SortedDictionary<NormalizedDiagnosticSeverity, long>();
        foreach (var limit in limits)
        {
            if (limit.MaximumCount < 0 || !Enum.IsDefined(limit.Severity)
                || !maxima.TryAdd(limit.Severity, limit.MaximumCount))
                throw new ArgumentException("Expected unique normalized severities and nonnegative maxima.", nameof(limits));
        }
        if (maxima.Count == 0)
            throw new ArgumentException("At least one diagnostic severity maximum is required.", nameof(limits));

        var observed = new Dictionary<NormalizedDiagnosticSeverity, long>();
        foreach (var entry in counts)
        {
            // Requiring unique enum values also bounds both dictionaries to the normalized categories.
            if (entry.Count < 0 || !Enum.IsDefined(entry.Severity) || !observed.TryAdd(entry.Severity, entry.Count))
                return new(DiagnosticBudgetOutcome.InvalidEvidence, []);
        }

        long unclassified = observed.GetValueOrDefault(NormalizedDiagnosticSeverity.Unknown);
        var checks = maxima.Select(limit =>
        {
            var (severity, maximum) = limit;
            if (!observed.TryGetValue(severity, out long count))
                return new DiagnosticSeverityBudgetCheck(severity, maximum, null, DiagnosticBudgetOutcome.Unknown);

            var checkOutcome = count > maximum ? DiagnosticBudgetOutcome.Exceeded
                : severity != NormalizedDiagnosticSeverity.Unknown && unclassified > maximum - count
                    ? DiagnosticBudgetOutcome.Unknown : DiagnosticBudgetOutcome.WithinBudget;
            return new DiagnosticSeverityBudgetCheck(severity, maximum, count, checkOutcome);
        }).ToArray();

        var outcome = checks.Any(check => check.Outcome == DiagnosticBudgetOutcome.Exceeded)
            ? DiagnosticBudgetOutcome.Exceeded
            : checks.All(check => check.Outcome == DiagnosticBudgetOutcome.WithinBudget)
                ? DiagnosticBudgetOutcome.WithinBudget : DiagnosticBudgetOutcome.Unknown;
        return new(outcome, Array.AsReadOnly(checks));
    }
}
