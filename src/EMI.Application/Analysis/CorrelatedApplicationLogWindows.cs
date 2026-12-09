using EMI.Domain;

namespace EMI.Application.Analysis;

public sealed record ApplicationLogWindowScope(Guid Slot, Guid Application, DateTimeOffset Start, DateTimeOffset End);
public sealed record ApplicationLogWindowInput(ApplicationLogWindowScope Scope, LogSegmentInput Segment);

/// <summary>Correlates caller-approved windows of bounded synthetic log evidence without causal inference.</summary>
public static class CorrelatedApplicationLogWindows
{
    public const int MaximumWindows = 24;
    private static readonly TimeSpan MaximumWindowDuration = TimeSpan.FromDays(7);

    public static Collection Project(IReadOnlyList<ApplicationLogWindowScope> approvedWindows,
        IReadOnlyList<ApplicationLogWindowInput> supplied, LogSegmentBudget budget, DateTimeOffset assessedAt)
    {
        ArgumentNullException.ThrowIfNull(approvedWindows);
        ArgumentNullException.ThrowIfNull(supplied);
        if (assessedAt == default || budget.Bytes is < 1 or > BoundedLogSegmentSummary.MaxBytes ||
            budget.Lines is < 1 or > BoundedLogSegmentSummary.MaxLines)
            throw new ArgumentOutOfRangeException(nameof(budget));

        const string guidance = "Window overlap only. Counts refer to their entire windows, not the overlap or causation.";
        if (approvedWindows.Count > MaximumWindows || supplied.Count > MaximumWindows * 2)
            return new(RunStatus.Partial, guidance, [], "LogWindowLimitExceeded");

        var scopes = new Dictionary<Guid, ApplicationLogWindowScope>();
        foreach (var scope in approvedWindows)
            if (scope is null || scope.Slot == Guid.Empty || scope.Application == Guid.Empty || scope.Start == default ||
                scope.End > assessedAt || scope.End <= scope.Start || scope.End - scope.Start > MaximumWindowDuration ||
                !scopes.TryAdd(scope.Slot, scope))
                return new(RunStatus.Skipped, guidance, [], "InvalidLogWindowScope");
        if (scopes.Count == 0)
            return new(RunStatus.Skipped, guidance, []);

        var inputs = new Dictionary<Guid, LogSegmentInput>();
        var conflicts = new HashSet<Guid>();
        int outside = 0, duplicates = 0;
        int remainingBytesBeforeComparison = budget.Bytes;
        foreach (var item in supplied)
        {
            if (item?.Scope is not { } exact || !scopes.TryGetValue(exact.Slot, out var approved) || approved != exact)
            {
                outside++;
                continue;
            }

            // Count every authorized input against the byte limit before hashing/comparing any payload.
            if (item.Segment.Bytes.Length > remainingBytesBeforeComparison)
                return new(RunStatus.Partial, guidance, [], "LogWindowByteLimitExceeded");
            remainingBytesBeforeComparison -= item.Segment.Bytes.Length;
            if (inputs.TryAdd(exact.Slot, item.Segment))
                continue;
            var first = inputs[exact.Slot];
            if (first.Format == item.Segment.Format && first.Bytes.Span.SequenceEqual(item.Segment.Bytes.Span))
                duplicates++;
            else
                conflicts.Add(exact.Slot);
        }

        const string source = "Scoped application log window aggregate";
        var at = assessedAt.ToUniversalTime();
        var rows = new List<Observation>();
        var observed = new List<ApplicationLogWindowScope>();
        int remainingLines = budget.Lines;
        bool complete = outside == 0;
        foreach (var (slot, scope) in scopes.OrderBy(item => item.Key))
        {
            string entity = $"log.window.{slot:N}";
            string state;
            int? recordCount = null;
            if (conflicts.Contains(slot))
                state = "Ambiguous";
            else if (!inputs.TryGetValue(slot, out var segment))
                state = "Unobserved";
            else if (remainingLines == 0 && !segment.Bytes.IsEmpty)
                state = "LineBudgetExceeded";
            else
            {
                var result = BoundedLogSegmentSummary.Analyze([segment], new(budget.Bytes, Math.Max(remainingLines, 1)));
                remainingLines = Math.Max(0, remainingLines - result.LinesExamined);
                bool sufficient = result is { Limit: LogSegmentLimit.None, MalformedLines: 0, UnsupportedSegments: 0 };
                state = sufficient ? "Observed" : "Incomplete";
                if (sufficient)
                {
                    recordCount = result.ValidRecords;
                    observed.Add(scope);
                }
            }

            complete &= state == "Observed";
            rows.Add(Field(entity, "windowCoverage", state));
            rows.Add(Field(entity, "windowStartUtc", scope.Start.ToUniversalTime()));
            rows.Add(Field(entity, "windowEndUtc", scope.End.ToUniversalTime()));
            rows.Add(Field(entity, "observedWindowRecords", recordCount, "count"));
        }

        int overlaps = 0;
        for (int i = 0; i < observed.Count; i++)
        for (int j = i + 1; j < observed.Count; j++)
        {
            var first = observed[i];
            var second = observed[j];
            if (first.Application == second.Application)
                continue;
            var start = first.Start > second.Start ? first.Start : second.Start;
            var end = first.End < second.End ? first.End : second.End;
            if (end <= start)
                continue;
            overlaps++;
            string entity = $"log.overlap.{first.Slot:N}.{second.Slot:N}";
            rows.Add(Field(entity, "overlapStartUtc", start.ToUniversalTime()));
            rows.Add(Field(entity, "overlapEndUtc", end.ToUniversalTime()));
        }

        rows.Add(Field("log.correlation", "overlapCount", overlaps, "count"));
        rows.Add(Field("log.correlation", "duplicateInputsSuppressed", duplicates, "count"));
        rows.Add(Field("log.correlation", "outOfScopeInputCount", outside, "count"));
        return new(complete ? RunStatus.Success : RunStatus.Partial, guidance, rows.AsReadOnly());

        Observation Field(string entity, string field, object? value, string? unit = null) =>
            new(entity, field, value, source, at, unit, value is null ? "Unresolved" : "Present", "Inferred",
                Classification: DataClassification.Restricted);
    }
}
