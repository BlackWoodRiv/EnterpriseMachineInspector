using EMI.Application.Analysis;

internal static class ProcessSamplingWindowTests
{
    internal static void Run(Action<bool, string> check)
    {
        Guid a = new(101, 0, 0, new byte[8]), b = new(102, 0, 0, new byte[8]);
        var before = new MonotonicProcessSnapshot(1, true,
            [new(1, a, 0), new(2, a, 5), new(3, null, 0), new(4, a, 2), new(5, a, 8), new(6, a, null)]);
        var after = new MonotonicProcessSnapshot(TimeSpan.TicksPerSecond, true,
            [new(1, a, 0), new(2, b, 40), new(3, a, 1), new(5, a, 7), new(6, a, 10), new(7, b, 0)]);
        check(ProcessSamplingWindow.Compare(before, after) == new ProcessSamplingWindowCounts(1, 2, 1, 1, 1, 1, 0),
            "Reuse, unknown identity, equal valid counters, regressions and one-sided observations are kept separate");
        var partial = ProcessSamplingWindow.Compare(before with { CoverageComplete = false },
            after with { CoverageComplete = false });
        check(partial is { ObservedOnlyAtStart: 0, ObservedOnlyAtEnd: 0, OtherSampleIncomplete: 2 },
            "An incomplete opposite snapshot cannot establish a definite one-sided observation");
        check(ProcessSamplingWindow.Compare(before, after with { SampleTicks = before.SampleTicks }) is
            { InvalidEvidence: true, ComparableCounters: 0 } &&
            ProcessSamplingWindow.Compare(before, after with { SampleTicks = ProcessSamplingWindow.MaximumWindowTicks + 2 }) is
                { LimitExceeded: true, ComparableCounters: 0 },
            "Monotonic order and bounded windows are required");
        check(ProcessSamplingWindow.Compare(before, after with { Observations = [new(1, a, -1)] }) is
            { InvalidEvidence: true } &&
            ProcessSamplingWindow.Compare(before, after with { Observations = [new(1, a, 1), new(1, b, 2)] }) is
                { InvalidEvidence: true }, "Negative counters and ambiguous duplicate IDs fail closed");
        check(ProcessSamplingWindow.Compare(before, after with { Observations = Enumerable.Repeat(
                new TimedProcessObservation(1, a, 1), ProcessSamplingWindow.MaximumObservationsPerSnapshot + 1).ToArray() })
            is { LimitExceeded: true }, "Observation budget is checked before joining");
    }
}
