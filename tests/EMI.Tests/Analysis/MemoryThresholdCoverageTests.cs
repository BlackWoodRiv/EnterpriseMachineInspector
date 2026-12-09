using EMI.Application.Analysis;

internal static class MemoryThresholdCoverageTests
{
    internal static void Run(Action<bool, string> check)
    {
        var healthy = new StorageCapacityAssessment(StorageCapacityStatus.Healthy, 75);
        var warning = new StorageCapacityAssessment(StorageCapacityStatus.Warning, 15);
        var critical = new StorageCapacityAssessment(StorageCapacityStatus.Critical, 0);
        var unknown = new StorageCapacityAssessment(StorageCapacityStatus.Unknown, null);
        var invalid = new StorageCapacityAssessment(StorageCapacityStatus.InvalidEvidence, null);

        check(MemoryThresholdCoverage.Summarize([healthy, warning, critical, unknown, invalid, unknown]) is
            { State: MemoryThresholdCoverageState.Partial, Healthy: 1, Warning: 1, Critical: 1, Unknown: 2, InvalidEvidence: 1,
              WarningOrCriticalBreaches: { Confirmed: 2, MaximumPossible: 5 },
              CriticalBreaches: { Confirmed: 1, MaximumPossible: 4 } },
            "Both breach bounds include unknown and invalid assessments only as potential breaches");
        check(MemoryThresholdCoverage.Summarize([critical, healthy, warning]) is
            { State: MemoryThresholdCoverageState.Complete, WarningOrCriticalBreaches: { Confirmed: 2, MaximumPossible: 2 },
              CriticalBreaches: { Confirmed: 1, MaximumPossible: 1 } },
            "Complete evidence collapses both uncertainty intervals");
        check(MemoryThresholdCoverage.Summarize([healthy with { FreePercent = 100 }]) is
            { State: MemoryThresholdCoverageState.Complete, WarningOrCriticalBreaches: { Confirmed: 0, MaximumPossible: 0 } },
            "A zero breach count requires assessed evidence and accepts a valid upper percentage bound");
        check(MemoryThresholdCoverage.Summarize([unknown, invalid]) is
            { State: MemoryThresholdCoverageState.NoKnownEvidence, WarningOrCriticalBreaches: { Confirmed: 0, MaximumPossible: 2 },
              CriticalBreaches: { Confirmed: 0, MaximumPossible: 2 } },
            "All-uncertain evidence is not interpreted as healthy");
        check(MemoryThresholdCoverage.Summarize([]) is
            { State: MemoryThresholdCoverageState.NoKnownEvidence, WarningOrCriticalBreaches: null, CriticalBreaches: null },
            "Empty input cannot report an observed interval");
        check(MemoryThresholdCoverage.Summarize(
            [healthy with { FreePercent = null }, warning with { FreePercent = -1 }, critical with { FreePercent = 101 },
             unknown with { FreePercent = 8 }, new((StorageCapacityStatus)99, null)]) is
            { State: MemoryThresholdCoverageState.NoKnownEvidence, Healthy: 0, Warning: 0, Critical: 0, Unknown: 0,
              InvalidEvidence: 5, CriticalBreaches: { Confirmed: 0, MaximumPossible: 5 } },
            "Malformed status/percentage pairings count as uncertain invalid evidence");
        check(MemoryThresholdCoverage.Summarize(Enumerable.Repeat(healthy, MemoryThresholdCoverage.MaximumAssessments)) is
            { State: MemoryThresholdCoverageState.Complete, Healthy: MemoryThresholdCoverage.MaximumAssessments },
            "The supported assessment limit is inclusive");
        check(MemoryThresholdCoverage.Summarize(Enumerable.Repeat(unknown, MemoryThresholdCoverage.MaximumAssessments + 1)) is
            { State: MemoryThresholdCoverageState.LimitExceeded, Unknown: 0, WarningOrCriticalBreaches: null, CriticalBreaches: null },
            "Over-limit evidence is not reported as partial bounded counts");
    }
}
