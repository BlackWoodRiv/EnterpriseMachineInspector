using System.Text.Json;
using EMI.Application.Analysis;

internal static class PoolWorkerCases
{
    internal static int Run(Action<bool, string> check)
    {
        Guid poolA = new(101, 0, 0, new byte[8]);
        Guid poolB = new(102, 0, 0, new byte[8]);
        Guid poolC = new(103, 0, 0, new byte[8]);
        Guid poolD = new(104, 0, 0, new byte[8]);
        var rows = new IisPoolWorkerClaim[]
        {
            new(poolA, IisAutoStartDeclaration.Enabled, IisWorkerSample.NoWorkerObserved),
            new(poolB, IisAutoStartDeclaration.Disabled, IisWorkerSample.RunningObserved),
            new(poolC, IisAutoStartDeclaration.Unknown, IisWorkerSample.NotSampled),
            new(poolD, IisAutoStartDeclaration.Unknown, IisWorkerSample.Unavailable)
        };
        var baseline = IisPoolWorkerEvidence.Summarize(rows);
        check(baseline == new IisPoolWorkerCounts(4, 1, 1, 2, 0, 1, 1, 1, 1, 0),
            "Auto-start declarations do not establish worker state, and unavailable does not mean absent.");
        check(IisPoolWorkerEvidence.Summarize([.. rows, rows[0], rows[2]]) == baseline,
            "Repeated identical claims do not create extra pools or ambiguity.");
        check(IisPoolWorkerEvidence.Summarize([.. rows, rows[0] with { AutoStart = IisAutoStartDeclaration.Disabled }])
            is { AutoStartAmbiguous: 1, NoWorkerObserved: 1, WorkerAmbiguous: 0 },
            "A configuration conflict does not invalidate independent worker evidence.");
        check(IisPoolWorkerEvidence.Summarize([.. rows, rows[1] with { Workers = IisWorkerSample.NoWorkerObserved }])
            is { AutoStartDisabled: 1, WorkerAmbiguous: 1, RunningWorkerObserved: 0 },
            "A worker conflict does not invalidate independent configuration evidence.");
        check(IisPoolWorkerEvidence.Summarize([.. rows, rows[2] with { PoolKey = Guid.Empty }])
            is { InvalidEvidence: true, Pools: 0 }, "Invalid input exposes no partial counts.");
        check(IisPoolWorkerEvidence.Summarize(Enumerable.Repeat(rows[0],
            IisPoolWorkerEvidence.MaximumClaims + 1).ToArray()) is { LimitExceeded: true, Pools: 0 },
            "The input budget applies before processing rows.");
        check(IisPoolWorkerEvidence.Summarize([]) == default, "Empty input is not explicit no-worker evidence.");
        check(!JsonSerializer.Serialize(baseline).Contains(poolA.ToString(), StringComparison.Ordinal),
            "Only counts, not opaque pool keys, are returned.");
        return 8;
    }
}
