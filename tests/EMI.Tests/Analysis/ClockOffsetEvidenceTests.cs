using EMI.Application.Analysis;

internal static class ClockOffsetEvidenceTests
{
    internal static void Run(Action<bool, string> check)
    {
        var now = new DateTimeOffset(2026, 12, 9, 9, 0, 0, TimeSpan.Zero);
        var observed = new ClockOffsetSample(now.AddSeconds(-5).ToOffset(TimeSpan.FromHours(-4)),
            -0.035m, ClockOffsetUnit.Seconds, 2500, ClockOffsetUnit.Ticks);
        var normalized = ClockOffsetEvidence.Normalize(ClockOffsetCoverage.Observed,
            now.ToOffset(TimeSpan.FromHours(5)), observed);
        check(normalized is { LocalMinusReferenceMilliseconds: -35m, UncertaintyMilliseconds: 0.25m } &&
            normalized.AssessedAtUtc == now && normalized.AssessedAtUtc.Offset == TimeSpan.Zero &&
            normalized.ObservedAtUtc?.Offset == TimeSpan.Zero && normalized.EvidenceAge == TimeSpan.FromSeconds(5),
            "Signed reference offset and independently scaled uncertainty keep an explicit UTC measurement age");

        var zero = ClockOffsetEvidence.Normalize(ClockOffsetCoverage.Observed, now,
            new(now, 0, ClockOffsetUnit.Milliseconds));
        var none = ClockOffsetEvidence.Normalize(ClockOffsetCoverage.AccessDenied, now);
        check(zero is { Coverage: ClockOffsetCoverage.Observed, LocalMinusReferenceMilliseconds: 0m,
                UncertaintyMilliseconds: null } &&
            none is { Coverage: ClockOffsetCoverage.AccessDenied, LocalMinusReferenceMilliseconds: null,
                ObservedAtUtc: null, EvidenceAge: null },
            "Explicit measured zero and unavailable uncertainty are different from denied measurements");
        check(ClockOffsetEvidence.Normalize(ClockOffsetCoverage.Observed, now,
                new(now, 12_345, ClockOffsetUnit.Ticks, 0, ClockOffsetUnit.Milliseconds)) is
                { LocalMinusReferenceMilliseconds: 1.2345m, UncertaintyMilliseconds: 0m },
            "Sub-millisecond ticks and known zero uncertainty preserve their intended scale");
        check(Rejected(() => ClockOffsetEvidence.Normalize(ClockOffsetCoverage.Observed, now)) &&
            Rejected(() => ClockOffsetEvidence.Normalize(ClockOffsetCoverage.Cancelled, now, observed)) &&
            Rejected(() => ClockOffsetEvidence.Normalize(ClockOffsetCoverage.Observed, now,
                observed with { ObservedAt = now.AddTicks(1) })),
            "Absent payload, cancelled measurements and future evidence cannot assert a clock offset");
        check(Rejected(() => ClockOffsetEvidence.Normalize(ClockOffsetCoverage.Observed, now,
                observed with { Uncertainty = -1 })) &&
            Rejected(() => ClockOffsetEvidence.Normalize(ClockOffsetCoverage.Observed, now,
                observed with { UncertaintyUnit = null })) &&
            Rejected(() => ClockOffsetEvidence.Normalize(ClockOffsetCoverage.Observed, now,
                observed with { LocalMinusReference = decimal.MaxValue })) &&
            Rejected(() => ClockOffsetEvidence.Normalize(ClockOffsetCoverage.Observed, now,
                observed with { OffsetUnit = (ClockOffsetUnit)99 })),
            "Malformed units, unbounded offsets and contradictory uncertainty fail closed");
    }

    private static bool Rejected(Action operation)
    {
        try { operation(); }
        catch (ArgumentException) { return true; }
        return false;
    }
}
