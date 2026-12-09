using EMI.Application.Analysis;
using EMI.Domain;
using EMI.Reporting;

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

        var window = TimeSpan.FromSeconds(5);
        var report = ClockOffsetEvidence.Project(ClockOffsetCoverage.Observed, now, window, observed);
        static Observation Field(Collection collection, string field) =>
            collection.Observations.Single(item => item.Field == field);
        check(report.Status == RunStatus.Success && Field(report, "measurementCoverage").Value is "Observed" &&
            Field(report, "localMinusReference") is { Value: -35m, Unit: "milliseconds", ValueStatus: "Present" } &&
            Field(report, "measurementUncertainty") is { Value: 0.25m, Unit: "milliseconds" } &&
            Field(report, "measurementAge") is { Value: 5m, Unit: "seconds" },
            "Signed reference offset, separate uncertainty and exact freshness boundary appear in the report");
        var stale = ClockOffsetEvidence.Project(ClockOffsetCoverage.Observed, now, window.Subtract(TimeSpan.FromTicks(1)), observed);
        check(stale.Status == RunStatus.Partial && Field(stale, "measurementCoverage").Value is "Stale" &&
            Field(stale, "localMinusReference") is { Value: -35m, ValueStatus: "Stale" } &&
            Field(stale, "measurementObservedAtUtc").Value is DateTimeOffset historical &&
            historical.Offset == TimeSpan.Zero && historical == observed.ObservedAt,
            "Historical values retain their timestamp and are never labeled current");
        var reportZero = ClockOffsetEvidence.Project(ClockOffsetCoverage.Observed, now, window,
            new(now, 0, ClockOffsetUnit.Milliseconds));
        check(Field(reportZero, "localMinusReference") is { Value: 0m, ValueStatus: "Present" } &&
            Field(reportZero, "measurementUncertainty") is { Value: null, ValueStatus: "NotCollected" },
            "A measured zero survives independently of unknown uncertainty");
        foreach (var (coverage, valueStatus) in new []
        {
            (ClockOffsetCoverage.NotCollected, "NotCollected"), (ClockOffsetCoverage.Unavailable, "Unresolved"),
            (ClockOffsetCoverage.AccessDenied, "NotAccessible"), (ClockOffsetCoverage.Cancelled, "Cancelled")
        })
        {
            var empty = ClockOffsetEvidence.Project(coverage, now, window);
            check(empty.Status == RunStatus.Partial && Field(empty, "measurementCoverage").Value is string name &&
                name == coverage.ToString() && Field(empty, "localMinusReference") is { Value: null } missing &&
                missing.ValueStatus == valueStatus, "Unavailable, denied and cancelled evidence stay distinct");
        }
        var invalid = ClockOffsetEvidence.Project(ClockOffsetCoverage.Observed, now, window,
            observed with { LocalMinusReference = decimal.MaxValue });
        check(Field(invalid, "measurementCoverage").Value is "Invalid" &&
            Field(invalid, "localMinusReference").Value is null &&
            Rejected(() => ClockOffsetEvidence.Project(ClockOffsetCoverage.Observed, now, -window, observed)),
            "Invalid measurements do not become report values and invalid freshness policy is rejected");

        var synthetic = new ScanReport("0.1.0", "0.1.0", Guid.NewGuid(), "fixture", "custom", now, now,
            RunStatus.Success, [new(Guid.NewGuid(), new("38", "Time synchronization"), now, now, 0, report)]);
        var directory = Directory.CreateTempSubdirectory("emi-recorded-offset-");
        try
        {
            ReportWriter.Write(synthetic, directory);
            var snapshot = ReportValidator.LoadSnapshot(directory);
            string html = File.ReadAllText(Path.Combine(directory.FullName, "index.html"));
            check(snapshot is { Validation.Valid: true, Classification: DataClassification.Restricted } &&
                snapshot.Report?.Runs.SingleOrDefault()?.Result.Observations.Count == 5 &&
                html.Contains("localMinusReference", StringComparison.Ordinal) &&
                html.Contains("measurementUncertainty", StringComparison.Ordinal) &&
                !html.Contains("utcOffset", StringComparison.OrdinalIgnoreCase),
                "Validated JSON and HTML separate signed reference deviation from UTC offset");
        }
        finally { directory.Delete(recursive: true); }

    }

    private static bool Rejected(Action operation)
    {
        try { operation(); }
        catch (ArgumentException) { return true; }
        return false;
    }
}
