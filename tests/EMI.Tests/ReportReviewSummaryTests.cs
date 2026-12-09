using System.Text.Json;
using EMI.Domain;
using EMI.Reporting;

internal static class ReportReviewSummaryTests
{
    private const string Marker = "synthetic-private-report-value";

    public static void Run(Action<bool, string> check)
    {
        var success = ReportReviewSummary.TryCreate(Report(RunStatus.Success, Run("02", RunStatus.Success)));
        check(success == new ReportReviewSummary(RunStatus.Success, 1, 1, 0, 0, 0, 0, 0, 0),
            "Review counts valid complete success");

        var partial = ReportReviewSummary.TryCreate(Report(RunStatus.Partial, Run("02", RunStatus.Success),
            Run("03", RunStatus.Partial), Run("04", RunStatus.Skipped), Run("05", RunStatus.NotSupported),
            Run("06", RunStatus.AccessDenied), Run("07", RunStatus.Failed)));
        check(partial == new ReportReviewSummary(RunStatus.Partial, 6, 1, 1, 1, 1, 1, 1, 0),
            "Review preserves partial status and distinct counts for observed runs");

        var cancellation = ReportReviewSummary.TryCreate(Report(RunStatus.Cancelled,
            Run("02", RunStatus.Success), Run("03", RunStatus.Cancelled)));
        check(cancellation == new ReportReviewSummary(RunStatus.Cancelled, 2, 1, 0, 0, 0, 0, 0, 1),
            "Review distinguishes individually cancelled runs");

        var lateCancellation = ReportReviewSummary.TryCreate(Report(RunStatus.Cancelled,
            Run("02", RunStatus.Success), Run("03", RunStatus.Failed)));
        check(lateCancellation is { Status: RunStatus.Cancelled, Cancelled: 0 },
            "Review accepts cancellation recorded after the final run");

        check(ReportReviewSummary.TryCreate(Report(RunStatus.Partial, Run("02", RunStatus.Failed)))?.Total == 1,
            "Review accepts report coverage with just one selected failing module; no plan is inferred");

        var run = Run("02", RunStatus.Success);
        string serialized = JsonSerializer.Serialize(ReportReviewSummary.TryCreate(Report(RunStatus.Success, run)));
        using var shape = JsonDocument.Parse(serialized);
        check(!serialized.Contains(Marker, StringComparison.Ordinal) &&
            !serialized.Contains(run.RunId.ToString(), StringComparison.Ordinal) &&
            shape.RootElement.EnumerateObject().Select(p => p.Name).Order(StringComparer.Ordinal).SequenceEqual(
                new[] { "AccessDenied", "Cancelled", "Failed", "NotSupported", "Partial", "Skipped",
                    "Status", "Success", "Total" }.Order(StringComparer.Ordinal)),
            "Review serializes counts and status alone, not IDs, metadata, or observations");

        check(ReportReviewSummary.TryCreate(Report(RunStatus.Success)) is null,
            "Empty list cannot be mistaken for successful reviewed coverage");
        foreach (var id in new[] { "00", "41", "2", "０２", "path/02" })
            check(ReportReviewSummary.TryCreate(Report(RunStatus.Success, Run(id, RunStatus.Success))) is null,
                $"Review rejects out-of-catalog module ID {id}");

        check(ReportReviewSummary.TryCreate(Report(RunStatus.Success, run, Run("02", RunStatus.Success))) is null,
            "Review rejects duplicate module IDs");
        check(ReportReviewSummary.TryCreate(Report(RunStatus.Success, run,
            Run("03", RunStatus.Success) with { RunId = run.RunId })) is null,
            "Review rejects duplicate run IDs");
        check(ReportReviewSummary.TryCreate(Report(RunStatus.Success, run with { RunId = Guid.Empty })) is null,
            "Review rejects empty run ID");
        check(ReportReviewSummary.TryCreate(Report(RunStatus.Partial, Run("02", (RunStatus)999))) is null &&
            ReportReviewSummary.TryCreate(Report((RunStatus)999, run)) is null,
            "Review rejects unknown run or report status");
        check(ReportReviewSummary.TryCreate(Report(RunStatus.Success, Run("02", RunStatus.Failed))) is null &&
            ReportReviewSummary.TryCreate(Report(RunStatus.Partial, run)) is null &&
            ReportReviewSummary.TryCreate(Report(RunStatus.Partial, Run("02", RunStatus.Cancelled))) is null &&
            ReportReviewSummary.TryCreate(Report(RunStatus.Failed, Run("02", RunStatus.Failed))) is null,
            "Review rejects aggregate states the scanner cannot emit");
    }

    private static ScanReport Report(RunStatus status, params CollectorRun[] runs) =>
        new("0.1.0", Marker, Guid.NewGuid(), Marker, Marker, default, default, status, runs);

    private static CollectorRun Run(string id, RunStatus status) =>
        new(Guid.NewGuid(), new CollectorDescriptor(id, Marker), default, default, 0,
            new Collection(status, Marker, [new Observation(Marker, Marker, Marker, Marker, default)], Marker));
}
