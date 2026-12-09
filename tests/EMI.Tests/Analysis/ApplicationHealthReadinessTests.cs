using EMI.Reporting;
using EMI.Domain;
using System.Text.Json;
using EMI.Application.Analysis;

internal static class ApplicationHealthReadinessTests
{
    internal static void Run(Action<bool, string> check)
    {
        CheckApprovedHealthAsync(check).GetAwaiter().GetResult();
        var ids = Enumerable.Range(1, 8).Select(i => new Guid(i, 0, 0, new byte[8])).ToArray();
        var required = ids[..7];
        RequiredComponentHealthEvidence?[] evidence =
        [
            new(ids[0], RequiredComponentOutcome.Passed),
            new(ids[0], RequiredComponentOutcome.Passed),
            new(ids[1], RequiredComponentOutcome.Failed),
            new(ids[2], RequiredComponentOutcome.Unknown),
            new(ids[3], RequiredComponentOutcome.Incomplete),
            new(ids[5], RequiredComponentOutcome.Failed),
            new(ids[5], RequiredComponentOutcome.Passed),
            new(ids[6], RequiredComponentOutcome.Passed),
            new(ids[6], (RequiredComponentOutcome)4),
            new(ids[7], RequiredComponentOutcome.Failed),
            new(Guid.Empty, RequiredComponentOutcome.Passed),
            null,
        ];

        var counts = ApplicationHealthReadiness.Evaluate(required, evidence);
        check(counts == new ApplicationHealthReadinessResult(ApplicationReadinessState.Failed,
            7, 1, 1, 1, 1, 1, 1, 1, 3, 1, 1),
            "Application readiness: known required failure dominates while retaining distinct uncertainty counts");
        check(ApplicationHealthReadiness.Evaluate(required.Reverse().ToArray(), evidence.Reverse().ToArray()) == counts,
            "Application readiness: outcome and counts are independent of input order");
        check(ApplicationHealthReadiness.Evaluate([ids[5]], [new(ids[5], RequiredComponentOutcome.Failed),
                new(ids[5], RequiredComponentOutcome.Passed)]) is
            { State: ApplicationReadinessState.Indeterminate, Failed: 0, Conflicting: 1 },
            "Application readiness: conflicting results do not prove a component failed");
        check(ApplicationHealthReadiness.Evaluate([ids[0]], [new(ids[0], RequiredComponentOutcome.Passed),
                new(ids[7], RequiredComponentOutcome.Failed)]) is
            { State: ApplicationReadinessState.RequirementsMet, OutOfScopeRows: 1 },
            "Application readiness: unrelated evidence cannot turn satisfied explicit checks into failure");
        check(ApplicationHealthReadiness.Evaluate([ids[1]], []) is
            { State: ApplicationReadinessState.Indeterminate, Missing: 1, Unknown: 0, Incomplete: 0 },
            "Application readiness: no observation differs from explicitly unknown or incomplete outcomes");
        check(ApplicationHealthReadiness.Evaluate([ids[6]], [new(ids[6], (RequiredComponentOutcome)99)]) is
            { State: ApplicationReadinessState.Indeterminate, InvalidComponents: 1, InvalidRows: 1, Missing: 0 },
            "Application readiness: an invalid claim does not count as absent evidence");
        check(ApplicationHealthReadiness.Evaluate([], []).State == ApplicationReadinessState.InvalidScope &&
            ApplicationHealthReadiness.Evaluate([ids[0], Guid.Empty], []).State == ApplicationReadinessState.InvalidScope &&
            ApplicationHealthReadiness.Evaluate([ids[0], ids[0]], []).State == ApplicationReadinessState.InvalidScope,
            "Application readiness: empty, malformed and duplicate requirement scopes are rejected");
        check(ApplicationHealthReadiness.Evaluate(
                Enumerable.Repeat(ids[0], ApplicationHealthReadiness.MaximumRequiredComponents + 1).ToArray(), [])
            is { State: ApplicationReadinessState.LimitExceeded, Required: 0 } &&
            ApplicationHealthReadiness.Evaluate([ids[0]],
                Enumerable.Repeat<RequiredComponentHealthEvidence?>(null, ApplicationHealthReadiness.MaximumEvidenceRows + 1)
                    .ToArray()) is { State: ApplicationReadinessState.LimitExceeded, InvalidRows: 0 },
            "Application readiness: over-limit inputs return no partial results");
        check(!JsonSerializer.Serialize(counts).Contains(ids[0].ToString(), StringComparison.OrdinalIgnoreCase),
            "Application readiness: serialization does not expose component identifiers");

        var explanation = ApplicationHealthReadiness.Explain(required, evidence);
        check(explanation.State == ApplicationReadinessState.Failed &&
            explanation.Reasons.SequenceEqual(Enum.GetValues<ReadinessReason>().Skip(2)
                .Select(reason => new ReadinessReasonCount(reason, 1))),
            "Readiness reasons separate known failure from each type of component uncertainty");
        check(ApplicationHealthReadiness.Explain([], []).Reasons.SequenceEqual(
                [new ReadinessReasonCount(ReadinessReason.InvalidScope, null)]) &&
            ApplicationHealthReadiness.Explain(
                Enumerable.Repeat(ids[0], ApplicationHealthReadiness.MaximumRequiredComponents + 1).ToArray(), [])
                .Reasons.SequenceEqual([new ReadinessReasonCount(ReadinessReason.LimitExceeded, null)]),
            "An assessment that could not run does not attribute invented counts to components");
        check(ApplicationHealthReadiness.Explain([ids[0]], [
                new(ids[0], RequiredComponentOutcome.Passed), new(ids[7], RequiredComponentOutcome.Failed)])
                .Reasons.Count == 0 &&
            !JsonSerializer.Serialize(explanation).Contains(ids[0].ToString(), StringComparison.OrdinalIgnoreCase),
            "Ignored rows do not become readiness failures and explanations contain no component identifiers");
    }
    private static async Task CheckApprovedHealthAsync(Action<bool, string> check)
    {
        Guid scope = Guid.NewGuid(), target = Guid.NewGuid(), foreign = Guid.NewGuid();
        var now = DateTimeOffset.UtcNow;
        var earlier = new ScopedAppErrorWindow(scope, target, now.AddMinutes(-20), now.AddMinutes(-10), 2, 1, true);
        var latest = new ScopedAppErrorWindow(scope, target, now.AddMinutes(-10), now, 6, 2, true);
        var grant = new AppProbeGrant(scope, target, now.AddMinutes(2), TimeSpan.FromSeconds(2));
        int calls = 0;
        Task<ApprovedAppProbeOutcome> Fail(Guid suppliedTarget, CancellationToken token)
        {
            token.ThrowIfCancellationRequested();
            Interlocked.Increment(ref calls);
            return Task.FromResult(suppliedTarget == target ? ApprovedAppProbeOutcome.Failed : ApprovedAppProbeOutcome.Unavailable);
        }
        Task<Collection> Project(ScopedAppErrorWindow? current, AppProbeGrant? authorization, ApprovedAppFixtureProbe? probe) =>
            ApprovedApplicationHealthCheck.ProjectAsync(scope, target, now, earlier, current, authorization, probe);
        Observation Get(Collection report, string field) => report.Observations.Single(row => row.Field == field);

        var coupled = await Project(latest, grant, Fail);
        check(coupled.Status == RunStatus.Success && calls == 1 &&
            Get(coupled, "baselineErrorAndCriticalCount").Value is 3L &&
            Get(coupled, "currentErrorAndCriticalCount").Value is 8L &&
            Get(coupled, "errorAndCriticalCountChange").Value is 5L &&
            Get(coupled, "approvedCheckOutcome") is { Value: "Failed", EvidenceType: "Observed" } &&
            Get(coupled, "interpretation").Value is "SameApprovedScopeNoCausality",
            "A matching relative trend and separately observed fixture failure remain independent without a causality claim.");
        var noGrant = await Project(latest, null, Fail);
        var foreignGrant = await Project(latest, grant with { Target = foreign }, Fail);
        var expired = await Project(latest, grant with { ExpiresAt = DateTimeOffset.UtcNow.AddSeconds(-1) }, Fail);
        check(Get(noGrant, "approvedCheckOutcome").Value is "NotApproved" &&
            Get(foreignGrant, "approvedCheckOutcome").Value is "NotApproved" &&
            Get(expired, "approvedCheckOutcome").Value is "InvalidOrExpiredGrant" && calls == 1,
            "Missing, foreign and expired authorizations never invoke the caller-supplied probe.");
        var unknown = await Project(latest with { Critical = null }, grant,
            (_, _) => Task.FromResult(ApprovedAppProbeOutcome.Passed));
        var unrelated = await Project(latest with { Target = foreign }, grant, null);
        var timeout = await Project(latest, grant with { Timeout = TimeSpan.FromMilliseconds(20) },
            (_, _) => new TaskCompletionSource<ApprovedAppProbeOutcome>().Task);
        check(Get(unknown, "trendCoverage").Value is "MissingEvidence" &&
            Get(unknown, "errorAndCriticalCountChange").Value is null &&
            Get(unknown, "approvedCheckOutcome").Value is "Passed" &&
            Get(unrelated, "trendCoverage").Value is "ScopeMismatch" &&
            Get(unrelated, "approvedCheckOutcome").Value is "NoTransport" &&
            timeout.Status == RunStatus.Partial && Get(timeout, "approvedCheckOutcome").Value is "TimedOut",
            "Unknown, foreign, no-transport and timeout outcomes cannot invent a trend or successful check.");
        var failedTransport = await Project(latest, grant,
            (_, _) => Task.FromException<ApprovedAppProbeOutcome>(new InvalidOperationException("EMI_PROBE_CANARY")));
        check(Get(failedTransport, "approvedCheckOutcome").Value is "Unavailable" &&
            failedTransport.Observations.All(row => row.Value is not "EMI_PROBE_CANARY"),
            "Transport failures remain generic and never export exception payload.");
        var directory = Directory.CreateTempSubdirectory("emi-approved-app-health-");
        try
        {
            var scan = new ScanReport("0.1.0", "0.1.0", Guid.NewGuid(), "fixture", "custom", now, now, coupled.Status,
                [new(Guid.NewGuid(), new("32", "Application health"), now, now, 0, coupled)]);
            ReportWriter.Write(scan, directory);
            var validator = ReportValidator.LoadSnapshot(directory);
            string html = File.ReadAllText(Path.Combine(directory.FullName, "index.html"));
            string json = JsonSerializer.Serialize(validator.Report, ReportWriter.Json);
            check(validator is { Validation.Valid: true, Classification: DataClassification.Restricted } &&
                html.Contains("SameApprovedScopeNoCausality", StringComparison.Ordinal) &&
                html.Contains("does not establish cause", StringComparison.Ordinal) &&
                new[] { scope, target, foreign }.All(identifier => !html.Contains(identifier.ToString("N"),
                    StringComparison.Ordinal) && !json.Contains(identifier.ToString("N"), StringComparison.Ordinal)),
                "Standard bundles keep scoped trends and observations without exposing opaque approvals or targets.");
        }
        finally { directory.Delete(recursive: true); }
    }
}
