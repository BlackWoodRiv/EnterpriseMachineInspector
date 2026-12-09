using EMI.Abstractions;
using EMI.Application;
using EMI.Reporting;
using EMI.Application.Analysis;
using EMI.Domain;

internal static class ReportCoverageReadinessTests
{
    public static void Run(Action<bool, string> check)
    {
        CheckCombinedBundle(check).GetAwaiter().GetResult();

        var success = Evaluate(RunStatus.Success, ["02", "03"], ["03", "02"],
            Run("03", RunStatus.Success), Run("02", RunStatus.Success));
        check(success.Outcome == CoverageRuleOutcome.Pass &&
              success.Modules.Select(m => m.ModuleId).SequenceEqual(["02", "03"]) &&
              success.Modules.All(m => m.State == ReportModuleReadinessState.Evaluated),
            "Readiness accepts deterministic selected successful coverage");

        var subset = Evaluate(RunStatus.Partial, ["02", "03"], ["02"],
            Run("02", RunStatus.Success), Run("03", RunStatus.AccessDenied));
        check(subset.Outcome == CoverageRuleOutcome.Pass && subset.Modules.Count == 1,
            "Coherent partial report can verify just its explicitly assessed successful subset");

        var partial = Evaluate(RunStatus.Partial, ["02", "03", "04"], ["02", "03", "04", "05"],
            Run("02", RunStatus.Success), Run("03", RunStatus.Partial));
        check(partial.Outcome == CoverageRuleOutcome.Unknown &&
              partial.Modules[1].Reason == ModuleCoverageReason.Partial &&
              partial.Modules[2].Reason == ModuleCoverageReason.Missing &&
              partial.Modules[3].State == ReportModuleReadinessState.NotSelected && partial.Modules[3].Reason is null,
            "Readiness distinguishes partial, selected missing and not selected evidence");

        var scopeMismatch = Evaluate(RunStatus.Success, ["02"], ["02", "03"],
            Run("02", RunStatus.Success), Run("03", RunStatus.Success));
        check(scopeMismatch.Outcome == CoverageRuleOutcome.Unknown &&
              scopeMismatch.Modules[0].State == ReportModuleReadinessState.ContradictoryReport &&
              scopeMismatch.Modules[1].State == ReportModuleReadinessState.NotSelected,
            "Out-of-plan evidence cannot count or make inconsistent report state ready");

        var duplicate = Evaluate(RunStatus.Partial, ["02"], ["02"],
            Run("02", RunStatus.Success), Run("02", RunStatus.Failed));
        check(duplicate.Outcome == CoverageRuleOutcome.Unknown &&
              duplicate.Modules[0].Reason == ModuleCoverageReason.DuplicateEvidence,
            "Duplicate contradictory evidence cannot establish readiness");

        var original = Run("02", RunStatus.Success);
        var sameRunId = Evaluate(RunStatus.Success, ["02", "03"], ["02", "03"],
            original, Run("03", RunStatus.Success) with { RunId = original.RunId });
        check(sameRunId.Outcome == CoverageRuleOutcome.Unknown &&
              sameRunId.Modules.All(m => m.State == ReportModuleReadinessState.ContradictoryReport),
            "Repeated run identity across modules cannot establish readiness");

        var incoherentSuccess = Evaluate(RunStatus.Success, ["02", "03"], ["02", "03"],
            Run("02", RunStatus.Success), Run("03", RunStatus.Failed));
        check(incoherentSuccess.Outcome == CoverageRuleOutcome.Unknown &&
              incoherentSuccess.Modules[1].State == ReportModuleReadinessState.ContradictoryReport,
            "Success status cannot override conflicting normalized run evidence");

        var definitiveFailure = Evaluate(RunStatus.Partial, ["02", "03"], ["02", "03"],
            Run("02", RunStatus.Skipped));
        check(definitiveFailure.Outcome == CoverageRuleOutcome.Fail &&
              definitiveFailure.Modules[0].Reason == ModuleCoverageReason.Skipped,
            "A coherent definitive skip fails required coverage");

        var cancelled = Evaluate(RunStatus.Cancelled, ["02"], ["02"], Run("02", RunStatus.Success));
        check(cancelled.Outcome == CoverageRuleOutcome.Unknown &&
              cancelled.Modules[0].State == ReportModuleReadinessState.CancelledReport,
            "Cancelled report does not establish readiness");

        var duplicatePlanRejected = false;
        try { Evaluate(RunStatus.Success, ["02", "02"], ["02"], Run("02", RunStatus.Success)); }
        catch (ArgumentException) { duplicatePlanRejected = true; }
        check(duplicatePlanRejected, "Readiness rejects contradictory duplicate plan requirements");
    }

    private static ReportCoverageReadinessResult Evaluate(
        RunStatus status, string[] planned, string[] required, params CollectorRun[] runs) =>
        ReportCoverageReadiness.Evaluate(
            new ScanReport("0.1.0", "0.1.0", Guid.NewGuid(), "not-emitted", "custom", default, default, status, runs),
            planned.Select(id => new CollectorDescriptor(id, "not-emitted")), required);

    private static CollectorRun Run(string id, RunStatus status) =>
        new(Guid.NewGuid(), new CollectorDescriptor(id, "not-emitted"), default, default, 0,
            new Collection(status, "not-emitted", []));

    private static async Task CheckCombinedBundle(Action<bool, string> check)
    {
        Guid scope = Guid.NewGuid(), snapshot = Guid.NewGuid(), adapter = Guid.NewGuid(), vendor = Guid.NewGuid(),
            package = Guid.NewGuid();
        var now = new DateTimeOffset(2026, 12, 9, 20, 0, 0, TimeSpan.Zero);
        const string privateMarker = "fixture-denial-detail-must-not-leak";
        CollectorDescriptor[] plan = [new("07", "Firewall"), new("27", "Remote access"), new("06", "Network"),
            new("08", "Installed software"), new("29", "Container inventory")];
        var scanner = new Scanner(new CollectorRegistry(
        [
            new PortableEvidenceCollector(plan[0], () => ApprovedThirdPartyFirewallPolicy.Project(scope, snapshot, now,
                [vendor], [new(scope, snapshot, vendor, SuppliedFirewallPolicyOrigin.ThirdPartyAdapter, 1, now,
                    SuppliedAdapterPolicyCoverage.Complete, new(3, 5, 1))])),
            new PortableEvidenceCollector(plan[1], () => throw new UnauthorizedAccessException(privateMarker)),
            new PortableEvidenceCollector(plan[2], () => ApprovedNetworkContextReport.Project(scope, snapshot, now,
                [adapter], [new(scope, snapshot, adapter, SuppliedNetworkContextSource.InterfaceIdentity, now,
                    SuppliedNetworkContextCoverage.Complete, Link: SuppliedLinkCategory.Virtual),
                    new(scope, snapshot, adapter, SuppliedNetworkContextSource.Ipv4Neighbors, now,
                        SuppliedNetworkContextCoverage.AccessDenied)])),
            new PortableEvidenceCollector(plan[3], () => ApprovedSoftwareArchitectureReport.Project(scope, snapshot, now,
                [package],
                [
                    new(scope, snapshot, package, SuppliedSoftwareEvidenceSource.PackageManifest, now,
                        SuppliedSoftwareCoverage.Complete, SuppliedSoftwareArchitecture.X86, SuppliedPackageIdentityKind.MsixPackageFamily),
                    new(scope, snapshot, package, SuppliedSoftwareEvidenceSource.UninstallRegistration, now, SuppliedSoftwareCoverage.Complete),
                    new(scope, snapshot, package, SuppliedSoftwareEvidenceSource.NonRegistryRuntimeLayout, now,
                        SuppliedSoftwareCoverage.Complete, SuppliedSoftwareArchitecture.Arm64)
                ]))
        ]), TimeProvider.System);

        ScanReport report = await scanner.ScanAsync("fixture-machine", "custom", plan, default);
        RunStatus[] expected = [RunStatus.Success, RunStatus.AccessDenied, RunStatus.Partial, RunStatus.Success, RunStatus.NotSupported];
        check(report.Status == RunStatus.Partial && report.Runs.Select(run => run.Collector.Id).SequenceEqual(plan.Select(item => item.Id)) &&
            report.Runs.Select(run => run.Result.Status).SequenceEqual(expected),
            "Mixed synthetic selections retain successful evidence before and after denied, partial and unsupported collectors.");

        var destination = Directory.CreateTempSubdirectory("emi-combined-coverage-fixture-");
        try
        {
            ReportWriter.Write(report, destination);
            var bundle = ReportValidator.LoadSnapshot(destination);
            check(bundle is { Validation.Valid: true, Classification: DataClassification.Restricted, Report: not null } &&
                bundle.Report.Runs.Select(run => run.Result.Status).SequenceEqual(expected),
                "Standard bundle integrity and restricted classification survive independent collector outcomes.");
            if (bundle.Report is not { } parsed)
                return;

            var readySubset = ReportCoverageReadiness.Evaluate(parsed, plan, ["07", "08"]);
            var notReady = ReportCoverageReadiness.Evaluate(parsed, plan, ["06", "27", "29"]);
            check(readySubset.Outcome == CoverageRuleOutcome.Pass &&
                notReady.Outcome == CoverageRuleOutcome.Unknown &&
                notReady.Modules.Select(module => module.Reason).SequenceEqual(
                    [ModuleCoverageReason.Partial, ModuleCoverageReason.AccessDenied, ModuleCoverageReason.NotSupported]),
                "A verified subset does not launder unknown required collectors into readiness.");

            var network = parsed.Runs.Single(run => run.Collector.Id == "06").Result;
            check(network.Observations.Any(item => item.Field == "linkCategory") &&
                network.Observations.Any(item => item.Field == "sourceCoverage" &&
                    item.Entity.EndsWith(".Ipv4Neighbors", StringComparison.Ordinal) && item.Value?.ToString() == "AccessDenied") &&
                network.Observations.All(item => item.Field != "boundedNeighborCacheCount") &&
                parsed.Runs.Single(run => run.Collector.Id == "27").Result.Observations.Count == 0,
                "Unreadable sources preserve evidence of the gap without manufacturing zero-valued records.");

            string html = File.ReadAllText(Path.Combine(destination.FullName, "index.html"));
            string json = File.ReadAllText(Path.Combine(destination.FullName, "summary.json"));
            check(new[] {"declaredAllowCount", "applicationArchitecture", "runtimeArchitecture", "AccessDenied", "NotSupported"}
                    .All(marker => html.Contains(marker, StringComparison.Ordinal) && json.Contains(marker, StringComparison.Ordinal)) &&
                !html.Contains(privateMarker, StringComparison.Ordinal) && !json.Contains(privateMarker, StringComparison.Ordinal) &&
                new[] {scope, snapshot, adapter, vendor, package}.All(token =>
                    !html.Contains(token.ToString("D"), StringComparison.OrdinalIgnoreCase) &&
                    !json.Contains(token.ToString("D"), StringComparison.OrdinalIgnoreCase)),
                "Standard HTML and JSON preserve scoped success and failure while omitting diagnostics and input identity tokens.");
        }
        finally { destination.Delete(recursive: true); }
    }

    private sealed record PortableEvidenceCollector(CollectorDescriptor Descriptor, Func<Collection> Build) : ICollector
    {
        public Task<Collection> CollectAsync(CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            return Task.FromResult(Build());
        }
    }
}
