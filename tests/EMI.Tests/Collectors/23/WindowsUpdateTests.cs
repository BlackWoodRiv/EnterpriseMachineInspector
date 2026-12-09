using EMI.Application.Analysis;
using EMI.Domain;
using EMI.Infrastructure.Windows;
using EMI.Infrastructure.Windows.Collectors;
using System.Text.Json;

internal static class WindowsUpdateTests
{
    internal static async Task RunAsync(Action<bool, string> check)
    {
        CheckSuppliedHistory(check);
        var unavailable = new WindowsUpdateCollector(() => true, marker => marker.Field switch
        {
            "componentServicingRebootMarker" => throw new UnauthorizedAccessException(),
            _ => false
        });
        var result = await unavailable.CollectAsync(default);
        Observation Find(Collection collection, string field) =>
            collection.Observations.Single(item => item.Field == field);

        check(result.Status == RunStatus.Partial &&
            Find(result, "componentServicingRebootMarker") is { Value: null, ValueStatus: "NotAccessible" } &&
            Find(result, "windowsUpdateRebootMarker") is { Value: false, ValueStatus: "Present" } &&
            Find(result, "anyCheckedMarkerPresent") is { Value: null, ValueStatus: "Unresolved" },
            "An inaccessible marker prevents a definitive negative summary");

        var mixed = new WindowsUpdateCollector(() => true, marker => marker.Field switch
        {
            "componentServicingRebootMarker" => throw new IOException(),
            "pendingFileRenameValuePresent" => marker.ValueName == "PendingFileRenameOperations",
            _ => false
        });
        var mixedResult = await mixed.CollectAsync(default);
        check(Find(mixedResult, "pendingFileRenameValuePresent") is { Value: true } fileMarker &&
            fileMarker.Source.EndsWith(@"Session Manager\PendingFileRenameOperations", StringComparison.Ordinal) &&
            Find(mixedResult, "anyCheckedMarkerPresent") is { Value: true, EvidenceType: "Inferred" },
            "Observed value-name presence remains useful even with another unreadable source");

        var absent = await new WindowsUpdateCollector(() => true, _ => false).CollectAsync(default);
        check(Find(absent, "anyCheckedMarkerPresent") is { Value: false, ValueStatus: "Present" },
            "An all-negative result is only reported when every marker was checked");

        check(Find(result, "markersKnownPresent") is { Value: 0, Unit: "count", EvidenceType: "Inferred" } &&
            Find(result, "markersKnownAbsent").Value is 2 && Find(result, "markersUnavailable").Value is 1 &&
            Find(mixedResult, "markersKnownPresent").Value is 1 && Find(mixedResult, "markersKnownAbsent").Value is 1 &&
            Find(mixedResult, "markersUnavailable").Value is 1 &&
            Find(absent, "markersKnownAbsent").Value is 3 && Find(absent, "markersUnavailable").Value is 0,
            "Restart-marker coverage partitions known presence, known absence and unreadable sources");
        var denied = await new WindowsUpdateCollector(() => true, _ => throw new UnauthorizedAccessException())
            .CollectAsync(default);
        check(Find(denied, "markersUnavailable").Value is 3 &&
            Find(denied, "markersKnownAbsent").Value is 0 &&
            Find(denied, "anyCheckedMarkerPresent") is { Value: null, ValueStatus: "Unresolved" },
            "An entirely unreadable sample is not interpreted as an all-negative result");

        var unsupported = new WindowsUpdateCollector(() => false, _ => throw new InvalidOperationException());
        check((await unsupported.CollectAsync(default)).Status == RunStatus.NotSupported &&
            WindowsInventory.CreateCollectors().Single(module => module.Descriptor.Id == "23") is WindowsUpdateCollector,
            "Module 23 is registered and guarded on unsupported platforms");
    }
    private static void CheckSuppliedHistory(Action<bool, string> check)
    {
        var scope = Guid.Parse("247a0feb-42f3-4848-bccf-92397390d34b");
        var event1 = Guid.Parse("956e3194-b535-4029-a724-d5d37b049f6c");
        var event2 = Guid.Parse("0a700256-0a47-4a2d-85c1-a00bd023401a");
        const UpdateEvidenceCoverage complete = UpdateEvidenceCoverage.ObservedComplete;
        var installed = new InstalledUpdateSample(scope, complete, [1u, 1u]);
        var oldInstall = new UpdateHistoryRow(event1, 2u, UpdateHistoryOperation.Install, UpdateHistoryOutcome.Succeeded);
        var laterRemoval = new UpdateHistoryRow(event2, 2u, UpdateHistoryOperation.Remove, UpdateHistoryOutcome.Succeeded);
        var summary = InstalledUpdateHistoryEvidence.Summarize(installed, new(scope, complete, [oldInstall, oldInstall, laterRemoval]));
        check(summary.Items.SequenceEqual([
            new UpdateEvidenceItem(1u, InstalledUpdateObservation.ObservedInstalled, 0, 0, 0),
            new UpdateEvidenceItem(2u, InstalledUpdateObservation.NotInCompleteSample, 2, 1, 1)]),
            "Installed fixtures and separately observed history keep distinct scopes and deduplicate exact rows");
        var denied = InstalledUpdateHistoryEvidence.Summarize(
            new(scope, UpdateEvidenceCoverage.AccessDenied, []), new(scope, complete, [oldInstall]));
        check(denied.Items.Single() is { Installed: InstalledUpdateObservation.Unknown, SuccessfulInstallRows: 1 } &&
            denied.InstalledCoverage == UpdateEvidenceCoverage.AccessDenied,
            "An observed successful installation in history cannot imply current installation");
        bool conflicting = false;
        try { _ = InstalledUpdateHistoryEvidence.Summarize(installed, new(scope, complete,
            [oldInstall, oldInstall with { Outcome = UpdateHistoryOutcome.Failed }])); }
        catch (ArgumentException) { conflicting = true; }
        check(conflicting, "Contradictory claims on one event identifier do not silently become extra history");

        var at = new DateTimeOffset(2026, 12, 9, 0, 0, 0, TimeSpan.Zero);
        var history = new UpdateHistorySample(scope, complete, [oldInstall, laterRemoval]);
        var historyDenied = InstalledUpdateHistoryEvidence.CreateReport(installed,
            new(scope, UpdateEvidenceCoverage.AccessDenied, []), at);
        var inventoryDenied = InstalledUpdateHistoryEvidence.CreateReport(
            new(scope, UpdateEvidenceCoverage.AccessDenied, []), history, at);
        static Observation Find(Collection report, string entity, string field) =>
            report.Observations.Single(row => row.Entity == entity && row.Field == field);
        check(historyDenied.Status == RunStatus.Partial &&
            Find(historyDenied, "windowsUpdate.kb:1", "presentInInstalledInventory") is { Value: true } &&
            Find(historyDenied, "windowsUpdate.kb:1", "observedHistoryEvents") is
                { Value: null, ValueStatus: "NotAccessible" },
            "The installed inventory survives denied history without a zero history count");
        check(inventoryDenied.Status == RunStatus.Partial &&
            Find(inventoryDenied, "windowsUpdate.kb:2", "presentInInstalledInventory") is
                { Value: null, ValueStatus: "NotAccessible" } &&
            Find(inventoryDenied, "windowsUpdate.kb:2", "observedSuccessfulInstalls") is { Value: 1, Unit: "count" },
            "Successful history survives denied inventory without asserting current installation");
        var full = InstalledUpdateHistoryEvidence.CreateReport(installed, history, at);
        check(full.Status == RunStatus.Success &&
            Find(full, "windowsUpdate.kb:2", "presentInInstalledInventory") is
                { Value: false, Classification: DataClassification.Restricted } &&
            Find(full, "windowsUpdate.kb:1", "observedHistoryEvents") is { Value: 0, ValueStatus: "Present" },
            "Complete evidence allows an explicit inventory negative and an observed zero for history");
        var partial = InstalledUpdateHistoryEvidence.CreateReport(installed with
            { Coverage = UpdateEvidenceCoverage.ObservedPartial }, history, at);
        check(Find(partial, "windowsUpdate.kb:2", "presentInInstalledInventory") is
            { Value: null, ValueStatus: "Unresolved" }, "Partial inventory cannot establish absence");
        string payload = JsonSerializer.Serialize(full);
        check(!payload.Contains(scope.ToString(), StringComparison.Ordinal) &&
            !payload.Contains(event1.ToString(), StringComparison.Ordinal) &&
            !payload.Contains(event2.ToString(), StringComparison.Ordinal),
            "Report observations omit authorization scope and raw history event identities");
    }

}
