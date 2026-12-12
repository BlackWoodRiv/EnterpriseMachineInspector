using EMI.Application;
using EMI.Reporting;
using EMI.Application.Analysis;
using EMI.Domain;
using EMI.Infrastructure.Windows;
using EMI.Infrastructure.Windows.Collectors;
using System.Text.Json;

internal static class WindowsUpdateTests
{
    internal static async Task RunAsync(Action<bool, string> check)
    {
        CheckApprovedSourceOutcomes(check);
        await CheckNativeSourceScopeAsync(check);
        CheckSuppliedHistory(check);
        await CheckScopedCollectorAsync(check);
        await CheckIndependentProvidersAsync(check);
        await CheckApprovalCaptureWindowAsync(check);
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
    private static async Task CheckNativeSourceScopeAsync(Action<bool, string> check)
    {
        var now = new DateTimeOffset(2026, 12, 12, 0, 0, 0, TimeSpan.Zero);
        var clock = new UpdateFixtureClock(now);
        int historyCalls = 0;
        var collector = new ApprovedWindowsUpdateCollector(now, now.AddMinutes(1), clock, () => true,
            _ => new("CompleteSourceSample", [new(123u, 0, 0), new(123u, 0, 0)], 0),
            _ =>
            {
                historyCalls++;
                return new("PartialSourceSample", [new(456u, 1, 2), new(456u, 2, 2), new(123u, 1, 3)], 1);
            });
        var result = await collector.CollectAsync(default);
        check(result.Status == RunStatus.Partial && result.Observations.Count(row =>
            row.Field == "presentInInstalledInventory") == 1 &&
            result.Observations.Any(row => row is { Entity: "windowsUpdate.kb:123", Field: "presentInInstalledInventory", Value: true }) &&
            !result.Observations.Any(row => row is { Entity: "windowsUpdate.kb:456", Field: "presentInInstalledInventory" }),
            "CBS inventory deduplicates KBs and never infers installation or absence from history.");
        check(result.Observations.Any(row => row is { Entity: "windowsUpdate.kb:456", Field: "observedSuccessfulInstalls", Value: 1 }) &&
            result.Observations.Any(row => row is { Entity: "windowsUpdate.kb:456", Field: "observedSuccessfulRemovals", Value: 1 }) &&
            result.Observations.Any(row => row is { Entity: "windowsUpdate.kb:123", Field: "observedSuccessfulInstalls", Value: 0 }),
            "History distinguishes exact success, removals and success-with-errors.");
        var denied = await new ApprovedWindowsUpdateCollector(now, now.AddMinutes(1), clock, () => true,
            _ => throw new UnauthorizedAccessException(),
            _ => new("CompleteSourceSample", [new(456u, 1, 2)], 0)).CollectAsync(default);
        check(denied.Observations.Any(row => row is { Field: "installedCoverage", Value: "AccessDenied" }) &&
            denied.Observations.Any(row => row is { Field: "observedHistoryEvents", Value: 1 }),
            "Denied inventory does not erase independently available history.");
        var historyDenied = await new ApprovedWindowsUpdateCollector(now, now.AddMinutes(1), clock, () => true,
            _ => new("CompleteSourceSample", [new(123u, 0, 0)], 0),
            _ => throw new IOException()).CollectAsync(default);
        check(historyDenied.Observations.Any(row => row is { Field: "historyCoverage", Value: "Unavailable" }) &&
            historyDenied.Observations.Any(row => row is { Field: "presentInInstalledInventory", Value: true }),
            "Unavailable history does not erase independently observed installed KBs.");
        check(ApprovedWindowsUpdateCollector.ParseInventoryKb("KB123") == 123 &&
            ApprovedWindowsUpdateCollector.ParseInventoryKb("KB0") is null &&
            ApprovedWindowsUpdateCollector.ParseInventoryKb("KB123 extra") is null &&
            ApprovedWindowsUpdateCollector.ParseHistoryKb("Update (KB123)") == 123 &&
            ApprovedWindowsUpdateCollector.ParseHistoryKb("KB123 KB456") is null &&
            ApprovedWindowsUpdateCollector.ParseHistoryKb("XKB123") is null &&
            ApprovedWindowsUpdateCollector.ParseHistoryKb(new string('x', 4097)) is null,
            "Only bounded, unambiguous KB tokens are normalized.");
        var late = new ApprovedWindowsUpdateCollector(now, now.AddMinutes(1), clock, () => true,
            _ => { clock.Now = now.AddMinutes(1); return new("CompleteSourceSample", [], 0); },
            _ => { historyCalls++; return new("CompleteSourceSample", [], 0); });
        check((await late.CollectAsync(default)) is { ErrorCode: "UpdateEvidenceScopeExpired", Observations.Count: 0 } &&
            historyCalls == 1, "Expiry after inventory prevents history acquisition and export.");
        check((await collector.CollectAsync(default)).Status == RunStatus.Skipped && historyCalls == 1,
            "Expired approvals never invoke the providers.");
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

    private static async Task CheckScopedCollectorAsync(Action<bool, string> check)
    {
        var scope = Guid.NewGuid();
        var foreign = Guid.NewGuid();
        var eventId = Guid.NewGuid();
        var now = new DateTimeOffset(2026, 12, 10, 0, 0, 0, TimeSpan.Zero);
        var clock = new UpdateFixtureClock(now);
        var expires = now.AddMinutes(1);
        const UpdateEvidenceCoverage complete = UpdateEvidenceCoverage.ObservedComplete;
        var installed = new InstalledUpdateSample(scope, complete, [1u]);
        var history = new UpdateHistorySample(scope, complete,
            [new(eventId, 2u, UpdateHistoryOperation.Install, UpdateHistoryOutcome.Succeeded)]);
        int calls = 0;
        Guid actualScope = Guid.Empty;
        ValueTask<SuppliedInstalledUpdateInputs> Supply(Guid approved, CancellationToken token)
        {
            token.ThrowIfCancellationRequested();
            actualScope = approved;
            calls++;
            return ValueTask.FromResult(new SuppliedInstalledUpdateInputs(installed, history));
        }

        check((await new ScopedInstalledUpdateCollector(Guid.Empty, expires, Supply, clock).CollectAsync(default))
                  .ErrorCode == "UpdateEvidenceScopeNotApproved" &&
              (await new ScopedInstalledUpdateCollector(scope, now, Supply, clock).CollectAsync(default))
                  .Status == RunStatus.Skipped && calls == 0,
            "Missing approval and exact expiry never invoke the supplied update provider.");

        var collector = new ScopedInstalledUpdateCollector(scope, expires, Supply, clock);
        var scan = await new Scanner(new CollectorRegistry([collector]), clock)
            .ScanAsync("fixture-machine", "custom", [collector.Descriptor], default);
        var result = scan.Runs.Single().Result;
        check(scan.Status == RunStatus.Success && actualScope == scope && calls == 1 &&
              result.Observations.Any(o => o is { Entity: "windowsUpdate.kb:1", Field: "presentInInstalledInventory", Value: true }) &&
              result.Observations.Any(o => o is { Entity: "windowsUpdate.kb:2", Field: "presentInInstalledInventory", Value: false }),
            "The normal scanner accepts the approved inventory independently of successful historical installs.");

        var directory = Directory.CreateTempSubdirectory("emi-approved-scoped-update-");
        try
        {
            ReportWriter.Write(scan, directory);
            var bundle = ReportValidator.LoadSnapshot(directory);
            string json = File.ReadAllText(Path.Combine(directory.FullName, "summary.json"));
            string html = File.ReadAllText(Path.Combine(directory.FullName, "index.html"));
            check(bundle is { Validation.Valid: true, Classification: DataClassification.Restricted } &&
                  html.Contains("presentInInstalledInventory", StringComparison.Ordinal) &&
                  html.Contains("observedSuccessfulInstalls", StringComparison.Ordinal) &&
                  new[] { scope, eventId }.All(id =>
                      !json.Contains(id.ToString(), StringComparison.OrdinalIgnoreCase) &&
                      !html.Contains(id.ToString(), StringComparison.OrdinalIgnoreCase)),
                "One validated standard bundle keeps history and inventory separate and omits internal identifiers.");
        }
        finally { directory.Delete(recursive: true); }

        Task<Collection> Project(InstalledUpdateSample? inventory, UpdateHistorySample? outcomes) =>
            new ScopedInstalledUpdateCollector(scope, expires, (_, _) =>
                ValueTask.FromResult(new SuppliedInstalledUpdateInputs(inventory, outcomes)), clock).CollectAsync(default);
        var absent = await Project(null, history);
        var denied = await Project(installed, history with { Coverage = UpdateEvidenceCoverage.AccessDenied, Rows = [] });
        check(absent.Status == RunStatus.Partial && absent.Observations.Any(o => o is
                  { Field: "presentInInstalledInventory", Value: null, ValueStatus: "NotCollected" }) &&
              denied.Status == RunStatus.Partial && denied.Observations.Any(o => o is
                  { Field: "observedHistoryEvents", Value: null, ValueStatus: "NotAccessible" }),
            "Missing or denied sources do not become false or zero when other evidence is available.");

        var rejectedBoth = await Project(installed with { ScopeId = foreign },
            history with { Rows = [history.Rows[0], history.Rows[0] with { KbIdentifier = 9u }] });
        check(rejectedBoth is { Status: RunStatus.Partial, ErrorCode: "UpdateEvidenceScopeMismatch" } &&
              rejectedBoth.Observations.Select(o => o.Value).SequenceEqual(["ScopeMismatch", "InvalidEvidence"]),
            "Two rejected sources publish only their independent coverage states.");

        foreach (var (badInventory, badHistory, expectedState) in new (InstalledUpdateSample, UpdateHistorySample, string)[]
        {
            (installed with { ScopeId = foreign, KbIdentifiers = [9u] },
                history with { ScopeId = foreign, Rows = [history.Rows[0] with { KbIdentifier = 9u }] }, "ScopeMismatch"),
            (installed with { KbIdentifiers = [9u, 0u] },
                history with { Rows = [history.Rows[0] with { KbIdentifier = 9u }, history.Rows[0]] }, "InvalidEvidence")
        })
        {
            var keptHistory = await Project(badInventory, history);
            var keptInventory = await Project(installed, badHistory);
            check(keptHistory.Status == RunStatus.Partial &&
                  keptHistory.Observations.Any(o => o is { Field: "installedCoverage" } && Equals(o.Value, expectedState)) &&
                  keptHistory.Observations.Any(o => o is { Entity: "windowsUpdate.kb:2",
                      Field: "observedSuccessfulInstalls", Value: 1 }) &&
                  keptHistory.Observations.Any(o => o is { Field: "presentInInstalledInventory",
                      Value: null, ValueStatus: "Unresolved" }) &&
                  keptInventory.Status == RunStatus.Partial &&
                  keptInventory.Observations.Any(o => o is { Field: "historyCoverage" } && Equals(o.Value, expectedState)) &&
                  keptInventory.Observations.Any(o => o is { Entity: "windowsUpdate.kb:1",
                      Field: "presentInInstalledInventory", Value: true }) &&
                  keptInventory.Observations.Any(o => o is { Field: "observedHistoryEvents",
                      Value: null, ValueStatus: "Unresolved" }) &&
                  keptHistory.Observations.Concat(keptInventory.Observations).All(o => o.Entity != "windowsUpdate.kb:9"),
                "Malformed or foreign rows cannot erase the independent source or contribute KBs, false states or zero counts.");
        }

        var partialCollector = new ScopedInstalledUpdateCollector(scope, expires, (_, _) =>
            ValueTask.FromResult(new SuppliedInstalledUpdateInputs(installed, history with { ScopeId = foreign })), clock);
        var partialScan = await new Scanner(new CollectorRegistry([partialCollector]), clock)
            .ScanAsync("fixture-machine", "custom", [partialCollector.Descriptor], default);
        var partialDirectory = Directory.CreateTempSubdirectory("emi-partial-scoped-update-");
        try
        {
            ReportWriter.Write(partialScan, partialDirectory);
            var bundle = ReportValidator.LoadSnapshot(partialDirectory);
            var rows = bundle.Report?.Runs.Single().Result.Observations;
            string html = File.ReadAllText(Path.Combine(partialDirectory.FullName, "index.html"));
            check(bundle is { Validation.Valid: true, Classification: DataClassification.Restricted } &&
                  rows?.Any(o => o is { Field: "historyCoverage" } && o.Value?.ToString() == "ScopeMismatch") == true &&
                  rows.Any(o => o is { Entity: "windowsUpdate.kb:1", Field: "presentInInstalledInventory", ValueStatus: "Present" }) &&
                  html.Contains("ScopeMismatch", StringComparison.Ordinal) &&
                  html.Contains("presentInInstalledInventory", StringComparison.Ordinal) &&
                  !html.Contains(foreign.ToString(), StringComparison.OrdinalIgnoreCase),
                "A validated standard partial bundle preserves inventory and exposes only the rejected history coverage.");
        }
        finally { partialDirectory.Delete(recursive: true); }

        using var cancellation = new CancellationTokenSource();
        cancellation.Cancel();
        bool cancelled = false;
        try { _ = await collector.CollectAsync(cancellation.Token); }
        catch (OperationCanceledException) { cancelled = true; }
        check(cancelled && calls == 1, "Cancellation is honored before invoking the provider.");

        var late = new ScopedInstalledUpdateCollector(scope, expires, (_, _) =>
        {
            clock.Now = expires;
            return ValueTask.FromResult(new SuppliedInstalledUpdateInputs(installed, history));
        }, clock);
        check((await late.CollectAsync(default)) is { ErrorCode: "UpdateEvidenceScopeExpired", Observations.Count: 0 },
            "Evidence that arrives at expiry never reaches the report.");
    }

    private static async Task CheckApprovalCaptureWindowAsync(Action<bool, string> check)
    {
        Guid scope = Guid.NewGuid(), eventId = Guid.NewGuid();
        var now = new DateTimeOffset(2026, 12, 10, 0, 0, 0, TimeSpan.Zero);
        var starts = now.AddMinutes(-1);
        var expires = now.AddMinutes(1);
        var clock = new UpdateFixtureClock(now);
        const UpdateEvidenceCoverage complete = UpdateEvidenceCoverage.ObservedComplete;
        var installed = new InstalledUpdateSample(scope, complete, [1u])
            { ObservedAt = starts.ToOffset(TimeSpan.FromHours(3.5)) };
        var history = new UpdateHistorySample(scope, complete,
            [new(eventId, 2u, UpdateHistoryOperation.Install, UpdateHistoryOutcome.Succeeded)]) { ObservedAt = now };
        int reads = 0;
        ScopedInstalledUpdateCollector Make(InstalledUpdateSample inventory, UpdateHistorySample outcomes,
            DateTimeOffset? approvedStart, bool reverse = false) => new(scope, expires, (_, _) =>
            {
                reads++;
                if (reverse)
                    clock.Now = now.AddTicks(-1);
                return ValueTask.FromResult(new SuppliedInstalledUpdateInputs(inventory, outcomes));
            }, clock, approvedStart);

        foreach (var invalidStart in new[] { now.AddTicks(1), expires, DateTimeOffset.MinValue })
        {
            check((await Make(installed, history, invalidStart).CollectAsync(default)) is
                { Status: RunStatus.Skipped, ErrorCode: "UpdateEvidenceScopeNotApproved", Observations.Count: 0 } &&
                reads == 0, "A future or invalid approval start prevents invoking the update provider.");
        }

        var valid = await Make(installed, history, starts).CollectAsync(default);
        check(valid.Status == RunStatus.Success &&
              valid.Observations.Any(o => o is { Field: "installedCoverage", Value: "ObservedComplete" } &&
                  o.ObservedAtUtc == starts && o.ObservedAtUtc.Offset == TimeSpan.Zero) &&
              valid.Observations.Any(o => o is { Field: "historyCoverage", Value: "ObservedComplete" } &&
                  o.ObservedAtUtc == now),
            "Sources captured at inclusive approval start and acceptance preserve their distinct UTC times.");

        var validNow = await Make(installed with { ObservedAt = now }, history, now).CollectAsync(default);
        check(validNow.Status == RunStatus.Success, "Approval may begin exactly when collection starts.");

        foreach (var (badTime, state, error) in new (DateTimeOffset?, string, string)[]
        {
            (starts.AddTicks(-1), "OutsideCaptureWindow", "UpdateEvidenceOutsideCaptureWindow"),
            (null, "InvalidEvidence", "UpdateEvidenceInvalid"),
            (now.AddTicks(1), "InvalidEvidence", "UpdateEvidenceInvalid"),
            (DateTimeOffset.MinValue, "InvalidEvidence", "UpdateEvidenceInvalid")
        })
        {
            var keptHistory = await Make(installed with { ObservedAt = badTime, KbIdentifiers = [9u] },
                history, starts).CollectAsync(default);
            var keptInventory = await Make(installed, history with { ObservedAt = badTime,
                Rows = [history.Rows[0] with { KbIdentifier = 9u }] }, starts).CollectAsync(default);
            check(keptHistory.Status == RunStatus.Partial && keptHistory.ErrorCode == error &&
                  keptHistory.Observations.Any(o => o.Field == "installedCoverage" && Equals(o.Value, state)) &&
                  keptHistory.Observations.Any(o => o is { Entity: "windowsUpdate.kb:2",
                      Field: "observedSuccessfulInstalls", Value: 1 }) &&
                  keptHistory.Observations.Any(o => o is { Entity: "windowsUpdate.kb:2",
                      Field: "presentInInstalledInventory", Value: null, ValueStatus: "Unresolved" }) &&
                  keptInventory.Status == RunStatus.Partial && keptInventory.ErrorCode == error &&
                  keptInventory.Observations.Any(o => o.Field == "historyCoverage" && Equals(o.Value, state)) &&
                  keptInventory.Observations.Any(o => o is { Entity: "windowsUpdate.kb:1",
                      Field: "presentInInstalledInventory", Value: true }) &&
                  keptInventory.Observations.Any(o => o is { Entity: "windowsUpdate.kb:1",
                      Field: "observedHistoryEvents", Value: null, ValueStatus: "Unresolved" }) &&
                  keptHistory.Observations.Concat(keptInventory.Observations).All(o => o.Entity != "windowsUpdate.kb:9"),
                "Each undated, future or pre-approval source fails independently without leaking KBs or false negatives.");
        }

        var bothStale = await Make(installed with { ObservedAt = starts.AddTicks(-1) },
            history with { ObservedAt = starts.AddTicks(-1) }, starts).CollectAsync(default);
        check(bothStale is { Status: RunStatus.Partial, ErrorCode: "UpdateEvidenceOutsideCaptureWindow" } &&
              bothStale.Observations.Select(o => o.Value)
                  .SequenceEqual(["OutsideCaptureWindow", "OutsideCaptureWindow"]),
            "Two stale sources produce coverage observations only.");

        var collector = Make(installed, history with { ObservedAt = starts.AddTicks(-1) }, starts);
        var scan = await new Scanner(new CollectorRegistry([collector]), clock)
            .ScanAsync("fixture-machine", "custom", [collector.Descriptor], default);
        var directory = Directory.CreateTempSubdirectory("emi-scoped-update-capture-window-");
        try
        {
            ReportWriter.Write(scan, directory);
            var snapshot = ReportValidator.LoadSnapshot(directory);
            var rows = snapshot.Report?.Runs.Single().Result.Observations;
            string html = File.ReadAllText(Path.Combine(directory.FullName, "index.html"));
            string json = File.ReadAllText(Path.Combine(directory.FullName, "summary.json"));
            check(snapshot is { Validation.Valid: true, Classification: DataClassification.Restricted } &&
                  rows?.Any(o => o.Field == "historyCoverage" && o.Value?.ToString() == "OutsideCaptureWindow") == true &&
                  rows.Any(o => o is { Entity: "windowsUpdate.kb:1", Field: "presentInInstalledInventory" } &&
                      o.ObservedAtUtc == starts) &&
                  html.Contains("OutsideCaptureWindow", StringComparison.Ordinal) &&
                  json.Contains("OutsideCaptureWindow", StringComparison.Ordinal) &&
                  new[] { scope, eventId }.All(id =>
                      !html.Contains(id.ToString(), StringComparison.OrdinalIgnoreCase) &&
                      !json.Contains(id.ToString(), StringComparison.OrdinalIgnoreCase)),
                "The scanner's validated HTML and JSON preserve eligible inventory and only rejected-history coverage.");
        }
        finally { directory.Delete(recursive: true); }

        var reversed = Make(installed, history, starts, reverse: true);
        check((await reversed.CollectAsync(default)) is
            { Status: RunStatus.Partial, ErrorCode: "UpdateEvidenceClockReversed", Observations.Count: 0 },
            "A reversed sampling clock rejects both inputs even if completion remains inside the approval window.");
    }

    private static async Task CheckIndependentProvidersAsync(Action<bool, string> check)
    {
        var scope = Guid.NewGuid();
        var now = new DateTimeOffset(2026, 12, 10, 10, 0, 0, TimeSpan.Zero);
        var clock = new UpdateFixtureClock(now);
        var expires = now.AddMinutes(2);
        var inventory = new InstalledUpdateSample(scope, UpdateEvidenceCoverage.ObservedComplete, [1u]) { ObservedAt = now };
        var history = new UpdateHistorySample(scope, UpdateEvidenceCoverage.ObservedComplete,
            [new(Guid.NewGuid(), 2, UpdateHistoryOperation.Install, UpdateHistoryOutcome.Succeeded)]) { ObservedAt = now };
        var calls = new List<string>();
        var provider = ScopedInstalledUpdateCollector.FromIndependentSources(scope, expires, (id, _) =>
        {
            if (id != scope) throw new InvalidOperationException("Unexpected inventory scope.");
            calls.Add("inventory");
            return ValueTask.FromResult<InstalledUpdateSample?>(inventory);
        }, (id, _) =>
        {
            if (id != scope) throw new InvalidOperationException("Unexpected history scope.");
            calls.Add("history");
            throw new UnauthorizedAccessException("INTERNAL_PROVIDER_DETAIL");
        }, clock, now);
        var scan = await new Scanner(new CollectorRegistry([provider]), clock)
            .ScanAsync("fixture", "custom", [provider.Descriptor], default);
        var keptInventory = scan.Runs.Single().Result;
        check(calls.SequenceEqual(["inventory", "history"]) && keptInventory.Status == RunStatus.Partial &&
            keptInventory.Observations.Any(o => o is { Field: "historyCoverage", Value: "AccessDenied" }) &&
            keptInventory.Observations.Any(o => o is { Field: "presentInInstalledInventory", Value: true }) &&
            keptInventory.Observations.Any(o => o is { Field: "observedHistoryEvents", Value: null, ValueStatus: "NotAccessible" }) &&
            !JsonSerializer.Serialize(scan).Contains("INTERNAL_PROVIDER_DETAIL", StringComparison.Ordinal),
            "An independently denied history provider cannot erase inventory or disclose diagnostic details.");

        foreach (var (failure, state, error) in new (Exception, string, string)[]
        {
            (new IOException("internal failure"), "ProviderUnavailable", "UpdateEvidenceSourceUnavailable"),
            (new NotSupportedException("internal failure"), "ProviderUnsupported", "UpdateEvidenceSourceUnsupported")
        })
        {
            var keptHistory = await ScopedInstalledUpdateCollector.FromIndependentSources(scope, expires,
                (_, _) => ValueTask.FromException<InstalledUpdateSample?>(failure),
                (_, _) => ValueTask.FromResult<UpdateHistorySample?>(history), clock, now).CollectAsync(default);
            check(keptHistory.Status == RunStatus.Partial && keptHistory.ErrorCode == error &&
                keptHistory.Observations.Any(o => o.Field == "installedCoverage" && Equals(o.Value, state)) &&
                keptHistory.Observations.Any(o => o is { Field: "observedSuccessfulInstalls", Value: 1 }) &&
                keptHistory.Observations.Any(o => o is { Field: "presentInInstalledInventory", Value: null }),
                "An unavailable or unsupported inventory provider cannot turn historical success into installed state.");
        }

        int historyCalls = 0;
        ValueTask<UpdateHistorySample?> CountHistory(Guid _, CancellationToken token)
        {
            token.ThrowIfCancellationRequested();
            historyCalls++;
            return ValueTask.FromResult<UpdateHistorySample?>(history);
        }
        foreach (var (end, error) in new[]
        {
            (expires, "UpdateEvidenceScopeExpired"), (now.AddTicks(-1), "UpdateEvidenceClockReversed")
        })
        {
            clock.Now = now;
            var result = await ScopedInstalledUpdateCollector.FromIndependentSources(scope, expires, (_, _) =>
            {
                clock.Now = end;
                return ValueTask.FromResult<InstalledUpdateSample?>(inventory);
            }, CountHistory, clock).CollectAsync(default);
            check(result.ErrorCode == error && historyCalls == 0,
                "Expired authorization and a reversed clock do not invoke the second source.");
        }
        clock.Now = now;
        using var cancel = new CancellationTokenSource();
        var canceled = ScopedInstalledUpdateCollector.FromIndependentSources(scope, expires, (_, _) =>
        {
            cancel.Cancel();
            return ValueTask.FromResult<InstalledUpdateSample?>(inventory);
        }, CountHistory, clock);
        try
        {
            await canceled.CollectAsync(cancel.Token);
            check(false, "Cancellation should propagate.");
        }
        catch (OperationCanceledException)
        {
            check(historyCalls == 0, "Cancellation propagates instead of reading the second source.");
        }
    }

    private sealed class UpdateFixtureClock(DateTimeOffset now) : TimeProvider
    {
        public DateTimeOffset Now { get; set; } = now;
        public override DateTimeOffset GetUtcNow() => Now;
    }

    private static void CheckApprovedSourceOutcomes(Action<bool, string> check)
    {
        Guid scope = Guid.NewGuid(), foreign = Guid.NewGuid(), first = Guid.NewGuid(), second = Guid.NewGuid();
        var now = new DateTimeOffset(2026, 12, 10, 0, 0, 0, TimeSpan.FromHours(3.5));
        var success = new WindowsUpdateOutcomeClaim(first, now.AddMinutes(-4), UpdateHistoryOperation.Install, UpdateHistoryOutcome.Succeeded);
        var failure = new WindowsUpdateOutcomeClaim(second, now.AddMinutes(-1), UpdateHistoryOperation.Install, UpdateHistoryOutcome.Failed);
        var policy = new WindowsUpdatePolicyClaim(scope, now.AddMinutes(-2), UpdateEvidenceCoverage.ObservedComplete,
            WindowsUpdateSourceKind.ManagedIntranet);
        var history = new WindowsUpdateOutcomeWindow(scope, now.AddHours(-2), now, UpdateEvidenceCoverage.ObservedComplete,
            [success, failure, success]);
        Collection Project(WindowsUpdatePolicyClaim? declaration, WindowsUpdateOutcomeWindow? outcomes) =>
            ApprovedWindowsUpdateSourceReport.Project(scope, declaration, outcomes, now);
        Observation Get(Collection report, string field) => report.Observations.Single(row => row.Field == field);

        var valid = Project(policy, history);
        check(valid.Status == RunStatus.Success &&
            Get(valid, "declaredUpdateSource") is { Value: "ManagedIntranet", EvidenceType: "Configured" } &&
            Get(valid, "declaredUpdateSource").ObservedAtUtc == policy.ObservedAt.ToUniversalTime() &&
            Get(valid, "latestObservedOutcome") is { Value: "Failed", EvidenceType: "Observed" } &&
            Get(valid, "observedEventCount").Value is 2 &&
            Get(valid, "latestObservedSuccessUtc").Value is string successAt && successAt.EndsWith("+00:00", StringComparison.Ordinal) &&
            Get(valid, "latestObservedFailureUtc").Value is string failureAt && failureAt != successAt,
            "Approved separate Windows Update policy and bounded old success/recent failure preserve source and UTC metadata.");
        var tied = Project(policy, history with { Events = [success with { ObservedAt = failure.ObservedAt }, failure] });
        var deniedPolicy = Project(policy with { Coverage = UpdateEvidenceCoverage.AccessDenied, DeclaredSource = null }, history);
        var empty = Project(policy, history with { Events = [] });
        check(tied.Status == RunStatus.Partial && Get(tied, "latestObservedOutcome").Value is "Ambiguous" &&
            Get(tied, "latestObservedSuccessUtc").Value is string && Get(tied, "latestObservedFailureUtc").Value is string &&
            Get(deniedPolicy, "declaredUpdateSource").Value is null && Get(deniedPolicy, "latestObservedOutcome").Value is "Failed" &&
            Get(empty, "observedEventCount").Value is 0 && Get(empty, "latestObservedOutcome").Value is null,
            "Equal-time ambiguity, denied policy and completely observed empty histories neither merge nor invent results.");
        var foreignHistory = Project(policy, history with { Scope = foreign });
        var invalid = Project(policy, history with { Events = [success, success with { Outcome = UpdateHistoryOutcome.Failed }] });
        var bounded = Project(policy, history with { Events = new WindowsUpdateOutcomeClaim[1025] });
        check(Get(foreignHistory, "outcomeCoverage").Value is "ScopeMismatch" &&
            Get(foreignHistory, "observedEventCount").Value is null &&
            Get(invalid, "outcomeCoverage").Value is "InvalidEvidence" &&
            Get(bounded, "outcomeCoverage").Value is "LimitExceeded",
            "Foreign, contradictory and oversized outcome samples cannot inherit policy or supply update dates.");

        var directory = Directory.CreateTempSubdirectory("emi-approved-update-source-");
        try
        {
            var scan = new ScanReport("0.1.0", "0.1.0", Guid.NewGuid(), "fixture", "custom", now, now, valid.Status,
                [new(Guid.NewGuid(), new("23", "Windows Update"), now, now, 0, valid)]);
            ReportWriter.Write(scan, directory);
            var validator = ReportValidator.LoadSnapshot(directory);
            string html = File.ReadAllText(Path.Combine(directory.FullName, "index.html"));
            string json = JsonSerializer.Serialize(validator.Report, ReportWriter.Json);
            check(validator is { Validation.Valid: true, Classification: DataClassification.Restricted } &&
                html.Contains("latestObservedFailureUtc", StringComparison.Ordinal) &&
                html.Contains("No update was run", StringComparison.Ordinal) &&
                new[] { scope, first, second }.All(identifier => !html.Contains(identifier.ToString("N"), StringComparison.Ordinal) &&
                    !json.Contains(identifier.ToString("N"), StringComparison.Ordinal)),
                "Standard reports carry aggregate policy and outcome fields but not scope, event IDs, or live update claims.");
        }
        finally { directory.Delete(recursive: true); }
    }
}
