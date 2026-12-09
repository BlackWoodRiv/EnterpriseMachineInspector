using System.Text.Json;
using EMI.Application.Analysis;
using EMI.Reporting;
using EMI.Domain;
using EMI.Infrastructure.Windows;
using EMI.Infrastructure.Windows.Collectors;

internal static class WindowsStartupTests
{
    internal static async Task RunAsync(Action<bool, string> check)
    {
        var collector = new WindowsStartupCollector(() => true, source =>
        {
            if (source.Path.EndsWith(@"\RunOnce", StringComparison.Ordinal))
                return source.IsCurrentUser ? [] : null;
            if (source.IsCurrentUser)
                return ["Fixture", ""];
            if (source.Use64BitView)
                return ["Fixture"];
            throw new UnauthorizedAccessException();
        }, true);

        var result = await collector.CollectAsync(default);
        var names = result.Observations.Where(item => item.Field == "registrationName").ToArray();
        check(result.Status == RunStatus.Partial && names.Length == 2 &&
            names.All(item => item.Value is "Fixture" && item.Classification == DataClassification.Restricted) &&
            names.Select(item => item.Source).Distinct().Count() == 2,
            "Named startup registrations retain separate user and machine sources without command data");
        var counts = result.Observations.Where(item => item.Field == "registrationCount").ToArray();
        check(counts.Any(item => item is { Value: null, ValueStatus: "NotAccessible" }) &&
            counts.Any(item => item is { Value: null, ValueStatus: "Missing" }) &&
            counts.Any(item => item is { Value: 0, ValueStatus: "Present" }),
            "Inaccessible, missing and empty sources remain distinct");

        Observation ViewCount(string scope, string field) => result.Observations.Single(item =>
            item.Entity == "startup:" + scope + "Coverage" && item.Field == field);
        check(ViewCount("machine", "populatedViews").Value is 1 &&
            ViewCount("machine", "deniedViews").Value is 1 &&
            ViewCount("machine", "missingViews").Value is 2 &&
            ViewCount("machine", "emptyViews").Value is 0 &&
            ViewCount("currentUser", "emptyViews") is { Value: 1, Classification: DataClassification.Restricted } &&
            ViewCount("currentUser", "populatedViews").Value is 1 &&
            ViewCount("currentUser", "deniedViews").Value is 0,
            "Named startup registration coverage distinguishes empty, absent and denied machine and user views");

        var many = new WindowsStartupCollector(() => true, source => source.IsCurrentUser ? null
            : Enumerable.Range(0, WindowsStartupCollector.MaximumNamesPerKey + 1)
                .Select(index => $"Fixture-{index}").ToArray(), false);
        var capped = await many.CollectAsync(default);
        check(capped.ErrorCode == "StartupInventoryLimit" &&
            capped.Observations.Count(item => item.Field == "registrationName") ==
                WindowsStartupCollector.MaximumNamesPerKey * 2,
            "The per-key startup registration limit is enforced");

        check(capped.Observations.Single(item =>
                item.Entity == "startup:machineCoverage" && item.Field == "truncatedViews").Value is 2 &&
            capped.Observations.Single(item =>
                item.Entity == "startup:currentUserCoverage" && item.Field == "missingViews").Value is 2,
            "Truncated startup views cannot also count as populated; independent missing views remain visible");

        var unsupported = new WindowsStartupCollector(() => false, _ => throw new InvalidOperationException(), true);
        check((await unsupported.CollectAsync(default)).Status == RunStatus.NotSupported &&
            WindowsInventory.CreateCollectors().Single(module => module.Descriptor.Id == "21") is WindowsStartupCollector,
            "Module 21 is independently registered and platform-guarded");

        await CheckApprovedLinks(check);
    }

    private static async Task CheckApprovedLinks(Action<bool, string> check)
    {
        const string startupName = "EMI_SYNTH_START_ITEM";
        const string serviceName = "EMI_SYNTH_SVC";
        const string taskName = @"\EMI_SYNTH_TASK";
        const string appName = "EMI_SYNTH_APPLICATION";
        var now = DateTimeOffset.UtcNow;
        var startupEvidence = await new WindowsStartupCollector(() => true,
            source => !source.IsCurrentUser && source.Path.EndsWith(@"\Run", StringComparison.Ordinal)
                ? [startupName] : null, false).CollectAsync(default);
        var entry = startupEvidence.Observations.Single(row => row.Field == "registrationName");
        var serviceEvidence = await new WindowsServiceCollector(() => true, _ =>
            new([new(serviceName, serviceName, 1, 0)], now, false)).CollectAsync(default);
        var taskEvidence = await new WindowsScheduledTaskCollector(() => true, _ =>
            [new(@"\", [new(taskName, false, 1)], "Present")]).CollectAsync(default);
        var applicationEvidence = StaticApplicationMetadataReport.Project(new(appName, "1.0", null, null),
            ReadOnlyMemory<byte>.Empty, [], now);

        var scope = Guid.NewGuid();
        var reference = new ApprovedStartupReference(scope, Guid.NewGuid(), Guid.NewGuid(), entry.Entity,
            Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(), startupEvidence);
        StartupProducerReference[] candidates =
        [
            new(scope, StartupTargetFamily.Application, reference.ApplicationKey!.Value, Guid.NewGuid(), Guid.NewGuid(),
                "application.staticMetadata", applicationEvidence),
            new(scope, StartupTargetFamily.Service, reference.ServiceKey!.Value, Guid.NewGuid(), Guid.NewGuid(),
                serviceName, serviceEvidence),
            new(scope, StartupTargetFamily.ScheduledTask, reference.TaskKey!.Value, Guid.NewGuid(), Guid.NewGuid(),
                "task:" + taskName, taskEvidence)
        ];
        Collection Project(ApprovedStartupReference input, params StartupProducerReference[] source) =>
            ApprovedStartupProducerLink.Project(scope, input, source, now.AddMinutes(-1), now.AddMinutes(1));

        var linked = Project(reference, candidates);
        check(linked.Status == RunStatus.Success &&
            linked.Observations.Count(row => row.Field == "relationshipState" && row.Value is "MatchedDeclaration") == 3 &&
            linked.Observations.Any(row => row.Field == "targetReference" &&
                Equals(row.Value, candidates[2].Target.ToString("N"))),
            "Mocked normalized startup, static app, service and disabled task producers support exact declared joins.");
        var foreign = candidates[0] with { Scope = Guid.NewGuid() };
        var conflict = candidates[1] with { Target = Guid.NewGuid(), Evidence = Guid.NewGuid() };
        var unresolved = Project(reference with { TaskKey = null }, foreign, candidates[1], conflict);
        check(unresolved.Status == RunStatus.Partial &&
            unresolved.Observations.Where(row => row.Field == "relationshipState").Select(row => row.Value)
                .SequenceEqual(new object[] { "Unresolved", "Ambiguous", "MissingReference" }),
            "Foreign evidence, conflicting identities and absent references remain distinct.");
        check(Project(reference with { EntryEntity = "unapproved-entry" }, candidates).ErrorCode == "StartupEntryNotObserved" &&
            Project(reference with { Scope = Guid.NewGuid() }, candidates).ErrorCode == "StartupLinkScopeNotApproved",
            "A different entry or scope cannot acquire a link.");
        var directory = Directory.CreateTempSubdirectory("emi-startup-evidence-links-");
        try
        {
            var scan = new ScanReport("0.1.0", "0.1.0", Guid.NewGuid(), "fixture", "custom", now, now, linked.Status,
                [new(Guid.NewGuid(), new("21", "Startup"), now, now, 0, linked)]);
            ReportWriter.Write(scan, directory);
            var report = ReportValidator.LoadSnapshot(directory);
            string html = File.ReadAllText(Path.Combine(directory.FullName, "index.html"));
            string json = JsonSerializer.Serialize(report.Report, ReportWriter.Json);
            check(report is { Validation.Valid: true, Classification: DataClassification.Restricted } &&
                html.Contains("MatchedDeclaration", StringComparison.Ordinal) &&
                html.Contains("are not execution", StringComparison.Ordinal) &&
                new[] { startupName, serviceName, appName, "EMI_SYNTH_TASK", scope.ToString("N") }.All(marker =>
                    !html.Contains(marker, StringComparison.Ordinal) && !json.Contains(marker, StringComparison.Ordinal)),
                "Standard bundles keep opaque identifiers without forwarding startup names, service names, task paths or app labels.");
        }
        finally { directory.Delete(recursive: true); }

    }
}
