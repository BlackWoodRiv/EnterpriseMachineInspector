using System.Security.Cryptography;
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
        CheckApprovedArtifactMetadata(check);
    }

    private static void CheckApprovedArtifactMetadata(Action<bool, string> check)
    {
        // Own test assembly is a static byte fixture; the projector never loads a supplied artifact.
        byte[] image = File.ReadAllBytes(typeof(WindowsStartupTests).Assembly.Location);
        var scope = Guid.NewGuid();
        var artifact = Guid.NewGuid();
        var now = DateTimeOffset.UtcNow.ToOffset(TimeSpan.FromHours(3.5));
        var input = new StartupArtifactDeclaration(scope, artifact, now, "2.4.0", "2.5-preview");
        byte[] digest = SHA256.HashData(image);
        var receipt = new StartupSignerReceipt(scope, artifact, digest, StartupSignerEvidence.SignerObserved,
            now.AddMinutes(-1));
        Collection Project(StartupSignerReceipt? signer) =>
            ApprovedStartupArtifactMetadata.Project(scope, artifact, input, image, signer);
        Observation Find(Collection report, string field) => report.Observations.Single(row => row.Field == field);

        var matched = Project(receipt);
        check(matched.Status == RunStatus.Success &&
            Find(matched, "reportedSignerEvidence") is { Value: "SignerObserved", EvidenceType: "Configured" } &&
            Find(matched, "reportedSignerEvidence").ObservedAtUtc == receipt.ObservedAt.ToUniversalTime() &&
            matched.Observations.All(row => row.ObservedAtUtc.Offset == TimeSpan.Zero),
            "Approved artifact signer evidence matches the exact supplied bytes and retains UTC provenance.");
        check(Find(matched, "assemblyVersion") is { Value: string version, EvidenceType: "Observed" } &&
            Version.TryParse(version, out _) &&
            Find(matched, "declaredFileVersion") is { Value: "2.4.0", EvidenceType: "Configured" } &&
            Find(matched, "declaredProductVersion").Value is "2.5-preview",
            "Source-provenanced observed assembly version does not replace independent declared versions.");
        var wrongDigest = digest.ToArray();
        wrongDigest[0] ^= 1;
        StartupSignerReceipt[] mismatches =
        [
            receipt with { Scope = Guid.NewGuid() }, receipt with { Artifact = Guid.NewGuid() },
            receipt with { Sha256 = wrongDigest }, receipt with { Sha256 = digest.AsMemory(0, 31) },
            receipt with { Finding = (StartupSignerEvidence)100 }, receipt with { ObservedAt = now.AddTicks(1) }
        ];
        check(mismatches.Select(Project).All(report => report.Status == RunStatus.Partial &&
            Find(report, "reportedSignerEvidence") is { Value: null, ValueStatus: "Unresolved" } &&
            Find(report, "assemblyVersion").Value is string),
            "Receipt mismatch fails closed without suppressing independent static version evidence.");
        check(Find(Project(null), "reportedSignerEvidence") is { Value: null, ValueStatus: "NotCollected" } &&
            Find(Project(receipt with { Finding = StartupSignerEvidence.NoSignerObserved }), "reportedSignerEvidence")
                is { Value: "NoSignerObserved", ValueStatus: "Present" },
            "An absent receipt is not evidence that no signer was observed.");
        var denied = ApprovedStartupArtifactMetadata.Project(Guid.Empty, artifact, input, image, receipt);
        var oversized = ApprovedStartupArtifactMetadata.Project(scope, artifact, input,
            new byte[PeAssemblyMetadata.MaxImageBytes + 1], receipt);
        var invalid = ApprovedStartupArtifactMetadata.Project(scope, artifact,
            input with { FileVersion = @"C:\EMI_ARTIFACT_CANARY" }, new byte[] { 1, 2, 3 }, receipt);
        check(denied is { ErrorCode: "StartupArtifactNotApproved", Observations.Count: 0 } &&
            Find(oversized, "imageMetadataCoverage").Value is "SizeLimitExceeded" &&
            Find(oversized, "reportedSignerEvidence").Value is null &&
            Find(invalid, "imageMetadataCoverage").Value is "UnsupportedFormat" &&
            Find(invalid, "declaredFileVersion").Value is null,
            "Unapproved or excessive evidence cannot be parsed; malformed version text is never emitted.");

        var directory = Directory.CreateTempSubdirectory("emi-startup-artifact-");
        try
        {
            var scan = new ScanReport("0.1.0", "0.1.0", Guid.NewGuid(), "fixture", "custom", now, now, matched.Status,
                [new(Guid.NewGuid(), new("21", "Startup"), now, now, 0, matched)]);
            ReportWriter.Write(scan, directory);
            var report = ReportValidator.LoadSnapshot(directory);
            string html = File.ReadAllText(Path.Combine(directory.FullName, "index.html"));
            string json = JsonSerializer.Serialize(report.Report, ReportWriter.Json);
            check(report is { Validation.Valid: true, Classification: DataClassification.Restricted } &&
                html.Contains("SignerObserved", StringComparison.Ordinal) &&
                html.Contains("does not verify signature validity or trust", StringComparison.Ordinal) &&
                new[] { Convert.ToHexString(digest), Convert.ToBase64String(digest), scope.ToString("N"),
                    artifact.ToString("N") }.All(marker => !html.Contains(marker, StringComparison.OrdinalIgnoreCase) &&
                        !json.Contains(marker, StringComparison.OrdinalIgnoreCase)),
                "Standard bundles show provenance and limitations without receipt digests or approval identifiers.");
        }
        finally { directory.Delete(recursive: true); }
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
