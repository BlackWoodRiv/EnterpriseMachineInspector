using System.Text.Json;
using EMI.Application.Analysis;
using EMI.Domain;
using EMI.Application;
using EMI.Infrastructure.Windows.Collectors;
using EMI.Infrastructure.Windows.Security;

internal static class LogSourceManifestTests
{
    internal static void Run(Action<bool, string> check)
    {
        var scope = Guid.NewGuid();
        var now = new DateTimeOffset(2026, 12, 12, 0, 0, 0, TimeSpan.Zero);
        var sources = Enumerable.Range(0, 3).Select(i => new LogSourceApproval(scope, Guid.NewGuid(),
            (ApplicationLogSourceKind)i, now.AddMinutes(-1), now.AddMinutes(1))).ToArray();
        var rows = sources.Select(a => new LogSourceDeclaration(scope, a.Source, a.Kind,
            ApplicationLogSourceState.Declared, now)).ToArray();
        LogSourceManifestCounts Project(LogSourceApproval[] grants, LogSourceDeclaration[] claims) =>
            ApplicationLogSourceManifest.Summarize(scope, now, grants, claims);
        check(Project(sources, [.. rows, rows[0]]) is { Configured: 1, Framework: 1, Rolled: 1,
            Ambiguous: 0, Rejected: 0 }, "Log source categories are independent and duplicates do not inflate counts");
        check(Project(sources, [rows[0], rows[1] with { State = ApplicationLogSourceState.AccessDenied }])
            is { Configured: 1, Denied: 1, Unobserved: 1, Rolled: 0 }, "Denied and absent sources are not discovered");
        check(Project(sources, [rows[0], rows[0] with { State = ApplicationLogSourceState.Unsupported }, rows[2]])
            is { Ambiguous: 1, Configured: 0, Rolled: 1, Unobserved: 1 }, "Contradictory claims retain independent siblings");
        check(Project(sources, [rows[0] with { Scope = Guid.NewGuid() }, rows[1] with
            { CapturedAt = now.AddMinutes(1) }, rows[2] with { Kind = ApplicationLogSourceKind.Configured }])
            is { Rejected: 3, Unobserved: 3 }, "Foreign, future and wrong-category claims are rejected");
        check(Project([sources[0] with { ExpiresAt = now }], [rows[0]]).InvalidScope &&
            Project([sources[0], sources[0]], [rows[0]]).InvalidScope,
            "Expired or duplicated source approval fails closed");
        check(Project(sources, Enumerable.Repeat(rows[0], ApplicationLogSourceManifest.MaximumDeclarations + 1).ToArray())
            .LimitExceeded, "Oversized claims yield no partial discovery totals");
        var json = JsonSerializer.Serialize(Project(sources, rows));
        check(sources.All(a => !json.Contains(a.Source.ToString(), StringComparison.OrdinalIgnoreCase)),
            "Only aggregate source counts leave the manifest");
        CheckCollector(check, scope, now, sources, rows).GetAwaiter().GetResult();
        CheckExactMetadata(check, sources[0], now).GetAwaiter().GetResult();
        CheckDirectory(check, scope, now).GetAwaiter().GetResult();
        CheckConfiguration(check);
        CheckConfigurationComparison(check, sources[0], now).GetAwaiter().GetResult();
    }

    private static async Task CheckCollector(Action<bool, string> check, Guid scope, DateTimeOffset now,
        LogSourceApproval[] sources, LogSourceDeclaration[] rows)
    {
        var clock = new ManifestClock(now);
        int calls = 0;
        ValueTask<LogSourceDeclaration?> Read(LogSourceApproval approval, CancellationToken token)
        {
            token.ThrowIfCancellationRequested();
            calls++;
            return ValueTask.FromResult<LogSourceDeclaration?>(rows.Single(row => row.Source == approval.Source));
        }

        var collector = new ScopedApplicationLogSourceCollector(scope, sources, Read, clock);
        var result = await collector.CollectAsync(default);
        check(result.Status == RunStatus.Success && calls == 3 &&
            result.Observations.Any(r => r is { Field: "rolledSourceCount", Value: 1 }),
            "The standard collector projects only exact approved sources");
        var denied = await new ScopedApplicationLogSourceCollector(scope, sources,
            (approval, token) => approval.Kind == ApplicationLogSourceKind.Framework
                ? throw new UnauthorizedAccessException() : Read(approval, token), clock).CollectAsync(default);
        check(denied.Status == RunStatus.Partial &&
            denied.Observations.Any(r => r is { Field: "deniedSourceCount", Value: 1 }) &&
            denied.Observations.Any(r => r is { Field: "configuredSourceCount", Value: 1 }),
            "A denied source retains independent declared evidence");
        var unavailable = await new ScopedApplicationLogSourceCollector(scope, sources, (approval, _) =>
            approval.Kind switch
            {
                ApplicationLogSourceKind.Configured => throw new IOException("Synthetic failure"),
                ApplicationLogSourceKind.Framework => ValueTask.FromResult<LogSourceDeclaration?>(null),
                _ => ValueTask.FromResult<LogSourceDeclaration?>(rows.Single(row => row.Source == approval.Source))
            }, clock).CollectAsync(default);
        check(unavailable.Status == RunStatus.Partial &&
            unavailable.Observations.Any(r => r is { Field: "metadataUnavailableSourceCount", Value: 1 }) &&
            unavailable.Observations.Any(r => r is { Field: "unobservedSourceCount", Value: 1 }) &&
            unavailable.Observations.Any(r => r is { Field: "rolledSourceCount", Value: 1 }),
            "An unsuccessful metadata probe is distinct from an absent declaration and preserves sibling evidence.");
        int before = calls;
        var invalid = await new ScopedApplicationLogSourceCollector(scope, [sources[0], sources[0]],
            Read, clock).CollectAsync(default);
        check(invalid.Status == RunStatus.Skipped && calls == before, "Duplicate approvals invoke no provider");
        var foreign = await new ScopedApplicationLogSourceCollector(scope, [sources[0]],
            (_, _) => ValueTask.FromResult<LogSourceDeclaration?>(rows[1]), clock).CollectAsync(default);
        check(foreign.Status == RunStatus.Partial &&
            foreign.Observations.Any(r => r is { Field: "rejectedDeclarationCount", Value: 1 }),
            "Foreign source declarations are rejected");
        int freshCalls = 0;
        var freshness = await new ScopedApplicationLogSourceCollector(scope, sources, (approval, _) =>
        {
            freshCalls++;
            check(approval.GrantedAt == now.AddMinutes(-1), "Provider still receives the frozen grant.");
            var row = rows.Single(item => item.Source == approval.Source);
            var captured = approval.Kind switch
            {
                ApplicationLogSourceKind.Configured => now.AddSeconds(-1),
                ApplicationLogSourceKind.Framework => now.AddSeconds(1),
                _ => now
            };
            return ValueTask.FromResult<LogSourceDeclaration?>(row with { CapturedAt = captured });
        }, clock).CollectAsync(default);
        check(freshCalls == 3 && freshness.Status == RunStatus.Partial &&
            freshness.Observations.Any(r => r is { Field: "rejectedDeclarationCount", Value: 2 }) &&
            freshness.Observations.Any(r => r is { Field: "unobservedSourceCount", Value: 2 }) &&
            freshness.Observations.Any(r => r is { Field: "configuredSourceCount", Value: 0 }) &&
            freshness.Observations.Any(r => r is { Field: "rolledSourceCount", Value: 1 }),
            "Stale and future captures cannot corroborate a probe; an independent fresh capture survives.");
        var expiry = await new ScopedApplicationLogSourceCollector(scope, sources, (approval, token) =>
        {
            clock.Utc = now.AddMinutes(1);
            return Read(approval, token);
        }, clock).CollectAsync(default);
        check(expiry.Status == RunStatus.Partial && calls == before + 1 &&
            expiry.Observations.Any(r => r is { Field: "expiredSourceCount", Value: 3 }) &&
            expiry.Observations.Any(r => r is { Field: "expiredDuringProbeSourceCount", Value: 1 }) &&
            expiry.Observations.Any(r => r is { Field: "expiredBeforeProbeSourceCount", Value: 2 }) &&
            expiry.Observations.Any(r => r is { Field: "clockRejectedSourceCount", Value: 0 }),
            "Expiry after a provider call discards the result and prevents further calls");
        clock.Utc = now;
        int rollbackCalls = 0;
        var rollback = await new ScopedApplicationLogSourceCollector(scope, sources, (approval, _) =>
        {
            if (++rollbackCalls == 2) clock.Utc = now.AddTicks(-1);
            return ValueTask.FromResult<LogSourceDeclaration?>(rows.Single(item => item.Source == approval.Source));
        }, clock).CollectAsync(default);
        check(rollback.Status == RunStatus.Partial && rollbackCalls == 2 &&
            rollback.Observations.Any(r => r is { Field: "clockRejectedSourceCount", Value: 2 }) &&
            rollback.Observations.Any(r => r is { Field: "expiredSourceCount", Value: 0 }) &&
            rollback.Observations.Any(r => r is { Field: "configuredSourceCount", Value: 1 }) &&
            rollback.Observations.Any(r => r is { Field: "frameworkSourceCount", Value: 0 }),
            "The rollback rejects the in-flight and remaining probes without labeling them expired or discarding earlier evidence.");
        var json = JsonSerializer.Serialize(result);
        check(sources.All(a => !json.Contains(a.Source.ToString(), StringComparison.OrdinalIgnoreCase)),
            "Standard observations contain no opaque source identities");
    }

    private static async Task CheckConfigurationComparison(Action<bool, string> check, LogSourceApproval approval,
        DateTimeOffset now)
    {
        var clock = new ManifestClock(now);
        const string archive = "archiveLiteralMetadataComparison";
        const string active = "fileSinkLiteralMetadataComparison";
        var exact = new LogConfigurationEvidence("Evaluated", 0, 1, 0, 0, 1, 1)
            { NLogArchiveExactMatches = 1 };
        async Task<Collection> Report(ApplicationLogSourceState state, LogConfigurationEvidence configuration)
        {
            var collector = new ScopedApplicationLogSourceCollector(approval.Scope, [approval],
                (_, _) => ValueTask.FromResult<LogSourceDeclaration?>(
                    new(approval.Scope, approval.Source, approval.Kind, state, now)), clock);
            return await ScopedLogSourceScan.WithConfiguration(collector, configuration, clock).CollectAsync(default);
        }

        var observed = await Report(ApplicationLogSourceState.Declared, exact);
        check(observed.Observations.Any(x => x is { Field: archive, Value: "LiteralMatchMetadataObserved" }) &&
            observed.Observations.Any(x => x is { Field: active, Value: "NoExactLiteralMatch" }),
            "An archived literal can match observed metadata without converting an active relative hint into a match");
        var denied = await Report(ApplicationLogSourceState.AccessDenied, exact with { ExactPathMatches = 1 });
        check(denied.Observations.Any(x => x is { Field: active, Value: "LiteralMatchMetadataNotObserved" }) &&
            denied.Observations.Any(x => x is { Field: "deniedSourceCount", Value: 1 }),
            "A literal match never hides denied metadata or claims that a file was observed");
        var unknown = await Report(ApplicationLogSourceState.Declared, exact with { Coverage = "InvalidEvidence" });
        check(unknown.Observations.Any(x => x is { Field: archive, Value: "ConfigurationNotEvaluated" }) &&
            unknown.Observations.Any(x => x is { Field: "configuredSourceCount", Value: 1 }),
            "Invalid configuration does not hide separately observed file metadata");
        var unknownFramework = await Report(ApplicationLogSourceState.Declared, exact with { Coverage = "NoRecognizedFramework" });
        check(unknownFramework.Status == RunStatus.Partial &&
            unknownFramework.Observations.Any(o => o is { Field: "configurationCoverage", Value: "NoRecognizedFramework" }) &&
            unknownFramework.Observations.Any(o => o is { Field: active, Value: "ConfigurationNotEvaluated" }) &&
            !unknownFramework.Observations.Any(o => o.Field == "exactApprovedPathMatchCount"),
            "Unsupported configuration evidence never reports a false zero for exact matches.");
    }

    private static async Task CheckExactMetadata(Action<bool, string> check, LogSourceApproval source, DateTimeOffset now)
    {
        const string root = @"C:\EMI-fixture";
        const string leaf = "synthetic.log";
        var clock = new ManifestClock(now);
        var request = WindowsLogSourceMetadataProvider.CreateRequest(source.Scope, root, leaf);
        var grant = new OperationApproval(Guid.NewGuid(), request.Scope, request.Budget, source.GrantedAt, source.ExpiresAt);
        var authorizer = new ScanOperationConsent(source.Scope, [grant], clock);
        int calls = 0;
        var provider = new WindowsLogSourceMetadataProvider(source, root, leaf, authorizer, clock,
            (path, token) =>
            {
                token.ThrowIfCancellationRequested();
                calls++;
                check(path == request.Scope.ResourceId, "Exact canonical resource reaches the metadata probe");
                return ApplicationLogSourceState.Declared;
            });
        check(await provider.ReadAsync(source with { Source = Guid.NewGuid() }, default) is null && calls == 0,
            "Foreign source cannot charge exact metadata consent");
        check(await provider.ReadAsync(source, default) is { State: ApplicationLogSourceState.Declared } && calls == 1,
            "Exact source and metadata consent permit one bounded probe");
        check(await provider.ReadAsync(source, default) is null && calls == 1,
            "Exhausted metadata budget cannot invoke the probe");
        var noGrant = new WindowsLogSourceMetadataProvider(source, root, leaf,
            new ScanOperationConsent(source.Scope, [], clock), clock,
            (_, _) => throw new InvalidOperationException("Unauthorized probe"));
        check(await noGrant.ReadAsync(source, default) is null, "Missing file consent never opens the file");
        bool rejected = false;
        try { _ = WindowsLogSourceMetadataProvider.CreateRequest(source.Scope, root, @"..\outside.log"); }
        catch (ArgumentException) { rejected = true; }
        check(rejected, "Traversal is rejected before consent or metadata access");
    }

    private static async Task CheckDirectory(Action<bool, string> check, Guid scope, DateTimeOffset now)
    {
        const string root = @"D:\EMI-Synthetic";
        var clock = new ManifestClock(now);
        var request = WindowsLogDirectoryCollector.CreateRequest(scope, root);
        var grant = new OperationApproval(Guid.NewGuid(), request.Scope, request.Budget, now, now.AddMinutes(1));
        int calls = 0;
        WindowsDirectoryListing Read(string path, CancellationToken token)
        {
            token.ThrowIfCancellationRequested();
            calls++;
            return new([
                new("synthetic.log", FileAttributes.Normal),
                new("synthetic.log.1.gz", FileAttributes.Archive),
                new("synthetic.log.2.zip", FileAttributes.Archive),
                new("synthetic.log20261212", FileAttributes.Normal),
                new("synthetic.log.2024-02-29.gz", FileAttributes.Archive),
                new("synthetic.log.2026-02-29.gz", FileAttributes.Archive),
                new("synthetic.log.2026-12-12.tmp", FileAttributes.Normal),
                new("synthetic.log.zip", FileAttributes.Archive),
                new("skip.log", FileAttributes.ReparsePoint),
                new("child.log", FileAttributes.Directory),
                new("not-a-log.txt", FileAttributes.Normal)
            ], false);
        }
        var collector = new WindowsLogDirectoryCollector(scope, root, ApplicationLogSourceKind.Framework,
            grant.ExpiresAt, new ScanOperationConsent(scope, [grant], clock), clock, Read, () => true);
        var result = await collector.CollectAsync(default);
        check(result.Status == RunStatus.Success && calls == 1 &&
            result.Observations.Any(r => r is { Field: "frameworkCandidateCount", Value: 1 }) &&
            result.Observations.Any(r => r is { Field: "rolledCandidateCount", Value: 5 }) &&
            result.Observations.Any(r => r is { Field: "datedRolloverNameCount", Value: 2 }) &&
            result.Observations.Any(r => r is { Field: "numberedRolloverNameCount", Value: 2 }) &&
            result.Observations.Any(r => r is { Field: "compressedRolloverNameCount", Value: 4 }) &&
            result.Observations.Any(r => r is { Field: "excludedEntryCount", Value: 2 }),
            "Directory metadata classifies lexical candidates and excludes directories and reparse points");
        check(!JsonSerializer.Serialize(result).Contains("synthetic.log", StringComparison.OrdinalIgnoreCase),
            "No candidate names leave the directory collector");
        check((await collector.CollectAsync(default)).Status == RunStatus.Skipped && calls == 1,
            "A spent directory budget cannot enumerate again");
        var declaredRoll = new WindowsLogDirectoryCollector(scope, root, ApplicationLogSourceKind.Rolled,
            grant.ExpiresAt, new ScanOperationConsent(scope, [grant], clock), clock,
            (_, _) => new([new("synthetic.log", FileAttributes.Normal),
                new("synthetic.log.2.gz", FileAttributes.Archive)], false), () => true);
        var rollover = await declaredRoll.CollectAsync(default);
        check(rollover.Status == RunStatus.Success &&
            rollover.Observations.Any(r => r is { Field: "declaredDirectoryCategory", Value: "Rolled" }) &&
            rollover.Observations.Any(r => r is { Field: "rolledCandidateCount", Value: 1 }) &&
            rollover.Observations.Any(r => r is { Field: "baseLogNameInRolledDirectoryCount", Value: 1 }) &&
            !result.Observations.Any(r => r.Field == "baseLogNameInRolledDirectoryCount"),
            "A declared rollover directory does not turn an ordinary .log name into observed rollover evidence.");
        var beforeExtension = new WindowsLogDirectoryCollector(scope, root, ApplicationLogSourceKind.Framework,
            grant.ExpiresAt, new ScanOperationConsent(scope, [grant], clock), clock,
            (_, _) => new([
                new("synthetic-2024-02-29.log", FileAttributes.Normal),
                new("synthetic_20261212.log.gz", FileAttributes.Archive),
                new("synthetic-2026-02-29.log", FileAttributes.Normal),
                new("synthetic20261212.log", FileAttributes.Normal),
                new("synthetic_20261212.log.tmp", FileAttributes.Normal),
                new("synthetic-2024-02-29.log.zip", FileAttributes.ReparsePoint)
            ], false), () => true);
        var datedBeforeExtension = await beforeExtension.CollectAsync(default);
        check(datedBeforeExtension.Status == RunStatus.Success &&
            datedBeforeExtension.Observations.Any(r => r is { Field: "rolledCandidateCount", Value: 2 }) &&
            datedBeforeExtension.Observations.Any(r => r is { Field: "datedRolloverNameCount", Value: 2 }) &&
            datedBeforeExtension.Observations.Any(r => r is { Field: "compressedRolloverNameCount", Value: 1 }) &&
            datedBeforeExtension.Observations.Any(r => r is { Field: "frameworkCandidateCount", Value: 2 }),
            "Delimited valid dates before .log or .log.gz count as rollover hints; invalid, unseparated and excluded names do not.");
        var sizeRollover = new WindowsLogDirectoryCollector(scope, root, ApplicationLogSourceKind.Framework,
            grant.ExpiresAt, new ScanOperationConsent(scope, [grant], clock), clock,
            (_, _) => new([
                new("synthetic_001.log", FileAttributes.Normal),
                new("synthetic_1000.log.gz", FileAttributes.Archive),
                new("synthetic_000.log", FileAttributes.Normal),
                new("synthetic_01.log", FileAttributes.Normal),
                new("synthetic001.log", FileAttributes.Normal),
                new("synthetic_01X.log", FileAttributes.Normal),
                new("_001.log", FileAttributes.Normal),
                new("synthetic_001.log.tmp", FileAttributes.Normal),
                new("synthetic_002.log", FileAttributes.Directory)
            ], false), () => true);
        var sizeSample = await sizeRollover.CollectAsync(default);
        check(sizeSample.Status == RunStatus.Success &&
            sizeSample.Observations.Any(r => r is { Field: "rolledCandidateCount", Value: 2 }) &&
            sizeSample.Observations.Any(r => r is { Field: "numberedRolloverNameCount", Value: 2 }) &&
            sizeSample.Observations.Any(r => r is { Field: "compressedRolloverNameCount", Value: 1 }) &&
            sizeSample.Observations.Any(r => r is { Field: "frameworkCandidateCount", Value: 5 }) &&
            sizeSample.Observations.Any(r => r is { Field: "excludedEntryCount", Value: 1 }),
            "Underscore size-roll sequences are lexical hints; zero, malformed, unseparated and excluded names are not.");
        var bounded = new WindowsLogDirectoryCollector(scope, root, ApplicationLogSourceKind.Configured,
            grant.ExpiresAt, new ScanOperationConsent(scope, [grant], clock), clock,
            (_, _) => new([new("synthetic.log", FileAttributes.Normal)], true), () => true);
        check((await bounded.CollectAsync(default)).Observations.Any(r => r is
            { Field: "directoryCoverage", Value: "EntryLimitReached" }), "A bounded directory sample is not complete");
        int comparisons = 0;
        async Task<Collection> Compare(string approvedRoot, IReadOnlyList<string> eligible, Collection observation, CancellationToken token)
        {
            comparisons++;
            using var input = new MemoryStream(System.Text.Encoding.UTF8.GetBytes("""
                <nlog><targets async="true">
                  <target type="File" fileName="D:/EMI-Synthetic/synthetic.log" archiveFileName="D:/EMI-Synthetic/synthetic.log.1.gz"/>
                  <target type="File" fileName="D:/EMI-Synthetic/skip.log"/>
                  <target type="File" fileName="D:/EMI-Synthetic/child.log"/>
                  <target type="File" fileName="D:/EMI-Synthetic/child.log/inside.log"/>
                  <target type="File" fileName="synthetic.log" archiveFileName="./synthetic.log.1.gz"/>
                  <target type="File" fileName="D:/EMI-Synthetic/not-seen.log" archiveFileName="D:/EMI-Synthetic/not-seen.log.zip"/>
                  <target type="File" fileName="D:/EMI-Synthetic-neighbor/synthetic.log"/>
                </targets></nlog>
                """));
            return await ScopedLogSourceScan.CompareDirectoryAsync(approvedRoot, eligible, observation,
                LogConfigurationFormat.Xml, input, clock, token, token);
        }
        var joined = new WindowsLogDirectoryCollector(scope, root, ApplicationLogSourceKind.Configured,
            grant.ExpiresAt, new ScanOperationConsent(scope, [grant], clock), clock,
            (path, token) => Read(path, token) with { EntryLimitReached = true }, () => true, Compare);
        var compared = await joined.CollectAsync(default);
        check(compared.Status == RunStatus.Partial && comparisons == 1 && calls == 2 &&
            compared.Observations.Any(r => r is { Field: "directoryConfigurationCoverage", Value: "ComparedWithinPartialDirectory" }) &&
            compared.Observations.Any(r => r is { Field: "declaredNLogFileTargetCount", Value: 7 }) &&
            compared.Observations.Any(r => r is { Field: "declaredNLogAsyncFileTargetCount", Value: 7 }) &&
            compared.Observations.Any(r => r is { Field: "declaredSerilogFileSinkCount", Value: 0 }) &&
            compared.Observations.Any(r => r is { Field: "observedFileSinkLiteralMatchCount", Value: 1 }) &&
            compared.Observations.Any(r => r is { Field: "observedArchiveLiteralMatchCount", Value: 1 }) &&
            compared.Observations.Any(r => r is { Field: "fileSinkRelativeNameHintCount", Value: 1 }) &&
            compared.Observations.Any(r => r is { Field: "archiveRelativeNameHintCount", Value: 1 }) &&
            compared.Observations.Any(r => r is { Field: "unobservedDirectFileSinkDeclarationCount", Value: 3 }) &&
            compared.Observations.Any(r => r is { Field: "unobservedDirectArchiveDeclarationCount", Value: 1 }) &&
            compared.Observations.Any(r => r is { Field: "unmatchedFileSinkLiteralCount", Value: 5 }),
            "The listing separates exact matches, relative name hints and unobserved direct declarations without claiming missing files or following excluded entries");
        var deniedInput = await ScopedLogSourceScan.CompareDirectoryInputAsync(root, ["synthetic.log"], result,
            LogConfigurationFormat.Json, () => throw new UnauthorizedAccessException("synthetic private diagnostic"), clock, default);
        using var closedInput = new MemoryStream();
        closedInput.Dispose();
        var unavailableInput = await ScopedLogSourceScan.CompareDirectoryAsync(root, ["synthetic.log"], result,
            LogConfigurationFormat.Json, closedInput, clock, default, default);
        check(deniedInput.Status == RunStatus.Partial &&
            deniedInput.Observations.Any(r => r is { Field: "directoryConfigurationCoverage", Value: "InputAccessDenied" }) &&
            unavailableInput.Observations.Any(r => r is { Field: "directoryConfigurationCoverage", Value: "InputUnavailable" }) &&
            new[] { deniedInput, unavailableInput }.All(failure => failure.Observations.Contains(result.Observations[0]) &&
                !failure.Observations.Any(r => r.Field == "observedFileSinkLiteralMatchCount")) &&
            !JsonSerializer.Serialize(deniedInput).Contains("private diagnostic", StringComparison.Ordinal),
            "Optional input failure preserves accepted directory evidence without fabricated match counts or exception details.");
        var comparedJson = JsonSerializer.Serialize(compared);
        check(!comparedJson.Contains("synthetic.log", StringComparison.OrdinalIgnoreCase) &&
            !comparedJson.Contains("EMI-Synthetic", StringComparison.OrdinalIgnoreCase),
            "Comparison reports counts without emitting filenames or paths");

        var denied = new WindowsLogDirectoryCollector(scope, root, ApplicationLogSourceKind.Configured,
            grant.ExpiresAt, new ScanOperationConsent(scope, [], clock), clock, Read, () => true, Compare);
        check((await denied.CollectAsync(default)).Status == RunStatus.Skipped && calls == 2 && comparisons == 1,
            "No directory consent means no enumeration or configuration comparison");
        async Task<Collection> ReadThenExpire(string dir, IReadOnlyList<string> eligible,
            Collection snapshot, CancellationToken token)
        {
            var correlation = await Compare(dir, eligible, snapshot, token);
            clock.Utc = grant.ExpiresAt;
            return correlation;
        }
        var lateComparison = new WindowsLogDirectoryCollector(scope, root, ApplicationLogSourceKind.Configured,
            grant.ExpiresAt, new ScanOperationConsent(scope, [grant], clock), clock, Read, () => true, ReadThenExpire);
        var retained = await lateComparison.CollectAsync(default);
        check(retained is { Status: RunStatus.Partial, ErrorCode: "LogDirectoryApprovalExpired" } &&
            retained.Observations.Any(r => r is { Field: "configuredCandidateCount", Value: 1 }) &&
            retained.Observations.Any(r => r is { Field: "directoryConfigurationCoverage", Value: "ComparisonApprovalExpired" }) &&
            !retained.Observations.Any(r => r.Field is "observedFileSinkLiteralMatchCount" or "unmatchedFileSinkLiteralCount"),
            "A correlation completed at expiry is discarded without erasing independently accepted metadata.");
        clock.Utc = now;
        var lateListing = new WindowsLogDirectoryCollector(scope, root, ApplicationLogSourceKind.Configured,
            grant.ExpiresAt, new ScanOperationConsent(scope, [grant], clock), clock, (path, token) =>
            {
                var snapshot = Read(path, token);
                clock.Utc = grant.ExpiresAt;
                return snapshot;
            }, () => true, Compare);
        var rejected = await lateListing.CollectAsync(default);
        check(rejected is { Status: RunStatus.Partial, ErrorCode: "LogDirectoryApprovalExpired", Observations.Count: 0 } &&
            comparisons == 2, "A listing itself completed at expiry supplies neither metadata nor a configuration comparison.");
    }

    private static void CheckConfiguration(Action<bool, string> check)
    {
        const string approved = @"D:\EMI-Synthetic\synthetic.log";
        const string relative = "synthetic.log";
        LogConfigurationEvidence Read(LogConfigurationFormat format, string value) =>
            ApprovedLogConfigurationEvidence.Analyze(format, System.Text.Encoding.UTF8.GetBytes(value), approved, relative);
        var json = Read(LogConfigurationFormat.Json,
            """{"Serilog":{"WriteTo":[{"Name":"File","Args":{"path":"D:/EMI-Synthetic/synthetic.log","rollingInterval":"Day"}},{"Name":"File","Args":{"path":"synthetic.log"}},{"Name":"Console"}]}}""");
        check(json.Coverage == "Evaluated" && json.SerilogFileSinks == 2 && json.ExactPathMatches == 1 &&
            json.RelativePathHints == 1 && json.RollingDeclarations == 1, "Serilog declaration evidence separates literal path and relative hints");
        var xml = Read(LogConfigurationFormat.Xml,
            """<configuration><nlog><targets><target type="File" fileName="synthetic.log" archiveEvery="Day"/></targets></nlog><log4net><appender type="log4net.Appender.RollingFileAppender"><file value="D:/EMI-Synthetic/synthetic.log"/></appender></log4net></configuration>""");
        check(xml.NLogFileTargets == 1 && xml.Log4NetFileAppenders == 1 && xml.ExactPathMatches == 1 &&
            xml.RelativePathHints == 1 && xml.RollingDeclarations == 2, "NLog and log4net declarations retain distinct provenance");
        check(Read(LogConfigurationFormat.Json, """{"Serilog":{},"serilog":{}}""").Coverage == "InvalidEvidence",
            "Ambiguous duplicate configuration properties are rejected");
        check(Read(LogConfigurationFormat.Xml, """<!DOCTYPE nlog [<!ENTITY x SYSTEM "file:///never-open">]><nlog>&x;</nlog>""").Coverage == "InvalidEvidence",
            "DTD and external entities are refused");
        check(Read(LogConfigurationFormat.Json, """{"Serilog":{"WriteTo":[{"Name":"File","Args":{"path":"%TEMP%/synthetic.log"}}]}}""").ExactPathMatches == 0,
            "Dynamic paths are never resolved");
        check(!JsonSerializer.Serialize(json).Contains(relative, StringComparison.OrdinalIgnoreCase) &&
            !JsonSerializer.Serialize(xml).Contains(approved, StringComparison.OrdinalIgnoreCase),
            "No declared paths or configuration values leave the analyzer");
        var serilogAsync = Read(LogConfigurationFormat.Json,
            """{"Serilog":{"WriteTo":[{"Name":"Async","Args":{"path":"ignored.log","configure":[{"Name":"File","Args":{"path":"D:/EMI-Synthetic/synthetic.log","rollingInterval":"Day"}},{"Name":"File","Args":{"path":"synthetic.log"}},{"Name":"Console"},{"Name":"Async","Args":{"configure":[{"Name":"File","Args":{"path":"synthetic.log"}}]}}]}}]}}""");
        check(serilogAsync is { Coverage: "Evaluated", SerilogFileSinks: 2, SerilogExactMatches: 1,
            RelativePathHints: 1, RollingDeclarations: 1, UnmatchedLiteralDeclarations: 0 },
            "An inline Serilog Async File inherits ordinary counts without matching the wrapper or recursing.");
        check(Read(LogConfigurationFormat.Json,
            """{"Serilog":{"WriteTo":[{"Name":"Async","Args":{"configure":"external.json"}}]}}""")
            is { Coverage: "InvalidEvidence", SerilogFileSinks: 0 },
            "A Serilog Async configure reference is not followed or counted as a valid empty configuration.");
        string excessiveAsync = """{"Serilog":{"WriteTo":[{"Name":"Async","Args":{"configure":["""
            + string.Join(",", Enumerable.Repeat("""{"Name":"File"}""", 129)) + "]}}]}}";
        check(Read(LogConfigurationFormat.Json, excessiveAsync) is { Coverage: "LimitExceeded", SerilogFileSinks: 0 },
            "Serilog Async children are subject to the same declaration cap as direct sinks.");

        var serilogXml = Read(LogConfigurationFormat.Xml,
            """<configuration><appSettings><add key="serilog:using:File" value="Serilog.Sinks.File"/><add key="Serilog:Write-To:File.Path" value="D:/EMI-Synthetic/synthetic.log"/><add key="serilog:write-to:File.rollingInterval" value="Day"/></appSettings><nlog><targets><target type="File" fileName="synthetic.log"/></targets></nlog></configuration>""");
        check(serilogXml is { Coverage: "Evaluated", SerilogFileSinks: 1, SerilogExactMatches: 1, NLogFileTargets: 1,
            RelativePathHints: 1, RollingDeclarations: 1 }, "Supplied Serilog XML settings retain independent literal file and rollover evidence.");
        check(Read(LogConfigurationFormat.Xml,
            """<appSettings><add key="serilog:write-to:File.path" value="%APPDATA%/synthetic.log"/></appSettings>""")
            is { Coverage: "Evaluated", UnresolvedPathDeclarations: 1, ExactPathMatches: 0 },
            "XML Serilog environment-dependent values are not expanded.");
        check(Read(LogConfigurationFormat.Xml,
            """<appSettings file="outside.config"><add key="serilog:write-to:File.path" value="synthetic.log"/></appSettings>""")
            is { Coverage: "ExternalDeclaration", SerilogFileSinks: 0 } &&
            Read(LogConfigurationFormat.Xml,
            """<appSettings><add key="serilog:write-to:File.path" value="synthetic.log"/><remove key="serilog:write-to:File.path"/></appSettings>""")
            is { Coverage: "InvalidEvidence", SerilogFileSinks: 0 } &&
            Read(LogConfigurationFormat.Xml,
            """<appSettings><add key="Serilog:write-to:File.path" value="first.log"/><add key="serilog:write-to:File.path" value="second.log"/></appSettings>""")
            is { Coverage: "InvalidEvidence", SerilogFileSinks: 0 },
            "External, merged or duplicate XML application settings do not produce Serilog path evidence.");
        var nlogJson = Read(LogConfigurationFormat.Json,
            """{"NLog":{"targets":{"file":{"type":"File","fileName":"D:/EMI-Synthetic/synthetic.log","archiveAboveSize":1024},"dynamic":{"type":"File","fileName":"%TEMP%/synthetic.log"},"console":{"type":"Console"}}}}""");
        check(nlogJson is { Coverage: "Evaluated", NLogFileTargets: 2, NLogExactMatches: 1,
            ExactPathMatches: 1, UnresolvedPathDeclarations: 1, RollingDeclarations: 1 },
            "NLog JSON file declarations retain independent exact and unresolved coverage");
        foreach (string malformed in new[] { "{}", "null", "[]", """{"type":" "}""", """{"type":3}""" })
        {
            string input = """{"NLog":{"targets":{"file":{"type":"File","fileName":"D:/EMI-Synthetic/synthetic.log"},"malformed":"""
                + malformed + "}}}";
            check(Read(LogConfigurationFormat.Json, input) is
                { Coverage: "InvalidEvidence", NLogFileTargets: 0, ExactPathMatches: 0 },
                "Malformed NLog JSON target declarations do not produce authoritative or partial counts");
        }
        check(Read(LogConfigurationFormat.Json, """{"NLog":{"targets":{"console":{"type":"Console"}}}}""")
            is { Coverage: "Evaluated", NLogFileTargets: 0, ExactPathMatches: 0 },
            "A declared non-file NLog target is a valid zero, not malformed evidence");
        var asyncGroup = Read(LogConfigurationFormat.Json,
            """{"NLog":{"targets":{"AsYnC":true,"file":{"type":"File","fileName":"synthetic.log"},"console":{"type":"Console"},"wrapped":{"type":"AsyncWrapper","target":{"type":"File","fileName":"D:/EMI-Synthetic/synthetic.log"}}}}}""");
        check(asyncGroup is { Coverage: "Evaluated", NLogFileTargets: 2, NLogAsyncFileTargets: 2,
                NLogExactMatches: 1, RelativePathHints: 1 },
            "NLog target-group async is not a target and does not double-count the explicit wrapper.");
        check(Read(LogConfigurationFormat.Json,
            """{"NLog":{"targets":{"async":"false","file":{"type":"File","fileName":"synthetic.log"}}}}""")
                is { Coverage: "Evaluated", NLogFileTargets: 1, NLogAsyncFileTargets: 0 } &&
            Read(LogConfigurationFormat.Json,
            """{"NLog":{"targets":{"async":"not-a-boolean","file":{"type":"File","fileName":"synthetic.log"}}}}""")
                is { Coverage: "InvalidEvidence", NLogFileTargets: 0 },
            "An explicit false leaves direct targets synchronous; malformed settings do not produce evidence.");
        var wrappedJson = Read(LogConfigurationFormat.Json,
            """{"NLog":{"targets":{"wrapped":{"type":"AsyncWrapper","fileName":"ignored.log","Target":{"type":"File","fileName":"D:/EMI-Synthetic/synthetic.log","archiveFileName":"synthetic.log","archiveAboveSize":1024}},"console":{"type":"AsyncWrapper","target":{"type":"Console","fileName":"synthetic.log"}}}}}""");
        check(wrappedJson is { Coverage: "Evaluated", NLogFileTargets: 1, NLogAsyncFileTargets: 1,
            ExactPathMatches: 1, NLogExactMatches: 1, NLogArchiveRelativeHints: 1, RollingDeclarations: 1 },
            "An inline NLog JSON AsyncWrapper contributes only its child file target, archive and rolling evidence");
        check(Read(LogConfigurationFormat.Json,
                """{"NLog":{"targets":{"wrapped":{"type":"AsyncWrapper","target":{"type":"File","fileName":"synthetic.log"},"target-ref":"outside"}}}}""")
                is { Coverage: "InvalidEvidence", NLogFileTargets: 0 } &&
            Read(LogConfigurationFormat.Json,
                """{"NLog":{"targets":{"wrapped":{"type":"AsyncWrapper","target":[{"type":"File"}]}}}}""")
                is { Coverage: "InvalidEvidence", NLogFileTargets: 0 },
            "Ambiguous references and non-object NLog JSON wrapper children do not produce partial counts");
        var archiveXml = Read(LogConfigurationFormat.Xml,
            """<nlog><targets><target type="File" fileName="active.log" archiveFileName="D:/EMI-Synthetic/synthetic.log"/></targets></nlog>""");
        check(archiveXml is { NLogArchiveExactMatches: 1, NLogExactMatches: 0, ExactPathMatches: 0,
            RollingDeclarations: 0 }, "A literal archive match is distinct from active path and rolling configuration");
        var archiveJson = Read(LogConfigurationFormat.Json,
            """{"NLog":{"targets":{"relative":{"type":"File","fileName":"active.log","archiveFileName":"synthetic.log"},"pattern":{"type":"File","fileName":"active.log","archiveFileName":"rolling-{#}.log"},"other":{"type":"File","fileName":"active.log","archiveFileName":"other.log"},"ignored":{"type":"Console","archiveFileName":"synthetic.log"}}}}""");
        check(archiveJson is { NLogArchiveExactMatches: 0, NLogArchiveRelativeHints: 1,
            NLogArchiveUnresolvedDeclarations: 1, NLogArchiveUnmatchedDeclarations: 1, RelativePathHints: 0 },
            "Archive hints, patterns and unrelated literals have independent coverage");
        check(json.SerilogExactMatches == 1 && xml.Log4NetExactMatches == 1 &&
            xml.NLogExactMatches == 0, "Exact matches retain their framework provenance");
        check(Read(LogConfigurationFormat.Xml,
            """<nlog><include file="external.config"/></nlog>""").Coverage == "ExternalDeclaration" &&
            Read(LogConfigurationFormat.Xml,
            """<configuration><log4net configSource="external.config"/></configuration>""").Coverage == "ExternalDeclaration",
            "External declarations are not evaluated or followed");
        check(Read(LogConfigurationFormat.Xml,
            """<configuration><nlog/><nlog/></configuration>""").Coverage == "InvalidEvidence" &&
            Read(LogConfigurationFormat.Xml,
            """<nlog xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"><targets><target xsi:type="File" type="Console"/></targets></nlog>""").Coverage == "InvalidEvidence",
            "Duplicate sections and conflicting target types cannot certify a declaration");
        check(Read(LogConfigurationFormat.Xml,
            """<nlog><targets><target type="File" fileName="synthetic.log" archiveEvery="None" archiveAboveSize="-1"/></targets></nlog>""").RollingDeclarations == 0,
            "Disabled or invalid archive declarations do not establish rollover");
        var unmatched = Read(LogConfigurationFormat.Json,
            """{"Serilog":{"WriteTo":[{"Name":"File","Args":{"path":"other.log"}},{"Name":"File","Args":{"path":"%TEMP%/synthetic.log"}},{"Name":"File","Args":{"path":"synthetic.log"}},{"Name":"File","Args":{"path":"D:/EMI-Synthetic/synthetic.log"}}]}}""");
        check(unmatched is { SerilogFileSinks: 4, UnmatchedLiteralDeclarations: 1, UnresolvedPathDeclarations: 1,
            ExactPathMatches: 1, RelativePathHints: 1 }, "Every declared file sink retains distinct matching coverage");
        var named = Read(LogConfigurationFormat.Json,
            """{"Serilog":{"WriteTo":{"FileSink":{"Name":"File","Args":{"path":"D:/EMI-Synthetic/synthetic.log","rollingInterval":"Day"}},"1":{"Name":"File","Args":{"path":"synthetic.log"}},"ConsoleSink":"Console"}}}""");
        check(named == json, "Named Serilog sink keys and numeric object keys preserve array evidence without exporting aliases");
        check(Read(LogConfigurationFormat.Json, """{"Serilog":{"WriteTo":{}}}""") is
            { Coverage: "Evaluated", SerilogFileSinks: 0 }, "An empty keyed sink group is a valid zero");
        check(Read(LogConfigurationFormat.Json, """{"Serilog":{"WriteTo":true}}""").Coverage == "InvalidEvidence" &&
            Read(LogConfigurationFormat.Json, """{"NLog":[]}""").Coverage == "InvalidEvidence",
            "Malformed recognized sections cannot report evaluated coverage");
        check(Read(LogConfigurationFormat.Json,
            """{"Serilog":{"WriteTo":["Console","File",{"Name":"Async","Args":{"configure":["File"]}}],"AuditTo":{"audit":"File"}}}""")
            is { Coverage: "Evaluated", SerilogFileSinks: 2, SerilogAuditFileSinks: 1,
                ExactPathMatches: 0, UnresolvedPathDeclarations: 3 },
            "File shorthand is a declaration with no literal path, including in an Async wrapper or AuditTo.");
        check(Read(LogConfigurationFormat.Json, """{"Serilog":{"WriteTo":[{"Name":"Console"},12]}}""")
                is { Coverage: "InvalidEvidence" } &&
            Read(LogConfigurationFormat.Json, """{"Serilog":{"AuditTo":{"bad":{"Args":{}}}}}""")
                is { Coverage: "InvalidEvidence" } &&
            Read(LogConfigurationFormat.Json, """{"Serilog":{"WriteTo":["Async"]}}""")
                is { Coverage: "InvalidEvidence" },
            "Malformed sink entries or Async shorthand without configuration cannot imply a valid empty result.");
        var audit = Read(LogConfigurationFormat.Json,
            """{"Serilog":{"WriteTo":[{"Name":"File","Args":{"path":"synthetic.log"}}],"AuditTo":{"InternalAudit":{"Name":"File","Args":{"path":"D:/EMI-Synthetic/synthetic.log","rollingInterval":"Day"}},"ConsoleSink":"Console"}}}""");
        check(audit is { Coverage: "Evaluated", SerilogFileSinks: 1, SerilogExactMatches: 0,
            SerilogAuditFileSinks: 1, SerilogAuditExactMatches: 1, ExactPathMatches: 1,
            RelativePathHints: 1, RollingDeclarations: 0 }, "Audit file declarations are distinct from regular sinks and rollover");
        check(Read(LogConfigurationFormat.Json, """{"Serilog":{"AuditTo":[{"Name":"File"}]}}""") is
            { SerilogAuditFileSinks: 1, SerilogAuditExactMatches: 0, UnresolvedPathDeclarations: 1 } &&
            Read(LogConfigurationFormat.Json, """{"Serilog":{"AuditTo":true}}""").Coverage == "InvalidEvidence",
            "Audit supports array declarations, preserves unresolved paths and rejects malformed groups");
        var asyncGroups = Read(LogConfigurationFormat.Xml,
            """<nlog xmlns="http://www.nlog-project.org/schemas/NLog.xsd" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"><targets async="TRUE"><target xsi:type="File" fileName="D:/EMI-Synthetic/synthetic.log"/><target xsi:type="Console"/><target xsi:type="AsyncWrapper"><target xsi:type="File" fileName="synthetic.log"/></target></targets><targets async="false"><target xsi:type="File" fileName="another.log"/></targets></nlog>""");
        check(asyncGroups is { Coverage: "Evaluated", NLogFileTargets: 3, NLogAsyncFileTargets: 2,
            NLogExactMatches: 1, RelativePathHints: 1, UnmatchedLiteralDeclarations: 1 },
            "NLog XML async applies only to its group, only to file targets, and does not double-count explicit wrappers");
        check(Read(LogConfigurationFormat.Xml,
                """<nlog><targets async="true"><target type="File" fileName="synthetic.log"/></targets><targets async="unknown"/></nlog>""")
                is { Coverage: "InvalidEvidence", NLogFileTargets: 0, NLogAsyncFileTargets: 0 } &&
            Read(LogConfigurationFormat.Xml,
                """<nlog><targets async="true" Async="false"><target type="File"/></targets></nlog>""")
                is { Coverage: "InvalidEvidence", NLogFileTargets: 0, NLogAsyncFileTargets: 0 },
            "Invalid or ambiguous NLog XML async flags cannot yield partial file evidence");
        var wrapped = Read(LogConfigurationFormat.Xml,
            """<nlog xmlns="http://www.nlog-project.org/schemas/NLog.xsd" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"><targets><target xsi:type="AsyncWrapper"><target xsi:type="File" fileName="D:/EMI-Synthetic/synthetic.log" archiveFileName="synthetic.log" archiveEvery="Day"/></target><target xsi:type="AsyncWrapper"><target xsi:type="Console"/></target></targets></nlog>""");
        check(wrapped is { Coverage: "Evaluated", NLogFileTargets: 1, NLogAsyncFileTargets: 1,
            NLogExactMatches: 1, NLogArchiveRelativeHints: 1, RollingDeclarations: 1 },
            "A wrapped NLog file carries its own path and rollover declarations; a console wrapper does not");
        var bufferedXml = Read(LogConfigurationFormat.Xml,
            """<nlog><targets><target type="BufferingWrapper"><target type="File" fileName="D:/EMI-Synthetic/synthetic.log"/></target><target type="AsyncWrapper"><target type="BufferingWrapper"><target type="File" fileName="synthetic.log" archiveEvery="Day"/></target></target></targets></nlog>""");
        check(bufferedXml is { Coverage: "Evaluated", NLogFileTargets: 2, NLogAsyncFileTargets: 1,
            NLogExactMatches: 1, RelativePathHints: 1, RollingDeclarations: 1 },
            "NLog XML finds buffered file declarations; buffering alone does not count as an async wrapper.");
        check(Read(LogConfigurationFormat.Xml,
            """<nlog><targets><target type="BufferingWrapper"><target type="File"/><target-ref name="not-resolved"/></target></targets></nlog>""")
            is { Coverage: "InvalidEvidence", NLogFileTargets: 0 },
            "A buffering wrapper with a target reference does not produce definitive counts.");
        check(Read(LogConfigurationFormat.Xml,
            """<nlog><targets><target type="BufferingWrapper"><target type="AsyncWrapper"><target type="BufferingWrapper"><target type="File"/></target></target></target></targets></nlog>""")
            is { Coverage: "LimitExceeded", NLogFileTargets: 0 },
            "A deeper wrapper chain is outside the evaluation budget rather than a false zero file count.");
        foreach (string reference in new[] { "target-ref", "Wrapper-Target-Ref", "compound-target-ref" })
        {
            string mixed = """<nlog><targets><target name="earlier" type="File" fileName="synthetic.log"/><target type="AsyncWrapper"><target type="File" fileName="D:/EMI-Synthetic/synthetic.log"/>"""
                + $"<{reference} name=\"earlier\"/>" + "</target></targets></nlog>";
            check(Read(LogConfigurationFormat.Xml, mixed) is
                { Coverage: "InvalidEvidence", NLogFileTargets: 0, NLogAsyncFileTargets: 0, NLogExactMatches: 0 },
                "A mixed inline and referenced NLog wrapper cannot produce definitive file counts or exact matches.");
        }
        check(Read(LogConfigurationFormat.Xml,
            """<nlog><targets><target type="AsyncWrapper"><target type="File"/><target type="File"/></target></targets></nlog>""")
            is { Coverage: "InvalidEvidence", NLogFileTargets: 0 },
            "Ambiguous multiple wrapper children cannot produce false file evidence");
        check(Read(LogConfigurationFormat.Xml,
                """<nlog><targets><target type="File" fileName="synthetic.log"/><target fileName="other.log"/></targets></nlog>""")
                is { Coverage: "InvalidEvidence", NLogFileTargets: 0, ExactPathMatches: 0 } &&
            Read(LogConfigurationFormat.Xml,
                """<nlog><targets><target type="AsyncWrapper"><target type=" "/></target></targets></nlog>""")
                is { Coverage: "InvalidEvidence", NLogFileTargets: 0 } &&
            Read(LogConfigurationFormat.Xml,
                """<log4net><appender><file value="synthetic.log"/></appender></log4net>""")
                is { Coverage: "InvalidEvidence", Log4NetFileAppenders: 0 } &&
            Read(LogConfigurationFormat.Xml,
                """<configuration><nlog><targets><target type="Console"/></targets></nlog><log4net><appender type="log4net.Appender.ConsoleAppender"/></log4net></configuration>""")
                is { Coverage: "Evaluated", NLogFileTargets: 0, Log4NetFileAppenders: 0 },
            "Missing target types invalidate XML evidence; explicitly typed non-file destinations remain a valid zero.");
        var appsettings = Read(LogConfigurationFormat.Json, """
            {
              // Comments are accepted by the .NET JSON configuration provider.
              "serilog": {"writeto": [{"name": "File", "args": {"PATH": "D:/EMI-Synthetic/synthetic.log",},},],},
              "nlog": {"Targets": {"file": {"Type": "File", "FILENAME": "synthetic.log",},},},
            }
            """);
        check(appsettings is { Coverage: "Evaluated", SerilogExactMatches: 1, NLogFileTargets: 1, RelativePathHints: 1 },
            "Case-insensitive keys, comments and trailing commas are accepted without changing evidence paths");
        check(Read(LogConfigurationFormat.Json,
            """{"serilog":{"writeto":[{"name":"File","args":{"path":"synthetic.log","PATH":"other.log"}}]}}""")
            is { Coverage: "InvalidEvidence", SerilogFileSinks: 0 },
            "A case-folded duplicate key is rejected before resolving declarations");
        check(Read(LogConfigurationFormat.Json, """{"nlog":{"Includes":["not-read.config"]}}""").Coverage == "ExternalDeclaration",
            "Case-insensitive keys do not bypass the external configuration gate");
        check(Read(LogConfigurationFormat.Json, """{"Logging":{"LogLevel":{"Default":"Information"}}}""")
                is { Coverage: "NoRecognizedFramework", ExactPathMatches: 0 } &&
            Read(LogConfigurationFormat.Xml, """<configuration><other/></configuration>""")
                is { Coverage: "NoRecognizedFramework", ExactPathMatches: 0 } &&
            Read(LogConfigurationFormat.Xml, """<nlog xmlns="https://example.invalid/synthetic"/>""")
                is { Coverage: "NoRecognizedFramework", ExactPathMatches: 0 } &&
            Read(LogConfigurationFormat.Xml, """<configuration><nlog/></configuration>""")
                is { Coverage: "Evaluated", ExactPathMatches: 0 },
            "An unrecognized input is not the same as a recognized framework with zero matching declarations.");
        var qualifiedAppender = Read(LogConfigurationFormat.Xml,
            """<log4net><appender type="log4net.Appender.RollingFileAppender, log4net"><param name="File" value="D:/EMI-Synthetic/synthetic.log"/></appender><appender type="log4net.Appender.FileAppender, OtherAssembly"><file value="D:/EMI-Synthetic/synthetic.log"/></appender></log4net>""");
        check(qualifiedAppender is { Coverage: "Evaluated", Log4NetFileAppenders: 1, Log4NetExactMatches: 1, RollingDeclarations: 1 } &&
            Read(LogConfigurationFormat.Xml,
                """<log4net><appender type="log4net.Appender.FileAppender"><file value="synthetic.log"/><param name="File" value="other.log"/></appender></log4net>""")
                is { Coverage: "InvalidEvidence", Log4NetExactMatches: 0 } &&
            Read(LogConfigurationFormat.Xml,
                """<log4net><appender type="log4net.Appender.FileAppender"><file type="log4net.Util.PatternString" value="D:/EMI-Synthetic/synthetic.log"/></appender></log4net>""")
                is { Coverage: "Evaluated", Log4NetFileAppenders: 1, Log4NetExactMatches: 0, UnresolvedPathDeclarations: 1 },
            "Simple built-in assembly qualifiers and File parameters retain literal evidence, but custom assemblies, converters and conflicting declarations are not resolved.");
        string deepXml = string.Concat(Enumerable.Repeat("<a>", 40)) + string.Concat(Enumerable.Repeat("</a>", 40));
        check(Read(LogConfigurationFormat.Xml, deepXml).Coverage == "LimitExceeded",
            "XML depth is bounded before loading a document");
        check(ApprovedLogConfigurationEvidence.Analyze(LogConfigurationFormat.Json,
            new byte[ApprovedLogConfigurationEvidence.MaximumBytes + 1], approved, relative).Coverage == "LimitExceeded",
            "Oversize supplied configuration is rejected");
    }

    private sealed class ManifestClock(DateTimeOffset utc) : TimeProvider
    {
        public DateTimeOffset Utc { get; set; } = utc;
        public override DateTimeOffset GetUtcNow() => Utc;
    }
}
