using EMI.Reporting;
using EMI.Domain;
using EMI.Application;
using System.Text.Json;
using EMI.Application.Analysis;

internal static class ConfigurationSourceOwnershipTests
{
    internal static void Run(Action<bool, string> check)
    {
        CheckScopedOwnershipAsync(check).GetAwaiter().GetResult();
        CheckCredentialHandlingAsync(check).GetAwaiter().GetResult();
        CheckScopedDiscoveryAsync(check).GetAwaiter().GetResult();
        Guid rootA = new(1, 0, 0, new byte[8]), rootB = new(2, 0, 0, new byte[8]),
             outsider = new(3, 0, 0, new byte[8]), first = new(4, 0, 0, new byte[8]),
             second = new(5, 0, 0, new byte[8]), ownerA = new(6, 0, 0, new byte[8]),
             ownerB = new(7, 0, 0, new byte[8]);
        var rows = new ConfigurationSourceClaim[]
        {
            new(rootA, first, ownerA), new(rootA, first, ownerA),
            new(rootA, second, ownerA), new(rootA, second, ownerB),
            new(rootB, first, ownerB), new(rootB, second, null), new(rootB, second, ownerA),
            new(outsider, first, ownerA), new(rootA, Guid.Empty, ownerA),
        };
        var result = ConfigurationSourceOwnership.Summarize([rootA, rootB, rootA], rows);
        check(result == new ConfigurationSourceOwnershipCounts(2, 4, 2, 1, 1, 1, 1),
            "Approved root/source pairs remain separate, duplicate claims are harmless, conflicts and gaps are not owned");
        check(ConfigurationSourceOwnership.Summarize([rootB, rootA], rows.Reverse().ToArray()) == result,
            "Aggregate counts are independent of input order");
        check(ConfigurationSourceOwnership.Summarize([], rows) is
            { ApprovedRoots: 0, ObservedSources: 0, OutOfScopeRows: 8, InvalidRows: 1 },
            "An absent approval set does not authorize sources");
        check(ConfigurationSourceOwnership.Summarize([Guid.Empty, rootA], rows) is
            { InvalidApproval: true, Owned: 0 } &&
            ConfigurationSourceOwnership.Summarize([rootA],
                Enumerable.Repeat(rows[0], ConfigurationSourceOwnership.MaximumClaims + 1).ToArray()) is
            { LimitExceeded: true, ObservedSources: 0 },
            "Invalid approval and excessive input fail closed before returning counts");
        check(!JsonSerializer.Serialize(result).Contains(ownerA.ToString(), StringComparison.Ordinal),
            "Opaque owner identifiers are not emitted");
    }
    private static async Task CheckScopedOwnershipAsync(Action<bool, string> check)
    {
        var now = new DateTimeOffset(2026, 12, 10, 5, 0, 0, TimeSpan.Zero);
        var clock = new OwnershipFixtureClock(now);
        var root = Guid.NewGuid();
        var outside = Guid.NewGuid();
        var first = Guid.NewGuid();
        var second = Guid.NewGuid();
        var conflicted = Guid.NewGuid();
        var owner = Guid.NewGuid();
        var rival = Guid.NewGuid();
        var roots = new[] {root};
        var approval = new ApprovedConfigurationOwnershipScope(Guid.NewGuid(), Guid.NewGuid(),
            now.AddMinutes(-1), now.AddMinutes(1), roots);
        var input = new SuppliedConfigurationOwnershipSnapshot(approval.Scope, approval.Snapshot, now,
            [new(new(root, first, owner), ConfigurationSourceFamily.DotNet),
             new(new(root, second, owner), ConfigurationSourceFamily.Hosting),
             new(new(root, conflicted, owner), ConfigurationSourceFamily.DotNet),
             new(new(root, conflicted, rival), ConfigurationSourceFamily.DotNet),
             new(new(outside, first, rival), ConfigurationSourceFamily.Java)]);
        int reads = 0;
        ValueTask<SuppliedConfigurationOwnershipSnapshot?> Supply(ApprovedConfigurationOwnershipScope _, CancellationToken token)
        {
            token.ThrowIfCancellationRequested();
            reads++;
            return ValueTask.FromResult<SuppliedConfigurationOwnershipSnapshot?>(input);
        }

        var blank = new ScopedConfigurationOwnershipCollector(approval with { ApprovedRoots = [] }, Supply, clock);
        check((await blank.CollectAsync(default)).Status == RunStatus.Skipped && reads == 0,
            "An absent configuration-root selection cannot call the supplied provider.");
        var collector = new ScopedConfigurationOwnershipCollector(approval, Supply, clock);
        roots[0] = outside;
        var scan = await new Scanner(new CollectorRegistry([collector]), clock)
            .ScanAsync("fixture-machine", "custom", [collector.Descriptor], default);
        var rows = scan.Runs.Single().Result.Observations;
        check(rows.Count(row => row is { Field: "reportOwner", Value: "Owner 1" }) == 2 &&
            rows.Any(row => row is { Field: "reportOwner", Value: null, ValueStatus: "Unresolved" }) &&
            rows.Any(row => row is { Field: "ownershipState", Value: "Ambiguous" }) &&
            rows.Any(row => row is { Field: "excludedClaimCount", Value: 1 }) &&
            rows.All(row => row.Value is not "Java"),
            "Two sources can share a report-local owner, but conflicting and foreign claims stay unresolved or excluded.");

        var folder = Directory.CreateTempSubdirectory("emi-approved-config-ownership-");
        try
        {
            ReportWriter.Write(scan, folder);
            var report = ReportValidator.LoadSnapshot(folder);
            string html = File.ReadAllText(Path.Combine(folder.FullName, "index.html"));
            string json = File.ReadAllText(Path.Combine(folder.FullName, "summary.json"));
            check(report is { Validation.Valid: true, Classification: DataClassification.Restricted } &&
                html.Contains("Ambiguous", StringComparison.Ordinal) && json.Contains("Owner 1", StringComparison.Ordinal) &&
                new[] {approval.Scope, approval.Snapshot, root, outside, first, second, conflicted, owner, rival}
                    .SelectMany(id => new[] {id.ToString(), id.ToString("N")}).All(token =>
                        !html.Contains(token, StringComparison.OrdinalIgnoreCase) && !json.Contains(token, StringComparison.OrdinalIgnoreCase)),
                "Standard restricted HTML/JSON retain scoped ownership without the original root, source or owner keys.");
        }
        finally { folder.Delete(recursive: true); }

        var original = input;
        var empty = Guid.NewGuid();
        var denied = Guid.NewGuid();
        var missing = Guid.NewGuid();
        var invalidClaims = Guid.NewGuid();
        var ambiguous = Guid.NewGuid();
        const ConfigurationRootEvidenceState enumerated = ConfigurationRootEvidenceState.Enumerated;
        var rootApproval = approval with { ApprovedRoots = [root, empty, denied, missing, invalidClaims, ambiguous] };
        input = original with
        {
            Claims = [.. original.Claims, new(new(invalidClaims, Guid.Empty, owner), ConfigurationSourceFamily.Hosting)],
            RootEvidence = [new(root, now, enumerated), new(empty, now, enumerated),
                new(denied, now, ConfigurationRootEvidenceState.AccessDenied), new(invalidClaims, now, enumerated),
                new(ambiguous, now, enumerated), new(ambiguous, now, ConfigurationRootEvidenceState.Unsupported),
                new(outside, now, enumerated)]
        };
        var coverageCollector = new ScopedConfigurationOwnershipCollector(rootApproval, Supply, clock);
        var coverageScan = await new Scanner(new CollectorRegistry([coverageCollector]), clock)
            .ScanAsync("fixture-machine", "custom", [coverageCollector.Descriptor], default);
        var coverageRows = coverageScan.Runs.Single().Result.Observations;
        check(coverageRows.Where(row => row.Field == "rootEvidence").Select(row => row.Value).SequenceEqual(
                new object[] { "SourcesReported", "NoSourcesReported", "NotAccessible", "NotCollected",
                    "IncompleteSourceClaims", "ConflictingRootEvidence" }) &&
            coverageRows.Any(row => row is { Field: "excludedRootCoverageCount", Value: 1 }) &&
            coverageRows.Count(row => row is { Field: "reportOwner", Value: "Owner 1" }) == 2,
            "Explicit empty, denied, missing, invalid claims and conflicting root coverage remain distinct from ownership.");
        var coverageFolder = Directory.CreateTempSubdirectory("emi-approved-config-root-coverage-");
        try
        {
            ReportWriter.Write(coverageScan, coverageFolder);
            foreach (string file in new[] { "index.html", "summary.json" })
            {
                string rendered = File.ReadAllText(Path.Combine(coverageFolder.FullName, file));
                check(ReportValidator.LoadSnapshot(coverageFolder) is { Validation.Valid: true, Classification: DataClassification.Restricted } &&
                    rendered.Contains("NoSourcesReported", StringComparison.Ordinal) &&
                    rootApproval.ApprovedRoots.All(id => !rendered.Contains(id.ToString(), StringComparison.OrdinalIgnoreCase) &&
                        !rendered.Contains(id.ToString("N"), StringComparison.OrdinalIgnoreCase)),
                    "Standard reports preserve coverage states without emitting root tokens.");
            }
        }
        finally { coverageFolder.Delete(recursive: true); }

        input = input with { RootEvidence = [new(root, approval.StartsAt.AddSeconds(-1), enumerated)] };
        check((await coverageCollector.CollectAsync(default)).Observations.Any(row =>
            row is { Entity: "configuration.reportRoot.1", Field: "rootEvidence", Value: "InvalidRootEvidence" }),
            "Too-early evidence is not treated as an observed root.");
        input = input with { RootEvidence = Enumerable.Repeat(new SuppliedConfigurationRootCoverage(root, now, enumerated),
            ConfigurationSourceOwnership.MaximumClaims + 1).ToArray() };
        var over = await coverageCollector.CollectAsync(default);
        check(over.Observations.Any(row => row is { Field: "rootEvidence", Value: "OutsideSourceBudget" }) &&
            over.Observations.Any(row => row is { Field: "reportOwner", Value: "Owner 1" }),
            "An oversized root-coverage stream does not erase independently valid source ownership.");

        input = original with { Snapshot = Guid.NewGuid() };
        check((await collector.CollectAsync(default)) is { ErrorCode: "ConfigurationOwnershipSnapshotMismatch", Observations.Count: 0 },
            "A foreign configuration ownership snapshot cannot produce report values.");
        input = original with { Claims = Enumerable.Repeat(original.Claims[0],
            ConfigurationSourceOwnership.MaximumClaims + 1).ToArray() };
        check((await collector.CollectAsync(default)) is { ErrorCode: "ConfigurationOwnershipLimitExceeded", Observations.Count: 0 },
            "An excessive supplied claim count cannot produce an apparent empty scan.");
        var sharedMarker = Guid.NewGuid();
        input = original with
        {
            SourceMarkers =
            [
                new(new(root, Guid.NewGuid(), owner), "APPSETTINGS.Production.JSON", now),
                new(new(root, Guid.NewGuid(), null), "application.properties", now),
                new(new(root, sharedMarker, owner), "web.config", now),
                new(new(root, sharedMarker, rival), "web.config", now),
                new(new(outside, Guid.NewGuid(), owner), "php.ini", now),
                new(new(root, Guid.NewGuid(), owner), "php.ini", approval.StartsAt.AddTicks(-1)),
                new(new(root, Guid.NewGuid(), owner), "php.ini", now.AddTicks(1)),
                new(new(root, Guid.NewGuid(), owner), "fixture-canary/appsettings.json", now),
                new(new(root, Guid.NewGuid(), owner), "unknown-canary.ini", now)
            ]
        };
        var markerScan = await new Scanner(new CollectorRegistry([collector]), clock)
            .ScanAsync("fixture-machine", "custom", [collector.Descriptor], default);
        var markerRows = markerScan.Runs.Single().Result.Observations;
        string Entity(string family) => markerRows.Single(row => row.Field == "sourceFamily" && Equals(row.Value, family)).Entity;
        check(markerRows.Count(row => row is { Field: "sourceFamily", Value: "DotNet" }) >= 2 &&
            markerRows.Any(row => row.Entity == Entity("Java") && row is { Field: "ownershipState", Value: "Unresolved" }) &&
            markerRows.Count(row => row is { Field: "ownershipState", Value: "Ambiguous" }) == 2 &&
            markerRows.Any(row => row is { Field: "rejectedSourceMarkerCount", Value: 3 }) &&
            markerRows.Any(row => row is { Field: "unrecognizedSourceMarkerCount", Value: 2 }) &&
            markerRows.All(row => row.Value is not "Php"),
            "Scoped lexical markers identify known families without accepting stale, future, foreign or non-leaf input.");
        var markerFolder = Directory.CreateTempSubdirectory("emi-approved-config-markers-");
        try
        {
            ReportWriter.Write(markerScan, markerFolder);
            check(ReportValidator.LoadSnapshot(markerFolder).Validation.Valid &&
                new[] { "index.html", "summary.json" }.All(file =>
                {
                    var value = File.ReadAllText(Path.Combine(markerFolder.FullName, file));
                    return value.Contains("unrecognizedSourceMarkerCount", StringComparison.Ordinal) &&
                        !value.Contains("canary", StringComparison.OrdinalIgnoreCase) &&
                        !value.Contains("application.properties", StringComparison.OrdinalIgnoreCase) &&
                        !value.Contains(sharedMarker.ToString("N"), StringComparison.OrdinalIgnoreCase);
                }), "Restricted reports expose marker classification but never marker filenames, paths or source IDs.");
        }
        finally { markerFolder.Delete(recursive: true); }

        input = original with { SourceMarkers = Enumerable.Repeat(
            new SuppliedConfigurationSourceMarker(new(root, first, owner), "web.config", now),
            ConfigurationSourceOwnership.MaximumClaims - original.Claims.Count + 1).ToArray() };
        var markerOverflow = await collector.CollectAsync(default);
        check(markerOverflow.Observations.Any(row => row is { Field: "sourceMarkerCoverage", Value: "OutsideSourceBudget" }) &&
            markerOverflow.Observations.Any(row => row is { Field: "reportOwner", Value: "Owner 1" }) &&
            markerOverflow.Observations.All(row => row.Field != "unrecognizedSourceMarkerCount"),
            "An oversized marker stream preserves independent normalized source claims under the shared budget.");

        input = original;
        var late = new ScopedConfigurationOwnershipCollector(approval with { ApprovedRoots = [root] }, (request, token) =>
        {
            clock.Utc = approval.ExpiresAt;
            return Supply(request, token);
        }, clock);
        check((await late.CollectAsync(default)) is { ErrorCode: "ConfigurationOwnershipScopeExpired", Observations.Count: 0 },
            "Scope expiry during collection prevents exporting supplied ownership evidence.");
    }

    private static async Task CheckScopedDiscoveryAsync(Action<bool, string> check)
    {
        var at = new DateTimeOffset(2026, 12, 10, 5, 0, 0, TimeSpan.Zero);
        var clock = new OwnershipFixtureClock(at);
        var roots = Enumerable.Range(0, 8).Select(_ => Guid.NewGuid()).ToArray();
        var approval = new ApprovedConfigurationOwnershipScope(Guid.NewGuid(), Guid.NewGuid(),
            at.AddMinutes(-1), at.AddMinutes(1), roots);
        var source = Guid.NewGuid();
        var owner = Guid.NewGuid();
        List<Guid> visited = [];
        ValueTask<SuppliedConfigurationRootDiscovery?> Probe(ConfigurationMetadataProbeRequest request,
            CancellationToken token)
        {
            token.ThrowIfCancellationRequested();
            visited.Add(request.Root);
            if (request.Scope != approval.Scope || request.Snapshot != approval.Snapshot ||
                request.ExpiresAt != approval.ExpiresAt || request.EntryLimit != 256)
                throw new InvalidOperationException("The probe request did not carry exact scope.");
            int index = Array.IndexOf(roots, request.Root);
            var marker = new SuppliedConfigurationSourceMarker(new(request.Root, source, owner), "appsettings.json", at);
            SuppliedConfigurationRootDiscovery result = new(request.Scope, request.Snapshot, request.Root, at,
                ConfigurationRootEvidenceState.Enumerated, [marker]);
            return index switch
            {
                1 => throw new UnauthorizedAccessException(),
                2 => throw new NotSupportedException(),
                3 => ValueTask.FromResult<SuppliedConfigurationRootDiscovery?>(result with { Root = Guid.NewGuid() }),
                4 => ValueTask.FromResult<SuppliedConfigurationRootDiscovery?>(result with
                    { Candidates = Enumerable.Repeat(marker, request.EntryLimit + 1).ToArray() }),
                5 => ValueTask.FromResult<SuppliedConfigurationRootDiscovery?>(result with { Candidates = [] }),
                6 => ValueTask.FromResult<SuppliedConfigurationRootDiscovery?>(null),
                7 => ValueTask.FromResult<SuppliedConfigurationRootDiscovery?>(result with
                    { Candidates = [marker with { Source = marker.Source with { RootKey = roots[0] } }] }),
                _ => ValueTask.FromResult<SuppliedConfigurationRootDiscovery?>(result)
            };
        }

        var unapproved = ScopedConfigurationOwnershipCollector.ForDiscovery(approval with { ApprovedRoots = [] },
            Probe, clock);
        check((await unapproved.CollectAsync(default)).Status == RunStatus.Skipped && visited.Count == 0,
            "Discovery never invokes a provider without explicitly approved roots.");
        var collector = ScopedConfigurationOwnershipCollector.ForDiscovery(approval, Probe, clock);
        var scan = await new Scanner(new CollectorRegistry([collector]), clock)
            .ScanAsync("fixture-machine", "custom", [collector.Descriptor], default);
        var rows = scan.Runs.Single().Result.Observations;
        check(visited.SequenceEqual(roots) && rows.Count(row => row is { Field: "sourceFamily", Value: "DotNet" }) == 1 &&
            rows.Any(row => row is { Field: "ownershipState", Value: "Owned" }),
            "The scanner discovers candidates through opaque approved roots only, scoped and bounded per callback.");
        check(rows.Where(row => row.Field == "rootEvidence").Select(row => row.Value).SequenceEqual(
                new object[] { "SourcesReported", "NotAccessible", "NotSupported", "InvalidRootEvidence",
                    "OutsideSourceBudget", "NoSourcesReported", "NotCollected", "InvalidRootEvidence" }),
            "Provider denial, unsupported, foreign, over-budget, empty and missing roots remain independent.");

        var many = Enumerable.Range(0, 17).Select(_ => Guid.NewGuid()).ToArray();
        int calls = 0;
        var bounded = ScopedConfigurationOwnershipCollector.ForDiscovery(approval with { ApprovedRoots = many },
            (request, _) =>
            {
                calls++;
                var marker = new SuppliedConfigurationSourceMarker(new(request.Root, Guid.NewGuid(), null), "unknown.ini", at);
                return ValueTask.FromResult<SuppliedConfigurationRootDiscovery?>(new(request.Scope, request.Snapshot,
                    request.Root, at, ConfigurationRootEvidenceState.Enumerated,
                    Enumerable.Repeat(marker, request.EntryLimit).ToArray()));
            }, clock);
        var budget = await bounded.CollectAsync(default);
        check(calls == 16 && budget.Observations.Any(row => row is
            { Entity: "configuration.reportRoot.17", Field: "rootEvidence", Value: "OutsideSourceBudget" }),
            "Discovery does not invoke further root providers after using the entire scan marker budget.");

        using var cts = new CancellationTokenSource();
        var cancelled = ScopedConfigurationOwnershipCollector.ForDiscovery(approval, (request, _) =>
        {
            cts.Cancel();
            return ValueTask.FromResult<SuppliedConfigurationRootDiscovery?>(null);
        }, clock);
        bool didCancel = false;
        try { await cancelled.CollectAsync(cts.Token); }
        catch (OperationCanceledException) { didCancel = true; }
        check(didCancel, "Discovery honors cancellation before processing or moving to the next root.");
    }

    private static async Task CheckCredentialHandlingAsync(Action<bool, string> check)
    {
        var now = new DateTimeOffset(2026, 12, 10, 5, 0, 0, TimeSpan.Zero);
        var clock = new OwnershipFixtureClock(now);
        var root = Guid.NewGuid();
        var unknown = Guid.NewGuid();
        var first = Guid.NewGuid();
        var second = Guid.NewGuid();
        var third = Guid.NewGuid();
        var owner = Guid.NewGuid();
        var approval = new ApprovedConfigurationOwnershipScope(Guid.NewGuid(), Guid.NewGuid(),
            now.AddMinutes(-1), now.AddMinutes(1), [root]);
        SuppliedCredentialHandlingClaim[] claims =
        [
            new(root, first, CredentialFieldCategory.Password, CredentialStorageCategory.Hash,
                CredentialEvidenceBasis.ReviewedStorageContract, now),
            new(root, second, CredentialFieldCategory.Password, CredentialStorageCategory.Hash,
                CredentialEvidenceBasis.FormatOnly, now),
            new(root, first, CredentialFieldCategory.ConnectionString, CredentialStorageCategory.SecretReference,
                CredentialEvidenceBasis.ApprovedSourceDeclaration, now),
            new(root, second, CredentialFieldCategory.ConnectionString, CredentialStorageCategory.NoInlineCredential,
                CredentialEvidenceBasis.ReviewedStorageContract, now),
            new(root, first, CredentialFieldCategory.UserName, CredentialStorageCategory.Plaintext,
                CredentialEvidenceBasis.ApprovedSourceDeclaration, now),
            new(root, first, CredentialFieldCategory.UserName, CredentialStorageCategory.Plaintext,
                CredentialEvidenceBasis.ApprovedSourceDeclaration, now),
            new(root, second, CredentialFieldCategory.UserName, CredentialStorageCategory.Encrypted,
                CredentialEvidenceBasis.Unknown, now),
            new(root, third, CredentialFieldCategory.Password, CredentialStorageCategory.Hash,
                CredentialEvidenceBasis.ReviewedStorageContract, now),
            new(root, third, CredentialFieldCategory.Password, CredentialStorageCategory.Plaintext,
                CredentialEvidenceBasis.ApprovedSourceDeclaration, now),
            new(root, unknown, CredentialFieldCategory.Password, CredentialStorageCategory.Plaintext,
                CredentialEvidenceBasis.ApprovedSourceDeclaration, now),
            new(root, first, CredentialFieldCategory.ConnectionString, CredentialStorageCategory.Plaintext,
                CredentialEvidenceBasis.ApprovedSourceDeclaration, now.AddTicks(1))
        ];

        var input = new SuppliedConfigurationOwnershipSnapshot(approval.Scope, approval.Snapshot, now,
            [new(new(root, first, owner), ConfigurationSourceFamily.DotNet),
             new(new(root, second, owner), ConfigurationSourceFamily.Hosting),
             new(new(root, third, null), ConfigurationSourceFamily.DotNet)])
        {
            CredentialHandling = claims
        };
        async Task<ScanReport> Scan(bool include, SuppliedConfigurationOwnershipSnapshot supplied)
        {
            var collector = new ScopedConfigurationOwnershipCollector(
                approval with { IncludeCredentialHandlingEvidence = include },
                (_, _) => ValueTask.FromResult<SuppliedConfigurationOwnershipSnapshot?>(supplied), clock);
            return await new Scanner(new CollectorRegistry([collector]), clock)
                .ScanAsync("fixture-machine", "custom", [collector.Descriptor], default);
        }

        static bool Has(ScanReport report, string field, object value) => report.Runs.Single().Result.Observations
            .Any(row => row.Field == field && Equals(row.Value, value));
        var notApproved = await Scan(false, input);
        check(notApproved.Runs.Single().Result.Observations.All(row =>
            !row.Entity.StartsWith("configuration.credentialHandling", StringComparison.Ordinal)),
            "A supplied handling classification cannot opt itself in.");
        var report = await Scan(true, input);
        check(Has(report, "HashConfirmedBySuppliedContractCount", 1) && Has(report, "HashNotConfirmedCount", 1) &&
            Has(report, "SecretReferenceReportedCount", 1) && Has(report, "NoInlineCredentialReportedCount", 1),
            "Only reviewed contract metadata confirms a hash; shape alone and an external reference are different.");
        check(Has(report, "PlaintextReportedCount", 1) && Has(report, "UnknownCount", 1) &&
            Has(report, "ConflictingEvidenceCount", 1) && Has(report, "rejectedClaimCount", 2) &&
            !Has(report, "EncryptedReportedCount", 1),
            "Equivalent handling claims collapse and conflicting, unknown, foreign or future claims are not promoted.");
        var missing = await Scan(true, input with { CredentialHandling = null });
        var oversize = await Scan(true, input with { CredentialHandling = Enumerable.Repeat(claims[0], 257).ToArray() });
        check(Has(missing, "evidenceCoverage", "NotCollected") && Has(oversize, "evidenceCoverage", "OutsideSourceBudget") &&
            Has(oversize, "sourceFamily", "DotNet") && !Has(oversize, "HashConfirmedBySuppliedContractCount", 1),
            "Missing or oversized classifications do not imply absence and cannot erase independent source evidence.");

        var destination = Directory.CreateTempSubdirectory("emi-handling-classifications-");
        try
        {
            ReportWriter.Write(report, destination);
            check(ReportValidator.LoadSnapshot(destination).Validation.Valid &&
                new[] { "index.html", "summary.json" }.All(file =>
                {
                    var serialized = File.ReadAllText(Path.Combine(destination.FullName, file));
                    return serialized.Contains("HashNotConfirmedCount", StringComparison.Ordinal) &&
                        !serialized.Contains("Password=", StringComparison.OrdinalIgnoreCase) &&
                        new[] { root, first, second, third, unknown, owner }.All(id =>
                            !serialized.Contains(id.ToString("D"), StringComparison.OrdinalIgnoreCase) &&
                            !serialized.Contains(id.ToString("N"), StringComparison.OrdinalIgnoreCase));
                }), "Standard offline bundles expose classification counts, never account or source values and IDs.");
        }
        finally { destination.Delete(recursive: true); }
    }

    private sealed class OwnershipFixtureClock(DateTimeOffset utc) : TimeProvider
    {
        public DateTimeOffset Utc { get; set; } = utc;
        public override DateTimeOffset GetUtcNow() => Utc;
    }

}
