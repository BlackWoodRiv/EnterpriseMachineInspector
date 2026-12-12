using EMI.Application;
using EMI.Application.Analysis;
using EMI.Domain;
using EMI.Reporting;
using EMI.Infrastructure.Windows.Collectors;
using System.Security.Cryptography;

internal static class ScopedFileHashTests
{
    internal static async Task RunAsync(Action<bool, string> check)
    {
        CheckNativeHash(check);
        var now = new DateTimeOffset(2026, 12, 10, 5, 0, 0, TimeSpan.Zero);
        var scope = new ApprovedFileIdentityScope(Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(),
            Guid.NewGuid(), now.AddHours(-1), now.AddMinutes(1)) { SuppliedHashByteLimit = 12 };
        var clock = new FixedClock(now);
        const SuppliedFileMetadataCoverage observed = SuppliedFileMetadataCoverage.Observed;
        string digest = new('a', 64);
        var stamp = new SuppliedFileHashStamp(Guid.NewGuid(), 12, now.AddMinutes(-1));
        var sample = new SuppliedFileHashSample(stamp, stamp with { ObservedAt = now }, digest);
        var first = new SuppliedFileMetadataFact<SuppliedFileHashSample>(scope.Scope, scope.Snapshot, scope.Root,
            scope.FirstEntry, now, observed, sample);
        var second = first with { Entry = scope.SecondEntry };
        var acl = new SuppliedFileMetadataFact<SuppliedFileAclShape>(scope.Scope, scope.Snapshot, scope.Root,
            scope.FirstEntry, now, observed, SuppliedFileAclShape.ExplicitEntriesOnly);
        var inputs = new SuppliedFileIdentityInputs(FirstAcl: acl) { FirstHash = first, SecondHash = second };
        ValueTask<SuppliedFileIdentityInputs> Supply(ApprovedFileIdentityScope _, CancellationToken ct)
        {
            ct.ThrowIfCancellationRequested();
            return ValueTask.FromResult(inputs);
        }

        var disabled = await new ScopedFileIdentityCollector(scope with { SuppliedHashByteLimit = null }, Supply, clock)
            .CollectAsync(default);
        check(!disabled.Observations.Any(x => x.Field.StartsWith("hash", StringComparison.Ordinal)),
            "Approval for file identification alone does not permit supplied hash analysis.");
        var invalid = await new ScopedFileIdentityCollector(scope with { SuppliedHashByteLimit = long.MaxValue }, Supply, clock)
            .CollectAsync(default);
        check(invalid.Observations.Any(x => x.Field == "hashComparison" && Equals(x.Value, "InvalidHashApproval")) &&
              invalid.Observations.All(x => x.Field != "hashCoverage"), "Invalid hash limits suppress all pair evidence.");

        var old = sample with { Before = stamp with { ObservedAt = now.AddMinutes(-12) },
            After = stamp with { ObservedAt = now.AddMinutes(-11) } };
        var collector = new ScopedFileIdentityCollector(scope, Supply, clock);
        foreach (var (candidate, coverage, comparison) in new (SuppliedFileMetadataFact<SuppliedFileHashSample>?, string, string)[]
        {
            (second with { Value = sample with { Sha256 = digest.ToUpperInvariant() } }, "StableSuppliedDigest", "MatchingSuppliedDigests"),
            (second with { Value = sample with { Sha256 = new('b', 64) } }, "StableSuppliedDigest", "DifferentSuppliedDigests"),
            (second with { Value = sample with { After = sample.After with { Version = Guid.NewGuid() } } }, "ObservedChange", "NotComparable"),
            (second with { Value = sample with { After = sample.After with { SizeBytes = 11 } } }, "ObservedChange", "NotComparable"),
            (second with { Value = sample with { Before = stamp with { SizeBytes = 13 }, After = sample.After with { SizeBytes = 13 } } }, "OutsideByteBudget", "NotComparable"),
            (second with { Value = sample with { Sha256 = new('g', 64) } }, "InvalidEvidence", "NotComparable"),
            (second with { Value = sample with { After = sample.After with { ObservedAt = now.AddSeconds(1) } } }, "InvalidEvidence", "NotComparable"),
            (second with { Value = old }, "StableSuppliedDigest", "OutsideComparisonWindow"),
            (second with { Value = old with { After = stamp with { ObservedAt = now.AddMinutes(-10) } } },
                "StableSuppliedDigest", "MatchingSuppliedDigests"),
            (second with { Value = old with { After = stamp with { ObservedAt = now.AddMinutes(-10).AddTicks(-1) } } },
                "StableSuppliedDigest", "OutsideComparisonWindow"),
            (second with { CapturedAt = now.AddMinutes(-10), Value = old }, "StableSuppliedDigest", "OutsideComparisonWindow"),
            (second with { CapturedAt = now.AddMinutes(-11), Value = old }, "StableSuppliedDigest", "OutsideComparisonWindow"),
            (second with { Root = Guid.NewGuid() }, "ScopeMismatch", "NotComparable"),
            (second with { Coverage = SuppliedFileMetadataCoverage.AccessDenied, Value = null }, "NotAccessible", "NotComparable"),
            (second with { Coverage = SuppliedFileMetadataCoverage.Unsupported, Value = null }, "NotSupported", "NotComparable"),
            (null, "NotCollected", "NotComparable")
        })
        {
            inputs = inputs with { SecondHash = candidate };
            var result = await collector.CollectAsync(default);
            check(result.Observations.Where(x => x.Field == "hashCoverage").Select(x => x.Value)
                      .SequenceEqual(new object[] { "StableSuppliedDigest", coverage }) &&
                  result.Observations.Any(x => x.Field == "hashComparison" && Equals(x.Value, comparison)) &&
                  result.Observations.Any(x => x.Field == "aclShape" && Equals(x.Value, "ExplicitEntriesOnly")),
                "Scope, before/after stability and byte budget gate digest comparison independently of ACL.");
        }

        var parserSample = new SuppliedFileParserSample(ConfigurationArtifactFormat.JsonSettings,
            """{"fixtureSecretKey":"fixtureSecretValue"}"""u8.ToArray());
        var firstParser = new SuppliedFileMetadataFact<SuppliedFileParserSample>(scope.Scope, scope.Snapshot,
            scope.Root, scope.FirstEntry, now, observed, parserSample);
        var secondParser = firstParser with { Entry = scope.SecondEntry };
        inputs = inputs with { SecondHash = second, FirstParser = firstParser, SecondParser = secondParser };
        var withoutParser = await collector.CollectAsync(default);
        check(withoutParser.Observations.All(x => x.Field != "parserOutcome"),
            "Hash approval does not enable parsing.");

        var parserCollector = new ScopedFileIdentityCollector(scope with { SuppliedParserByteLimit = 64 }, Supply, clock);
        var invalidParser = await new ScopedFileIdentityCollector(scope with { SuppliedParserByteLimit = int.MaxValue },
            (providerScope, ct) =>
            {
                check(providerScope.SuppliedParserByteLimit is null, "Invalid parser limits are withheld from the provider.");
                return Supply(providerScope, ct);
            }, clock).CollectAsync(default);
        check(invalidParser.Observations.Single(x => x.Field == "parserOutcome").ValueStatus == "InvalidParserApproval" &&
            invalidParser.Observations.Any(x => x.Field == "hashComparison" && Equals(x.Value, "MatchingSuppliedDigests")),
            "Invalid parser approval leaves hash comparison available.");

        foreach (var (candidate, status, outcome) in new (SuppliedFileMetadataFact<SuppliedFileParserSample>?, string, string?)[]
        {
            (secondParser, "Present", "Observed"),
            (secondParser with { Value = parserSample with { Bytes = "{"u8.ToArray() } }, "Present", "Malformed"),
            (secondParser with { Value = parserSample with { Bytes = new byte[65] } }, "Present", "LimitExceeded"),
            (secondParser with { Value = parserSample with { Format = (ConfigurationArtifactFormat)999 } }, "InvalidEvidence", null),
            (secondParser with { Snapshot = Guid.NewGuid() }, "ScopeMismatch", null),
            (secondParser with { CapturedAt = now.AddSeconds(1) }, "OutsideCaptureWindow", null),
            (secondParser with { Coverage = SuppliedFileMetadataCoverage.AccessDenied, Value = null }, "NotAccessible", null),
            (null, "NotCollected", null)
        })
        {
            inputs = inputs with { SecondParser = candidate };
            var result = await parserCollector.CollectAsync(default);
            check(result.Observations.Where(x => x.Field == "parserOutcome").Select(x => (x.ValueStatus, x.Value))
                      .SequenceEqual(new (string, object?)[] { ("Present", "Observed"), (status, outcome) }) &&
                  result.Observations.Any(x => x.Field == "hashComparison" && Equals(x.Value, "MatchingSuppliedDigests")),
                "Per-entry parser outcomes preserve the independent hash result and other parser evidence.");
        }

        inputs = inputs with { SecondParser = secondParser with { Value = parserSample with { Bytes = "{"u8.ToArray() } } };
        collector = parserCollector;
        var scan = await new Scanner(new CollectorRegistry([collector]), clock)
            .ScanAsync("fixture-machine", "custom", [collector.Descriptor], default);
        var folder = Directory.CreateTempSubdirectory("emi-supplied-hash-report-");
        try
        {
            ReportWriter.Write(scan, folder);
            var report = ReportValidator.LoadSnapshot(folder);
            foreach (string file in new[] { "index.html", "summary.json" })
            {
                string rendered = File.ReadAllText(Path.Combine(folder.FullName, file));
                check(report is { Validation.Valid: true, Classification: DataClassification.Restricted } &&
                    rendered.Contains("MatchingSuppliedDigests", StringComparison.Ordinal) &&
                    rendered.Contains("Malformed", StringComparison.Ordinal) &&
                    !rendered.Contains("fixtureSecretKey", StringComparison.Ordinal) &&
                    !rendered.Contains("fixtureSecretValue", StringComparison.Ordinal) &&
                    !rendered.Contains(digest, StringComparison.OrdinalIgnoreCase) &&
                    !rendered.Contains(stamp.Version.ToString(), StringComparison.OrdinalIgnoreCase),
                    "Restricted standard output exports only digest conclusions, not evidence tokens.");
            }
        }
        finally { folder.Delete(recursive: true); }
    }

    private static void CheckNativeHash(Action<bool, string> check)
    {
        var now = new DateTimeOffset(2026, 12, 12, 0, 0, 0, TimeSpan.Zero);
        var stamp = new WindowsApprovedFileHash.Stamp(3, now.UtcDateTime, now.UtcDateTime);
        using var input = new MemoryStream(new byte[] { 1, 2, 3 });
        var sample = WindowsApprovedFileHash.Capture(input, () => stamp, default);
        check(sample is { Coverage: "StableDoubleRead", Digest.Length: 32 } &&
            CryptographicOperations.FixedTimeEquals(sample.Digest!, SHA256.HashData(new byte[] { 1, 2, 3 })),
            "Two bounded matching passes produce a digest only for internal comparison");
        CryptographicOperations.ZeroMemory(sample.Digest!);
        int reads = 0;
        var changed = WindowsApprovedFileHash.Capture(input, () =>
        {
            if (++reads == 2) { input.Position = 0; input.WriteByte(9); }
            return stamp;
        }, default);
        check(changed is { Coverage: "ObservedChange", Digest: null },
            "Same-length mutation with unchanged metadata is detected by the second pass");
        check(WindowsApprovedFileHash.Capture(input, () => stamp with { Length = 2 }, default)
                is { Coverage: "ObservedChange", Digest: null } &&
            WindowsApprovedFileHash.Capture(input, () => stamp with { Length = WindowsApprovedFileHash.MaximumBytes + 1L }, default)
                is { Coverage: "OutsideByteBudget", Digest: null },
            "Length change and oversized input cannot yield a comparable digest");
        reads = 0;
        check(WindowsApprovedFileHash.Capture(input, () => ++reads == 1 ? stamp :
                stamp with { Modified = stamp.Modified.AddSeconds(1) }, default) is { Coverage: "ObservedChange", Digest: null },
            "Timestamp change suppresses digest even when contents match");
        var first = new WindowsExplicitDataText.Selection(@"D:\Fixture", "a.json", InferenceInput.Json);
        var second = first with { Name = "b.json" };
        var operation = Guid.NewGuid();
        var requests = new[] { WindowsApprovedFileHash.Request(operation, first), WindowsApprovedFileHash.Request(operation, second) };
        var clock = new FixedClock(now);
        ScanOperationConsent Consent(IEnumerable<OperationRequest> selected) => new(operation,
            selected.Select(request => new OperationApproval(Guid.NewGuid(), request.Scope, request.Budget, now, now.AddMinutes(1))), clock);
        int calls = 0;
        byte[] digest = SHA256.HashData(new byte[] { 1, 2, 3 });
        var denied = WindowsApprovedFileHash.ReadPairCore(Consent(requests.Take(1)), operation, first, second, default,
            (_, _) => { calls++; return new("StableDoubleRead", digest); });
        check(calls == 1 && digest.All(value => value == 0) &&
            denied.Observations.Any(r => r is { Field: "hashCoverage", Value: "HashConsentRequiresConsent" }) &&
            denied.Observations.Any(r => r is { Field: "hashComparison", Value: "NotComparable" }),
            "The exact per-file approval gates I/O and clears retained digest on denial");
        var both = WindowsApprovedFileHash.ReadPairCore(Consent(requests), operation, first, second, default,
            (_, _) => new("StableDoubleRead", SHA256.HashData(new byte[] { 1, 2, 3 })));
        check(both.Observations.Any(r => r is { Field: "hashComparison", Value: "MatchingObservedDigests" }) &&
            both.Observations.All(r => r.Value is string && r.Classification == DataClassification.Restricted),
            "Only the restricted digest comparison, never raw hash bytes, is exported");
        var failures = WindowsApprovedFileHash.ReadPairCore(Consent(requests), operation, first, second, default,
            (selection, _) => selection == first ? throw new FileNotFoundException() : throw new UnauthorizedAccessException());
        check(failures.Observations.Any(r => r is { Field: "hashCoverage", Value: "Missing" }) &&
            failures.Observations.Any(r => r is { Field: "hashCoverage", Value: "NotAccessible" }) &&
            failures.Observations.Any(r => r is { Field: "hashComparison", Value: "NotComparable" }),
            "Missing and denied evidence remain distinct");
        using var canceled = new CancellationTokenSource();
        canceled.Cancel();
        bool observedCancellation = false;
        try { _ = WindowsApprovedFileHash.Capture(input, () => stamp, canceled.Token); }
        catch (OperationCanceledException) { observedCancellation = true; }
        check(observedCancellation, "Canceled hash capture never reads the stream");
    }

    private sealed class FixedClock(DateTimeOffset utc) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => utc;
    }
}
