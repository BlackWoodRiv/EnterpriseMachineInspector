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
        input = original with { Snapshot = Guid.NewGuid() };
        check((await collector.CollectAsync(default)) is { ErrorCode: "ConfigurationOwnershipSnapshotMismatch", Observations.Count: 0 },
            "A foreign configuration ownership snapshot cannot produce report values.");
        input = original with { Claims = Enumerable.Repeat(original.Claims[0],
            ConfigurationSourceOwnership.MaximumClaims + 1).ToArray() };
        check((await collector.CollectAsync(default)) is { ErrorCode: "ConfigurationOwnershipLimitExceeded", Observations.Count: 0 },
            "An excessive supplied claim count cannot produce an apparent empty scan.");
        input = original;
        var late = new ScopedConfigurationOwnershipCollector(approval with { ApprovedRoots = [root] }, (request, token) =>
        {
            clock.Utc = approval.ExpiresAt;
            return Supply(request, token);
        }, clock);
        check((await late.CollectAsync(default)) is { ErrorCode: "ConfigurationOwnershipScopeExpired", Observations.Count: 0 },
            "Scope expiry during collection prevents exporting supplied ownership evidence.");
    }

    private sealed class OwnershipFixtureClock(DateTimeOffset utc) : TimeProvider
    {
        public DateTimeOffset Utc { get; set; } = utc;
        public override DateTimeOffset GetUtcNow() => Utc;
    }

}
