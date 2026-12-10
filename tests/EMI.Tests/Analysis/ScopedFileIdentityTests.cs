using EMI.Application;
using EMI.Application.Analysis;
using EMI.Domain;
using EMI.Reporting;

internal static class ScopedFileIdentityTests
{
    internal static async Task RunAsync(Action<bool, string> check)
    {
        var now = new DateTimeOffset(2026, 12, 10, 5, 0, 0, TimeSpan.Zero);
        var approval = new ApprovedFileIdentityScope(Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(),
            Guid.NewGuid(), Guid.NewGuid(), now.AddHours(-1), now.AddMinutes(1));
        var clock = new FixtureClock(now);
        const SuppliedFileMetadataCoverage observed = SuppliedFileMetadataCoverage.Observed;
        var identity = new SuppliedFileIdentity(Guid.NewGuid(), Guid.NewGuid());
        var first = new SuppliedFileMetadataFact<SuppliedFileIdentity>(approval.Scope, approval.Snapshot, approval.Root,
            approval.FirstEntry, now, observed, identity);
        var second = first with { Entry = approval.SecondEntry };
        var firstAcl = new SuppliedFileMetadataFact<SuppliedFileAclShape>(approval.Scope, approval.Snapshot, approval.Root,
            approval.FirstEntry, now, observed, SuppliedFileAclShape.IncludesInheritedEntries);
        var secondAcl = firstAcl with { Entry = approval.SecondEntry, Coverage = SuppliedFileMetadataCoverage.AccessDenied, Value = null };
        var supplied = new SuppliedFileIdentityInputs(first, second, firstAcl, secondAcl);
        int reads = 0;
        ValueTask<SuppliedFileIdentityInputs> Supply(ApprovedFileIdentityScope _, CancellationToken token)
        {
            token.ThrowIfCancellationRequested();
            reads++;
            return ValueTask.FromResult(supplied);
        }
        var invalid = new ScopedFileIdentityCollector(approval with { SecondEntry = approval.FirstEntry }, Supply, clock);
        check((await invalid.CollectAsync(default)).Status == RunStatus.Skipped && reads == 0,
            "An invalid supplied file pair does not invoke a provider.");

        var collector = new ScopedFileIdentityCollector(approval, Supply, clock);
        foreach (var (candidate, expected) in new (SuppliedFileMetadataFact<SuppliedFileIdentity>?, string)[]
        {
            (second, "SameSuppliedIdentity"),
            (second with { Value = identity with { Volume = Guid.NewGuid() } }, "DifferentSuppliedIdentity"),
            (second with { Value = identity with { Object = Guid.NewGuid() } }, "DifferentSuppliedIdentity"),
            (second with { Root = Guid.NewGuid() }, "NotComparable"),
            (second with { Entry = approval.FirstEntry }, "NotComparable"),
            (second with { CapturedAt = now.AddMinutes(-11) }, "OutsideComparisonWindow"),
            (second with { Value = identity with { Object = Guid.Empty } }, "NotComparable"),
            (null, "NotComparable")
        })
        {
            supplied = supplied with { SecondIdentity = candidate };
            var result = await collector.CollectAsync(default);
            check(result.Observations.Any(row => row.Field == "identityComparison" && Equals(row.Value, expected)) &&
                  result.Observations.Any(row => row is { Field: "aclShape", Value: "IncludesInheritedEntries" }) &&
                  result.Observations.Any(row => row is { Field: "aclShape", Value: null, ValueStatus: "NotAccessible" }),
                "Identity matches require both volume and object in scope; ACL observations remain independent.");
        }

        supplied = supplied with { SecondIdentity = second };
        var scan = await new Scanner(new CollectorRegistry([collector]), clock)
            .ScanAsync("fixture-machine", "custom", [collector.Descriptor], default);
        var folder = Directory.CreateTempSubdirectory("emi-approved-file-identity-");
        try
        {
            ReportWriter.Write(scan, folder);
            var report = ReportValidator.LoadSnapshot(folder);
            string html = File.ReadAllText(Path.Combine(folder.FullName, "index.html"));
            string json = File.ReadAllText(Path.Combine(folder.FullName, "summary.json"));
            check(report is { Validation.Valid: true, Classification: DataClassification.Restricted } &&
                html.Contains("SameSuppliedIdentity", StringComparison.Ordinal) &&
                json.Contains("IncludesInheritedEntries", StringComparison.Ordinal) &&
                new[] {approval.Scope, approval.Snapshot, approval.Root, approval.FirstEntry, approval.SecondEntry,
                    identity.Volume, identity.Object}.SelectMany(id => new[] {id.ToString(), id.ToString("N")}).All(token =>
                        !html.Contains(token, StringComparison.OrdinalIgnoreCase) && !json.Contains(token, StringComparison.OrdinalIgnoreCase)),
                "Standard restricted HTML/JSON contain comparisons and ACL shape without any file identifiers.");
        }
        finally { folder.Delete(recursive: true); }

        var late = new ScopedFileIdentityCollector(approval, (request, token) =>
        {
            clock.Utc = approval.ExpiresAt;
            return Supply(request, token);
        }, clock);
        check((await late.CollectAsync(default)) is { ErrorCode: "FileIdentityScopeExpired", Observations.Count: 0 },
            "Expiration during scope collection suppresses file identity and ACL observations.");
    }

    private sealed class FixtureClock(DateTimeOffset utc) : TimeProvider
    {
        public DateTimeOffset Utc { get; set; } = utc;
        public override DateTimeOffset GetUtcNow() => Utc;
    }
}
