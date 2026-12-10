using EMI.Application;
using EMI.Application.Analysis;
using EMI.Domain;
using EMI.Reporting;

internal static class ScopedDriverDeviceTests
{
    internal static async Task RunAsync(Action<bool, string> check)
    {
        var now = new DateTimeOffset(2026, 12, 10, 5, 0, 0, TimeSpan.Zero);
        var pair = new DriverDevicePair(Guid.NewGuid(), Guid.NewGuid());
        var pairs = new[] { pair };
        var scope = new ApprovedDriverDeviceScope(Guid.NewGuid(), Guid.NewGuid(), now.AddMinutes(-20), now.AddMinutes(1), pairs);
        var clock = new FixtureClock(now);
        const SuppliedDeviceEvidenceCoverage observed = SuppliedDeviceEvidenceCoverage.Observed;
        var device = new SuppliedDeviceClassSample(scope.Scope, scope.Snapshot, pair.Device, now, observed, SuppliedDeviceClass.Display);
        var association = new SuppliedDeviceDriverSample(scope.Scope, scope.Snapshot, pair, now, observed, true);
        var evidence = new SuppliedDriverDeviceInputs([device], [association]);
        int calls = 0;
        ValueTask<SuppliedDriverDeviceInputs> Supply(ApprovedDriverDeviceScope frozen, CancellationToken ct)
        {
            ct.ThrowIfCancellationRequested();
            check(frozen.Pairs.Count == 1 && frozen.Pairs[0] == pair, "Provider receives an immutable original approved pair.");
            calls++;
            return ValueTask.FromResult(evidence);
        }

        var denied = await new ScopedDriverDeviceCollector(scope with { Pairs = [pair, pair] }, Supply, clock).CollectAsync(default);
        check(denied is { Status: RunStatus.Skipped } && calls == 0, "Invalid device scope never reaches a provider.");
        var collector = new ScopedDriverDeviceCollector(scope, Supply, clock);
        pairs[0] = new(Guid.NewGuid(), Guid.NewGuid());

        foreach (var (candidate, coverage, comparison) in new (SuppliedDeviceDriverSample?, string, string)[]
        {
            (association, "Observed", "ReportedLinked"),
            (association with { Linked = false }, "Observed", "ReportedNoAssociationForPair"),
            (association with { Snapshot = Guid.NewGuid() }, "NotCollected", "MissingComparableEvidence"),
            (association with { ObservedAt = scope.StartsAt.AddSeconds(-1) }, "InvalidEvidence", "MissingComparableEvidence"),
            (association with { ObservedAt = now.AddMinutes(-11) }, "Observed", "OutsideComparisonWindow"),
            (association with { Coverage = SuppliedDeviceEvidenceCoverage.AccessDenied, Linked = null }, "AccessDenied", "MissingComparableEvidence"),
            (null, "NotCollected", "MissingComparableEvidence")
        })
        {
            evidence = evidence with { Associations = candidate is { } row ? [row] : [] };
            var result = await collector.CollectAsync(default);
            check(result.Status == RunStatus.Partial &&
                result.Observations.Any(x => x.Field == "driverLinkCoverage" && Equals(x.Value, coverage)) &&
                result.Observations.Any(x => x.Field == "comparisonStatus" && Equals(x.Value, comparison)) &&
                result.Observations.Any(x => x.Field == "deviceClass" && Equals(x.Value, "Display")),
                "Provider limitations do not remove independent device classes or imply an association.");
        }

        var oversizedClasses = Enumerable.Repeat(device, 257).ToArray();
        var oversizedLinks = Enumerable.Repeat(association, 257).ToArray();
        evidence = new(oversizedClasses, [association]);
        var classLimited = await collector.CollectAsync(default);
        check(classLimited.ErrorCode == "DeviceDriverSourceLimit" &&
            classLimited.Observations.Any(x => x is { Field: "deviceClassCoverage", Value: "SourceLimitExceeded" }) &&
            classLimited.Observations.Any(x => x is { Field: "observedAssociation", Value: true }) &&
            classLimited.Observations.All(x => x.Field != "deviceClass"),
            "Oversize class input preserves the independently supplied association.");

        evidence = new([device], oversizedLinks);
        var linkLimited = await collector.CollectAsync(default);
        check(linkLimited.ErrorCode == "DeviceDriverSourceLimit" &&
            linkLimited.Observations.Any(x => x is { Field: "driverLinkCoverage", Value: "SourceLimitExceeded" }) &&
            linkLimited.Observations.Any(x => x is { Field: "deviceClass", Value: "Display" }) &&
            linkLimited.Observations.All(x => x.Field != "observedAssociation"),
            "Oversize association input preserves independently supplied class evidence.");

        var scan = await new Scanner(new CollectorRegistry([collector]), clock)
            .ScanAsync("fixture-machine", "custom", [collector.Descriptor], default);
        var folder = Directory.CreateTempSubdirectory("emi-supplied-device-class-");
        try
        {
            ReportWriter.Write(scan, folder);
            var report = ReportValidator.LoadSnapshot(folder);
            foreach (string file in new[] { "index.html", "summary.json" })
            {
                string rendered = File.ReadAllText(Path.Combine(folder.FullName, file));
                check(report is { Validation.Valid: true, Classification: DataClassification.Restricted } &&
                    rendered.Contains("MissingComparableEvidence", StringComparison.Ordinal) &&
                    rendered.Contains("SourceLimitExceeded", StringComparison.Ordinal) &&
                    rendered.Contains("Display", StringComparison.Ordinal) &&
                    !rendered.Contains("observedAssociation", StringComparison.Ordinal) &&
                    new[] { pair.Device, pair.Driver, scope.Scope, scope.Snapshot }.All(id =>
                        !rendered.Contains(id.ToString(), StringComparison.OrdinalIgnoreCase)),
                    "Standard restricted report keeps device-driver conclusions without private identifiers.");
            }
        }
        finally { folder.Delete(recursive: true); }

        var late = new ScopedDriverDeviceCollector(scope with { Pairs = [pair] }, (s, ct) =>
        {
            clock.Utc = scope.ExpiresAt;
            return Supply(s, ct);
        }, clock);
        check((await late.CollectAsync(default)) is { ErrorCode: "DeviceDriverScopeExpired", Observations.Count: 0 },
            "Results arriving at the expiry deadline are omitted.");
    }

    private sealed class FixtureClock(DateTimeOffset utc) : TimeProvider
    {
        public DateTimeOffset Utc { get; set; } = utc;
        public override DateTimeOffset GetUtcNow() => Utc;
    }
}
