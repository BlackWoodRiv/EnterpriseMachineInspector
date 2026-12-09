using EMI.Reporting;
using EMI.Application.Analysis;
using System.Text.Json;
using EMI.Domain;
using EMI.Infrastructure.Windows;
using EMI.Infrastructure.Windows.Collectors;

internal static class WindowsTimeTests
{
    internal static async Task RunAsync(Action<bool, string> check)
    {
        CheckApprovedRecordedOffset(check);
        CheckApprovedSynchronization(check);
        const string peers = "clock.example.invalid,0x9 secondary.example.invalid,0x8";
        var collector = new WindowsTimeCollector(new FixtureClock(), (path, name) => (path, name) switch
        {
            (WindowsTimeCollector.LocalPath + @"\Parameters", "Type") => "NT5DS",
            (WindowsTimeCollector.LocalPath + @"\Parameters", "NtpServer") => peers,
            (WindowsTimeCollector.LocalPath + @"\TimeProviders\NtpClient", "Enabled") => 0,
            (WindowsTimeCollector.PolicyPath, "Type") => "NTP",
            (WindowsTimeCollector.PolicyPath, "SpecialPollInterval") => 900,
            (WindowsTimeCollector.PolicyPath, "NtpServer") => throw new UnauthorizedAccessException("fixture"),
            (_, "SpecialPollInterval") => "unexpected registry type",
            _ => null
        }, () => true);

        var result = await collector.CollectAsync(default);
        Observation Find(string entity, string field) =>
            result.Observations.Single(item => item.Entity == entity && item.Field == field);

        check(result.Status == RunStatus.Partial, "Configured time data does not establish synchronization");
        check(Find("clock", "localTime").Value is DateTimeOffset local && local.Hour == 8 &&
            local.Offset == TimeSpan.FromHours(-4), "Local time retains its offset");
        check(Find("clock", "utcTime").Value is DateTimeOffset utc && utc.Hour == 12 &&
            utc.Offset == TimeSpan.Zero && Find("clock", "utcOffset").Value is -14400L,
            "UTC and signed offset match the local observation");
        check(Find("clock", "utcOffsetMinutes") is
            { Value: -240L, ValueStatus: "Present", Unit: "minutes", Source: "DateTimeOffset.Offset", EvidenceType: "Inferred" } &&
            Find("clock", "utcOffsetMinutes").ObservedAtUtc == Find("clock", "utcTime").ObservedAtUtc,
            "The typed signed minute offset derives from the same clock instant as seconds");
        check(Find("windowsTime.local", "configuredPeers").Value as string == peers,
            "Configured peer list preserves the registry value");
        check(Find("windowsTime.local", "syncMode").Value as string == "NT5DS" &&
            Find("windowsTime.policy", "syncMode") is { Value: "NTP", EvidenceType: "Configured" },
            "Local and policy modes are reported separately");
        check(Find("windowsTime.local", "ntpClientEnabled") is { Value: 0u, ValueStatus: "Present" },
            "Disabled NTP client is distinct from a missing setting");
        check(Find("windowsTime.policy", "specialPollInterval") is { Value: 900u, Unit: "seconds" } poll &&
            poll.Source.Contains(WindowsTimeCollector.PolicyPath, StringComparison.Ordinal),
            "Policy poll interval preserves its unit and registry source");
        check(Find("windowsTime.policy", "configuredPeers") is { Value: null, ValueStatus: "NotAccessible" } &&
            Find("windowsTime.local", "specialPollInterval") is { Value: null, ValueStatus: "Unresolved" },
            "Registry denial and an unexpected value type remain distinct");

        check(Find("windowsTime.local.coverage", "settingCountPresent") is
                { Value: 3, Unit: "count", EvidenceType: "Inferred" } &&
            Find("windowsTime.local.coverage", "settingCountUnresolved").Value is 1 &&
            Find("windowsTime.policy.coverage", "settingCountPresent").Value is 2 &&
            Find("windowsTime.policy.coverage", "settingCountNotAccessible").Value is 1 &&
            Find("windowsTime.policy.coverage", "settingCountMissing").Value is 0,
            "Local configuration and policy keep independently counted settings and explicit zero buckets");

        var empty = new WindowsTimeCollector(new FixtureClock(), (_, _) => null, () => true);
        var emptyResult = await empty.CollectAsync(default);
        check(emptyResult.Observations.Where(item => item.EvidenceType == "Configured").All(
            item => item is { Value: null, ValueStatus: "Missing" }),
            "Unset settings are reported as missing");
        check(emptyResult.Observations.Single(item => item.Entity == "windowsTime.local.coverage" &&
                item.Field == "settingCountMissing").Value is 4 &&
            emptyResult.Observations.Single(item => item.Entity == "windowsTime.policy.coverage" &&
                item.Field == "settingCountMissing").Value is 3,
            "Absent settings count separately in local and policy scopes without inferring synchronization");
        check(WindowsInventory.CreateCollectors().Single(item => item.Descriptor.Id == "38") is WindowsTimeCollector,
            "The Windows registry uses the independent time collector");

        var nonHour = TimeZoneInfo.CreateCustomTimeZone("Fixture+05:45", TimeSpan.FromMinutes(345), "Fixture", "Fixture");
        var coherent = await new WindowsTimeCollector(new FixtureClock(nonHour), (_, _) => null, () => true)
            .CollectAsync(default);
        var coherentClock = coherent.Observations.Where(item => item.Entity == "clock").ToArray();
        check(coherentClock.Select(item => item.ObservedAtUtc).Distinct().Count() == 1 &&
            coherentClock.Single(item => item.Field == "utcOffset").Value is 20700L &&
            coherentClock.Single(item => item.Field == "utcOffsetMinutes") is { Value: 345L, Unit: "minutes" } &&
            coherentClock.Single(item => item.Field == "localTime").Value is DateTimeOffset positiveLocal &&
            positiveLocal.ToUniversalTime() == coherentClock.Single(item => item.Field == "utcTime").ObservedAtUtc,
            "Fractional-hour offset and local time share one UTC instant");

        var edge = await new WindowsTimeCollector(new FixtureClock(nonHour, DateTimeOffset.MaxValue),
            (_, _) => null, () => true).CollectAsync(default);
        check(edge.Observations.Single(item => item.Field == "localTime") is { Value: null, ValueStatus: "Unresolved" } &&
            edge.Observations.Single(item => item.Field == "utcOffset") is { Value: null, ValueStatus: "Unresolved" } &&
            edge.Observations.Single(item => item.Field == "utcOffsetMinutes") is { Value: null, ValueStatus: "Unresolved" } &&
            edge.Observations.Single(item => item.Field == "timeZone").ValueStatus == "Present",
            "A clamped date retains the zone but does not publish an invalid local instant or offset");

        var twoAm = new DateTime(1, 1, 1, 2, 0, 0, DateTimeKind.Unspecified);
        var syntheticDstRule = TimeZoneInfo.AdjustmentRule.CreateAdjustmentRule(
            new DateTime(2026, 1, 1), new DateTime(2026, 12, 31), TimeSpan.FromHours(1),
            TimeZoneInfo.TransitionTime.CreateFixedDateRule(twoAm, 3, 8),
            TimeZoneInfo.TransitionTime.CreateFixedDateRule(twoAm, 11, 1));
        var dstZone = TimeZoneInfo.CreateCustomTimeZone("Fixture alternating", TimeSpan.FromHours(-5),
            "Fixture alternating", "Fixture standard", "Fixture daylight", [syntheticDstRule]);

        async Task<(DateTimeOffset Local, long Offset, bool DaylightSaving)> Capture(DateTimeOffset instant)
        {
            var sample = await new WindowsTimeCollector(new FixtureClock(dstZone, instant), (_, _) => null, () => true)
                .CollectAsync(default);
            var utcEvidence = sample.Observations.Single(item => item.Field == "utcTime");
            var localEvidence = sample.Observations.Single(item => item.Field == "localTime");
            var offsetEvidence = sample.Observations.Single(item => item.Field == "utcOffset");
            var daylightSaving = sample.Observations.Single(item => item.Field == "daylightSavingTimeActive");
            bool coherentEvidence = utcEvidence.Value is DateTimeOffset clockUtc && clockUtc == instant &&
                localEvidence.Value is DateTimeOffset clockLocal && clockLocal.ToUniversalTime() == instant &&
                offsetEvidence.Value is long offsetSeconds && offsetSeconds == clockLocal.Offset.TotalSeconds &&
                daylightSaving is { Value: bool, ValueStatus: "Present", EvidenceType: "Inferred",
                    Source: "TimeZoneInfo.IsDaylightSavingTime" } &&
                new[] { utcEvidence, localEvidence, offsetEvidence, daylightSaving }.All(item => item.ObservedAtUtc == instant);
            if (!coherentEvidence)
                throw new InvalidOperationException("DST fixture produced inconsistent time or provenance.");
            return ((DateTimeOffset)localEvidence.Value!, (long)offsetEvidence.Value!, (bool)daylightSaving.Value!);
        }
        var springEdge = new DateTimeOffset(2026, 3, 8, 7, 0, 0, TimeSpan.Zero);
        var beforeJump = await Capture(springEdge.AddTicks(-1));
        var afterJump = await Capture(springEdge);
        check(beforeJump.Offset == -18_000L && beforeJump.Local.Hour == 1 && !beforeJump.DaylightSaving &&
            afterJump.Offset == -14_400L && afterJump.Local.Hour == 3 && afterJump.DaylightSaving,
            "At the spring boundary the exact UTC instant maps across the skipped local hour");

        var firstFall = await Capture(new DateTimeOffset(2026, 11, 1, 5, 30, 0, TimeSpan.Zero));
        var secondFall = await Capture(new DateTimeOffset(2026, 11, 1, 6, 30, 0, TimeSpan.Zero));
        check(firstFall.Local.DateTime == secondFall.Local.DateTime && firstFall.Offset == -14_400L &&
            secondFall.Offset == -18_000L && firstFall.DaylightSaving && !secondFall.DaylightSaving &&
            secondFall.Local.ToUniversalTime() - firstFall.Local.ToUniversalTime() ==
                TimeSpan.FromHours(1), "Repeated fall-back wall time remains unambiguous in UTC and offset evidence");

        var unavailableZone = await new WindowsTimeCollector(new FixtureClock(denyZone: true), (_, _) => null,
            () => true).CollectAsync(default);
        check(unavailableZone.Observations.Single(item => item.Field == "timeZone").ValueStatus == "NotAccessible" &&
            unavailableZone.Observations.Single(item => item.Field == "utcOffset").Value is null &&
            unavailableZone.Observations.Single(item => item.Field == "utcOffsetMinutes") is
                { Value: null, ValueStatus: "NotAccessible" } &&
            unavailableZone.Observations.Single(item => item.Field == "daylightSavingTimeActive") is
                { Value: null, ValueStatus: "NotAccessible" } &&
            unavailableZone.Observations.Single(item => item.Field == "utcTime").Value is DateTimeOffset &&
            unavailableZone.Observations.Count(item => item.EvidenceType == "Configured") == 7,
            "Time zone access failure preserves UTC and independent registry observations");

        foreach (var (value, normalized, status) in new (string?, string?, string)[]
        {
            ("nosync", "NoSync", "Present"), ("Ntp", "NTP", "Present"), ("nt5ds", "NT5DS", "Present"),
            ("AllSync", "AllSync", "Present"), ("unexpected", null, "Unresolved"), (" NTP", null, "Unresolved"),
            (null, null, "Missing")
        })
        {
            var modes = await new WindowsTimeCollector(new FixtureClock(), (path, name) =>
                name != "Type" ? null : path == WindowsTimeCollector.PolicyPath ? value :
                    throw new UnauthorizedAccessException(), () => true).CollectAsync(default);
            Observation ReadMode(string entity) => modes.Observations.Single(item =>
                item.Entity == entity && item.Field == "configuredSyncModeClassification");
            check(ReadMode("windowsTime.local") is { Value: null, ValueStatus: "NotAccessible" } &&
                Equals(ReadMode("windowsTime.policy").Value, normalized) &&
                ReadMode("windowsTime.policy").ValueStatus == status && ReadMode("windowsTime.policy").EvidenceType == "Inferred",
                "The local and policy declarations stay independent; unknown, denied and missing modes are not no-sync");
        }

        var unsupported = new WindowsTimeCollector(new FixtureClock(), (_, _) =>
            throw new InvalidOperationException("Unsupported collectors must not read settings."), () => false);
        check((await unsupported.CollectAsync(default)).Status == RunStatus.NotSupported,
            "Unsupported platform does not read settings");

        using var cancellation = new CancellationTokenSource();
        int reads = 0;
        var cancellable = new WindowsTimeCollector(new FixtureClock(), (_, _) =>
        {
            reads++;
            cancellation.Cancel();
            return null;
        }, () => true);
        try
        {
            await cancellable.CollectAsync(cancellation.Token);
            check(false, "Collector should honor cancellation between settings");
        }
        catch (OperationCanceledException)
        {
            check(reads == 1, "Cancellation prevents further registry reads");
        }
    }

    internal static async Task RunNativeWindowsZonesAsync(Action<bool, string> check)
    {
        if (!OperatingSystem.IsWindows())
            throw new PlatformNotSupportedException("The named-zone fixture requires Windows.");

        // Resolve real Windows time-zone IDs, then drive the collector with deterministic UTC
        // samples and its usual zone conversion. No machine clock or local zone is changed.
        (string ZoneId, DateTimeOffset Instant, int OffsetMinutes, bool DaylightSaving)[] cases =
        [
            ("UTC", new(2026, 1, 15, 12, 0, 0, TimeSpan.Zero), 0, false),
            ("Nepal Standard Time", new(2026, 1, 15, 12, 0, 0, TimeSpan.Zero), 345, false),
            ("Eastern Standard Time", new(2026, 3, 8, 6, 59, 0, TimeSpan.Zero), -300, false),
            ("Eastern Standard Time", new(2026, 3, 8, 7, 0, 0, TimeSpan.Zero), -240, true),
            ("Eastern Standard Time", new(2026, 11, 1, 5, 59, 0, TimeSpan.Zero), -240, true),
            ("Eastern Standard Time", new(2026, 11, 1, 6, 0, 0, TimeSpan.Zero), -300, false)
        ];

        foreach (var sample in cases)
        {
            var zone = TimeZoneInfo.FindSystemTimeZoneById(sample.ZoneId);
            var fixture = new WindowsTimeCollector(new FixtureClock(zone, sample.Instant), (_, _) => null, () => true);
            var result = await fixture.CollectAsync(default);
            var fields = result.Observations.Where(row => row.Entity == "clock").ToDictionary(row => row.Field);
            check(fields.Values.All(row => row.ObservedAtUtc == sample.Instant) &&
                fields["timeZone"].Value is string name && name == sample.ZoneId &&
                fields["utcTime"].Value is DateTimeOffset utc && utc.EqualsExact(sample.Instant) &&
                fields["localTime"].Value is DateTimeOffset local && local.ToUniversalTime().EqualsExact(sample.Instant) &&
                local.Offset.TotalMinutes == sample.OffsetMinutes &&
                fields["utcOffsetMinutes"].Value is long minutes && minutes == sample.OffsetMinutes &&
                fields["utcOffset"].Value is long seconds && seconds == sample.OffsetMinutes * 60L &&
                fields["daylightSavingTimeActive"].Value is bool dst && dst == sample.DaylightSaving,
                $"Windows named-zone correspondence: {sample.ZoneId} at {sample.Instant:O}.");
        }
    }

    private sealed class FixtureClock(TimeZoneInfo? zone = null, DateTimeOffset? instant = null, bool denyZone = false)
        : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => instant ?? new(2026, 12, 8, 12, 0, 0, TimeSpan.Zero);

        public override TimeZoneInfo LocalTimeZone => denyZone
            ? throw new System.Security.SecurityException("fixture")
            : zone ?? TimeZoneInfo.CreateCustomTimeZone("Fixture", TimeSpan.FromHours(-4), "Fixture", "Fixture");
    }
    private static void CheckApprovedRecordedOffset(Action<bool, string> check)
    {
        Guid scope = Guid.NewGuid(), reference = Guid.NewGuid();
        var now = new DateTimeOffset(2026, 12, 10, 0, 0, 0, TimeSpan.FromHours(3.5));
        var approval = new ApprovedClockOffsetScope(scope, reference, TimeSpan.FromMinutes(5));
        var sample = new ClockOffsetSample(now.AddMinutes(-1), -0.025m, ClockOffsetUnit.Seconds,
            1.5m, ClockOffsetUnit.Milliseconds);
        var supplied = new SuppliedClockOffsetEvidence(scope, reference, ClockOffsetCoverage.Observed, sample);
        Collection Project(SuppliedClockOffsetEvidence? input) => ApprovedClockOffsetReport.Project(approval, input, now);
        Observation Get(Collection report, string field) => report.Observations.Single(row => row.Field == field);
        var fresh = Project(supplied);
        check(fresh.Status == RunStatus.Success &&
            Get(fresh, "localMinusReference") is { Value: -25m, Unit: "milliseconds", ValueStatus: "Present" } &&
            Get(fresh, "measurementUncertainty").Value is 1.5m &&
            Get(fresh, "offsetBasis").Value is "RecordedLocalMinusReference" &&
            Get(fresh, "localMinusReference").ObservedAtUtc == sample.ObservedAt.ToUniversalTime(),
            "Scoped existing signed clock offset uses recorded UTC time and is not a timezone difference.");
        var stale = Project(supplied with { Sample = sample with { ObservedAt = now.AddMinutes(-6) } });
        var denied = Project(supplied with { Coverage = ClockOffsetCoverage.AccessDenied, Sample = null });
        var invalid = Project(supplied with { Sample = sample with { ObservedAt = now.AddTicks(1) } });
        check(stale.Status == RunStatus.Partial && Get(stale, "localMinusReference") is { Value: -25m, ValueStatus: "Stale" } &&
            Get(denied, "localMinusReference") is { Value: null, ValueStatus: "NotAccessible" } &&
            Get(invalid, "measurementCoverage").Value is "Invalid" &&
            Get(Project(null), "measurementCoverage").Value is "NotCollected" &&
            Project(supplied with { Reference = Guid.NewGuid() }) is { ErrorCode: "ClockOffsetScopeOrLimit", Observations.Count: 0 },
            "Stale, denied, absent, future and foreign offset evidence remain independent.");
        var directory = Directory.CreateTempSubdirectory("emi-approved-recorded-offset-");
        try
        {
            var scan = new ScanReport("0.1.0", "0.1.0", Guid.NewGuid(), "fixture", "custom", now, now, fresh.Status,
                [new(Guid.NewGuid(), new("38", "Windows Time"), now, now, 0, fresh)]);
            ReportWriter.Write(scan, directory);
            var validator = ReportValidator.LoadSnapshot(directory);
            string html = File.ReadAllText(Path.Combine(directory.FullName, "index.html"));
            string json = JsonSerializer.Serialize(validator.Report, ReportWriter.Json);
            check(validator is { Validation.Valid: true, Classification: DataClassification.Restricted } &&
                html.Contains("RecordedLocalMinusReference", StringComparison.Ordinal) &&
                html.Contains("No synchronization or clock change", StringComparison.Ordinal) &&
                new[] { scope, reference }.All(identifier => !html.Contains(identifier.ToString("N"), StringComparison.Ordinal) &&
                    !json.Contains(identifier.ToString("N"), StringComparison.Ordinal)),
                "Standard reports export previous offset measurements without reference identities or changes.");
        }
        finally { directory.Delete(recursive: true); }
    }
    private static void CheckApprovedSynchronization(Action<bool, string> check)
    {
        Guid scope = Guid.NewGuid(), foreign = Guid.NewGuid();
        var now = new DateTimeOffset(2026, 12, 10, 0, 0, 0, TimeSpan.FromHours(3.5));
        var config = new SuppliedTimeConfiguration(scope, now.AddMinutes(-3), TimeConfigurationMode.Ntp);
        var sample = new TimeSyncRuntimeSample(TimeRuntimeCoverage.Observed, now.AddMinutes(-1),
            ObservedClockSynchronization.Unsynchronized, ObservedTimeSourceKind.LocalClock,
            SuccessfulSyncEvidence.Timestamp, now.AddMinutes(-4));
        var input = new SuppliedTimeRuntime(scope, sample);
        Collection Project(SuppliedTimeConfiguration? c, SuppliedTimeRuntime? r) =>
            ApprovedTimeSynchronizationReport.Project(scope, now, TimeSpan.FromMinutes(5), c, r);
        Observation Get(Collection report, string field) => report.Observations.Single(row => row.Field == field);

        var valid = Project(config, input);
        check(valid.Status == RunStatus.Success &&
            Get(valid, "configuredMode") is { Value: "Ntp", EvidenceType: "Configured" } &&
            Get(valid, "observedSynchronization") is { Value: "Unsynchronized", EvidenceType: "Observed" } &&
            Get(valid, "observedSourceCategory").Value is "LocalClock" &&
            Get(valid, "lastSuccessfulSyncUtc").Value is string timestamp && timestamp.EndsWith("+00:00", StringComparison.Ordinal),
            "An approved supplied runtime sample stays independent of configured NTP and preserves prior successful sync.");
        var stale = Project(config, input with { Sample = sample with { CapturedAt = now.AddMinutes(-8) } });
        var denied = Project(config, input with { Sample = new(TimeRuntimeCoverage.AccessDenied) });
        var wrongScope = Project(config, input with { Scope = foreign });
        check(Get(stale, "runtimeCoverage").Value is "Stale" && Get(stale, "observedSynchronization").Value is null &&
            Get(stale, "runtimeCaptureUtc").Value is string &&
            Get(denied, "runtimeCoverage").Value is "AccessDenied" && Get(denied, "configuredMode").Value is "Ntp" &&
            Get(wrongScope, "runtimeCoverage").Value is "ScopeMismatch" && Get(wrongScope, "lastSuccessfulSyncUtc").Value is null,
            "Stale, denied and foreign runtime evidence never inherits the configured mode or a last success.");
        var badHistory = Project(config, input with { Sample = sample with { LastSuccessfulAt = now } });
        var badConfig = Project(config with { Scope = foreign }, input);
        check(Get(badHistory, "lastSuccessfulSyncEvidence").Value is "Invalid" &&
            Get(badHistory, "observedSynchronization").Value is "Unsynchronized" &&
            Get(badConfig, "configuredMode").Value is null && Get(badConfig, "observedSourceCategory").Value is "LocalClock",
            "Invalid history or foreign configuration cannot erase separately observed runtime facts.");
        var directory = Directory.CreateTempSubdirectory("emi-approved-synchronization-");
        try
        {
            var scan = new ScanReport("0.1.0", "0.1.0", Guid.NewGuid(), "fixture", "custom", now, now, valid.Status,
                [new(Guid.NewGuid(), new("38", "Windows Time"), now, now, 0, valid)]);
            ReportWriter.Write(scan, directory);
            var validator = ReportValidator.LoadSnapshot(directory);
            string html = File.ReadAllText(Path.Combine(directory.FullName, "index.html"));
            string json = JsonSerializer.Serialize(validator.Report, ReportWriter.Json);
            check(validator is { Validation.Valid: true, Classification: DataClassification.Restricted } &&
                html.Contains("lastSuccessfulSyncUtc", StringComparison.Ordinal) &&
                html.Contains("Configuration does not prove synchronization", StringComparison.Ordinal) &&
                !html.Contains(scope.ToString("N"), StringComparison.Ordinal) && !json.Contains(scope.ToString("N"), StringComparison.Ordinal),
                "Validated reports show separate sampled synchronization evidence and omit scope identities.");
        }
        finally { directory.Delete(recursive: true); }
    }
}
