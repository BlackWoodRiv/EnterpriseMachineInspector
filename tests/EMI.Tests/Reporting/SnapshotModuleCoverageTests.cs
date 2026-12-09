using System.Text.Json;
using EMI.Domain;
using EMI.Reporting;

internal static class SnapshotModuleCoverageTests
{
    public static void Run(Action<bool, string> check)
    {
        var now = new DateTimeOffset(2026, 12, 9, 0, 0, 0, TimeSpan.Zero);

        CollectorRun Run(string id) =>
            new(Guid.NewGuid(), new CollectorDescriptor(id, $"Fixture {id}"), now, now, 0,
                new Collection(RunStatus.Success, "Complete synthetic fixture", []));

        var os = Run("02");
        var services = Run("09");
        var baseline = new ScanReport("0.1.0", "0.1.0", Guid.NewGuid(), "fixture-machine", "custom",
            now, now, RunStatus.Success, [os, services]);
        var current = baseline with { ScanId = Guid.NewGuid(), Runs = [services, os] };
        var match = SnapshotModuleCoverage.Compare(baseline, current, sameMachineConfirmed: true);
        check(match.Modules.Select(module => module.ModuleId).SequenceEqual(["02", "09"]) &&
            match.Modules.All(module => module.Comparison == ModuleCoverageComparison.Complete),
            "Module coverage is paired by module identifier in baseline order");

        ModuleCoveragePair CompareService(CollectorRun before, CollectorRun after) =>
            SnapshotModuleCoverage.Compare(baseline with { Runs = [os, before] },
                current with { Runs = [after, os] }, sameMachineConfirmed: true).Modules[1];

        foreach (var status in Enum.GetValues<RunStatus>().Where(status => status != RunStatus.Success))
        {
            var limited = services with { Result = services.Result with { Status = status } };
            var pair = CompareService(services, limited);
            check(pair is { BaselineStatus: RunStatus.Success, Comparison: ModuleCoverageComparison.Incomplete } &&
                pair.CurrentStatus == status && CompareService(limited, services).Comparison == ModuleCoverageComparison.Incomplete,
                $"Reported status {status} cannot establish complete coverage on either side");
        }

        check(CompareService(services, services with { Result = services.Result with { ErrorCode = "FixtureLimit" } })
            .Comparison == ModuleCoverageComparison.Incomplete, "An explicit error prevents a complete coverage classification");
        check(CompareService(services, services with { Collector = services.Collector with { Version = "0.2.0" } })
            .Comparison == ModuleCoverageComparison.CollectorVersionMismatch, "Different collector versions are visible");
        check(CompareService(services, services with { Result = services.Result with { Coverage = "Different scope" } })
            .Comparison == ModuleCoverageComparison.CoverageMismatch, "Different reported coverage stays distinct");

        var unconfirmed = SnapshotModuleCoverage.Compare(baseline, current, sameMachineConfirmed: false);
        check(unconfirmed.Compatibility == SnapshotCompatibilityResult.MachineIdentityUnconfirmed &&
            unconfirmed.Modules.Count == 0, "Ineligible snapshots produce no module comparison");
        CheckFieldChanges(check, baseline, current, os, services, now);
        CheckStableConfiguration(check, baseline, current, os, services, now);
        CheckStableTimeSettings(check, baseline, current, Run("38"), now);
        CheckExplicitPolicyAbsence(check, baseline, current, Run("38"), now);
        SnapshotLoadingTests.Run(check, baseline);
    }

    private static void CheckExplicitPolicyAbsence(Action<bool, string> check, ScanReport baseline,
        ScanReport current, CollectorRun time, DateTimeOffset now)
    {
        const string policy = "windowsTime.policy";
        const string poll = "specialPollInterval";
        const string canary = "PROTECTED-POLICY-FIXTURE";
        var configured = new Observation(policy, poll, 373731u, "Approved policy fixture", now,
            "seconds", EvidenceType: "Configured");
        var missing = configured with { Value = null, ValueStatus = "Missing" };
        var protectedPeer = configured with { Field = "configuredPeers", Value = canary };
        CollectorRun With(RunStatus status, params Observation[] observations) =>
            time with { Result = time.Result with { Status = status, Observations = observations } };
        SnapshotFieldComparison Compare(CollectorRun before, CollectorRun after) => SnapshotFields.CompareStableConfiguration(
            baseline with { Runs = [before] }, current with { Runs = [after] }, sameMachineConfirmed: true);

        var presentRun = With(RunStatus.Success, configured, protectedPeer);
        var missingRun = With(RunStatus.Success, missing, protectedPeer);
        var removed = Compare(presentRun, missingRun);
        check(removed.Fields.Single() == new SnapshotFieldDelta(new("38", policy, poll), SnapshotFieldChange.Removed) &&
            Compare(missingRun, presentRun).Fields.Single().Change == SnapshotFieldChange.Added &&
            Compare(missingRun, missingRun).Fields.Single().Change == SnapshotFieldChange.Unchanged,
            "Explicit readable absence supports policy change detection within complete matching coverage");
        string rendered = JsonSerializer.Serialize(removed);
        check(!rendered.Contains("373731", StringComparison.Ordinal) && !rendered.Contains(canary, StringComparison.Ordinal) &&
            !rendered.Contains("configuredPeers", StringComparison.Ordinal),
            "Policy drift retains only the canonical setting key and change state");
        check(Compare(With(RunStatus.Success, configured), With(RunStatus.Success, protectedPeer))
            .Fields.Single().Change == SnapshotFieldChange.Unknown,
            "Omission cannot stand in for observed absence, even with complete module coverage");
        check(Compare(presentRun, With(RunStatus.Failed, missing)).Fields.Single().Change == SnapshotFieldChange.Unknown,
            "An unsuccessful collection cannot establish observed policy absence");
        check(Compare(presentRun, With(RunStatus.Partial, missing)).Fields.Single().Change == SnapshotFieldChange.Unknown,
            "Partial module coverage cannot establish a policy addition or removal");
        foreach (var unavailable in new[]
        {
            missing with { ValueStatus = "NotAccessible" },
            missing with { Value = canary },
            missing with { Source = "Different policy source" },
            missing with { Classification = DataClassification.Restricted }
        })
            check(Compare(presentRun, With(RunStatus.Success, unavailable)).Fields.Single().Change == SnapshotFieldChange.Unknown,
                "Denied, contradictory, unmatched and restricted policy evidence leaves drift unknown");
    }

    private static void CheckStableConfiguration(Action<bool, string> check, ScanReport baseline, ScanReport current,
        CollectorRun os, CollectorRun services, DateTimeOffset now)
    {
        Observation Field(string entity, string field, object value) => new(entity, field, value, "Fixture", now);

        var oldOs = os with { Result = os.Result with { Observations =
            [Field("os", "version", "10.0.1"), Field("os", "uptime", 100), Field("other", "version", "ignored")] } };
        var newOs = os with { Result = os.Result with { Observations =
            [Field("os", "version", "10.0.2"), Field("os", "uptime", 10), Field("os", "firmwareBootMode", "UEFI")] } };
        var oldService = services with { Result = services.Result with { Observations =
            [Field("service", "startMode", "Manual"), Field("service", "state", "Stopped"),
                Field("service", "processId", 1)] } };
        var newService = services with { Result = services.Result with { Observations =
            [Field("service", "startMode", "Automatic"), Field("service", "state", "Running"),
                Field("service", "processId", 2), Field("service", "delayedAutomaticStart", true)] } };

        var comparison = SnapshotFields.CompareStableConfiguration(
            baseline with { Runs = [oldOs, oldService] }, current with { Runs = [newOs, newService] },
            sameMachineConfirmed: true);
        check(comparison.Fields.Select(delta => delta.Key.Field).SequenceEqual(
                ["version", "startMode", "firmwareBootMode", "delayedAutomaticStart"]),
            "Stable comparison includes fields from either scan and excludes transient observations");
        check(comparison.Fields.Select(delta => delta.Change).SequenceEqual(
                [SnapshotFieldChange.Modified, SnapshotFieldChange.Modified, SnapshotFieldChange.Added, SnapshotFieldChange.Added]),
            "Selected fields retain the existing coverage and scalar comparison semantics");
    }

    private static void CheckStableTimeSettings(Action<bool, string> check, ScanReport baseline, ScanReport current,
        CollectorRun time, DateTimeOffset now)
    {
        const string local = "windowsTime.local";
        const string policy = "windowsTime.policy";
        const string mode = "configuredSyncModeClassification";
        const string poll = "specialPollInterval";
        Observation Field(string entity, string field, object? value, string? unit = null,
            string status = "Present", string classification = DataClassification.Internal) =>
            new(entity, field, value, "Fixed fixture source", now, unit, status,
                field == mode ? "Inferred" : "Configured", Classification: classification);
        var before = time with { Result = time.Result with { Observations = [
            Field(local, mode, "NT5DS"), Field(local, "configuredPeers", "PROTECTED-PEER-FIXTURE"),
            Field("clock", "utcOffsetMinutes", 90), Field(local, poll, 373731u, "seconds"),
            Field(policy, mode, "NTP"), Field(local, "ntpClientEnabled", 1u),
            Field(policy, poll, 222229u, "seconds", classification: DataClassification.Restricted)
        ] } };
        using var normalized = JsonDocument.Parse("383831");
        var after = time with { Result = time.Result with { Observations = [
            Field(local, mode, "NTP"), Field(local, "configuredPeers", "PRIVATE-OTHER-FIXTURE"),
            Field("clock", "utcOffsetMinutes", 100), Field(local, poll, normalized.RootElement, "seconds"),
            Field(policy, mode, "NTP"), Field(local, "ntpClientEnabled", null, status: "NotAccessible"),
            Field(policy, poll, 222229u, "seconds")
        ] } };
        SnapshotFieldComparison Compare(CollectorRun next) => SnapshotFields.CompareStableConfiguration(
            baseline with { Runs = [before] }, current with { Runs = [next] }, sameMachineConfirmed: true);
        var comparison = Compare(after);
        var changes = comparison.Fields.ToDictionary(delta => (delta.Key.Entity, delta.Key.Field), delta => delta.Change);
        check(changes.Count == 5 && changes[(local, mode)] == SnapshotFieldChange.Modified &&
            changes[(local, poll)] == SnapshotFieldChange.Modified &&
            changes[(policy, mode)] == SnapshotFieldChange.Unchanged &&
            changes[(local, "ntpClientEnabled")] == SnapshotFieldChange.Unknown &&
            changes[(policy, poll)] == SnapshotFieldChange.Unknown,
            "Stable time settings compare only canonical mode and numeric configuration; restricted and unreadable values stay unknown");
        string result = JsonSerializer.Serialize(comparison);
        check(!result.Contains("PEER", StringComparison.Ordinal) && !result.Contains("373731", StringComparison.Ordinal) &&
            !result.Contains("383831", StringComparison.Ordinal) && !result.Contains("NT5DS", StringComparison.Ordinal) &&
            !result.Contains("utcOffsetMinutes", StringComparison.Ordinal),
            "Time configuration changes expose keys and states, not original values, peers or transient clock observations");
        var wrongUnit = after with { Result = after.Result with { Observations = [Field(local, poll, 383831u, "minutes")] } };
        check(Compare(wrongUnit).Fields.Single(row => row.Key is { Entity: local, Field: poll }).Change ==
            SnapshotFieldChange.Unknown, "Clock polling values in an unexpected unit cannot assert drift");
    }

    private static void CheckFieldChanges(Action<bool, string> check, ScanReport baseline, ScanReport current,
        CollectorRun os, CollectorRun services, DateTimeOffset now)
    {
        static SnapshotFieldKey Key(string field) => new("09", "fixture-service", field);
        Observation Field(string id, object? value, string source = "FixtureSCM", string status = "Present") =>
            new("fixture-service", id, value, source, now, ValueStatus: status);

        var prior = services with
        {
            Result = services.Result with
            {
                Observations = [Field("same", 42), Field("changed", "Manual"), Field("removed", true),
                    Field("missing", 1), Field("duplicate", 2), Field("source", 1),
                    Field("nonScalar", new[] { 1 }), Field("nonFinite", double.NaN)]
            }
        };
        using var number = JsonDocument.Parse("42.0");
        var latest = services with
        {
            Result = services.Result with
            {
                Observations = [Field("same", number.RootElement), Field("changed", "Automatic"), Field("added", 3),
                    Field("missing", null, status: "NotAccessible"), Field("duplicate", 2), Field("duplicate", 3),
                    Field("source", 1, source: "DifferentFixture"), Field("nonScalar", new[] { 1 }),
                    Field("nonFinite", double.PositiveInfinity)]
            }
        };
        var before = baseline with { Runs = [os, prior] };
        var after = current with { Runs = [latest, os] };
        SnapshotFieldChange Compare(string field, ScanReport candidate) => SnapshotFields.Compare(
            before, candidate, sameMachineConfirmed: true, [Key(field)]).Fields.Single().Change;

        check(Compare("same", after) == SnapshotFieldChange.Unchanged,
            "Equivalent numeric values match across typed and deserialized snapshots");
        check(Compare("changed", after) == SnapshotFieldChange.Modified, "Comparable scalar changes are detected");
        check(Compare("added", after) == SnapshotFieldChange.Added &&
            Compare("removed", after) == SnapshotFieldChange.Removed, "Complete coverage supports field additions and removals");
        check(Compare("missing", after) == SnapshotFieldChange.Unknown &&
            Compare("source", after) == SnapshotFieldChange.Unknown, "Unreadable or differently sourced values remain unknown");
        check(Compare("duplicate", after) == SnapshotFieldChange.Ambiguous, "Duplicate observations stay ambiguous");
        check(Compare("nonScalar", after) == SnapshotFieldChange.Unknown &&
            Compare("nonFinite", after) == SnapshotFieldChange.Unknown, "Unsupported values stay unknown");
        var incomplete = latest with { Result = latest.Result with { Status = RunStatus.Partial } };
        check(Compare("removed", after with { Runs = [incomplete, os] }) == SnapshotFieldChange.Unknown,
            "Partial coverage prevents inferring a removal from an absent field");
        var changedVersion = latest with { Collector = latest.Collector with { Version = "0.2.0" } };
        check(Compare("changed", after with { Runs = [changedVersion, os] }) == SnapshotFieldChange.Unknown,
            "Different collector versions prevent comparison");

        var inferred = latest with
        {
            Result = latest.Result with
            {
                Observations = [Field("changed", "Automatic") with { EvidenceType = "Inferred" }]
            }
        };
        check(Compare("changed", after with { Runs = [inferred, os] }) == SnapshotFieldChange.Unknown,
            "A different evidence type prevents comparison");
        var unattributed = latest with { Result = latest.Result with { Observations = [Field("added", 3, source: "")] } };
        check(Compare("added", after with { Runs = [unattributed, os] }) == SnapshotFieldChange.Unknown,
            "A new value without source evidence stays unknown");

        var changes = SnapshotFields.Compare(before, after, sameMachineConfirmed: true, [Key("changed"), Key("changed")]);
        check(changes.Fields.Count == 1 && !JsonSerializer.Serialize(changes).Contains("Automatic", StringComparison.Ordinal),
            "Only selected keys and outcomes are returned without copying inspected values");
        var incompatible = SnapshotFields.Compare(before, after with { Profile = "different" },
            sameMachineConfirmed: true, [Key("changed")]);
        check(incompatible.Compatibility == SnapshotCompatibilityResult.PlannedScopeMismatch &&
            incompatible.Fields.Count == 0, "Ineligible snapshots produce no field changes");
    }
}
