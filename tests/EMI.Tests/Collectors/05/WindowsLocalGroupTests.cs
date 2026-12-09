using EMI.Reporting;
using EMI.Application.Analysis;
using System.Text.Json;
using EMI.Domain;
using EMI.Infrastructure.Windows.Collectors;

using Policy = EMI.Infrastructure.Windows.Collectors.WindowsLocalGroupCollector.LocalAccountPolicyEvidence;
using Coverage = EMI.Infrastructure.Windows.Collectors.WindowsLocalGroupCollector.LocalAccountPolicyCoverage;
using PolicyDurationMode = EMI.Infrastructure.Windows.Collectors.WindowsLocalGroupCollector.PolicyDurationMode;
using UserFlags = EMI.Infrastructure.Windows.Collectors.WindowsLocalGroupCollector.LocalUserFlags;
using UserFlagSample = EMI.Infrastructure.Windows.Collectors.WindowsLocalGroupCollector.LocalUserFlagSample;
using UserFlagCoverage = EMI.Infrastructure.Windows.Collectors.WindowsLocalGroupCollector.LocalUserFlagCoverage;
using StateFlags = EMI.Infrastructure.Windows.Collectors.WindowsLocalGroupCollector.LocalUserStateFlags;

internal static class WindowsLocalGroupTests
{
    internal static async Task RunAsync(Action<bool, string> check)
    {
        CheckApprovedSidMembership(check);
        CheckApprovedAccountStates(check);
        CheckApprovedDesktopSessions(check);
        await CheckUserFlagsAsync(check);
        var collector = new WindowsLocalGroupCollector(() => true,
            _ => new WindowsLocalGroupCollector.GroupSnapshot(["Zeta", "Administrateurs"], "Present", Truncated: true));
        var result = await collector.CollectAsync(default);
        check(result.Status == RunStatus.Partial && result.ErrorCode == "LocalGroupInventoryLimit" &&
            result.Observations is
            [
                { Field: "observedGroupCount", Value: 2, Unit: "count", ValueStatus: "Present" },
                { Entity: "localGroup:Administrateurs", Field: "localGroupName", Value: "Administrateurs" },
                { Value: "Zeta" }
            ] && result.Observations.All(item => item.Classification == DataClassification.Restricted),
            "Local group inventory preserves localized names and records page limits and classification");

        var denied = new WindowsLocalGroupCollector(() => true,
            _ => new WindowsLocalGroupCollector.GroupSnapshot([], "NotAccessible"));
        var deniedResult = await denied.CollectAsync(default);
        check(deniedResult.Observations is [{ Value: null, ValueStatus: "NotAccessible" }],
            "Denied local group enumeration does not report an empty group database");

        static async Task<Collection> SamplePolicy(Policy policy) =>
            await new WindowsLocalGroupCollector(() => true,
                _ => new WindowsLocalGroupCollector.GroupSnapshot([], "NotAccessible"), policy).CollectAsync(default);
        static Observation PolicyField(Collection sampled, string field) =>
            sampled.Observations.Single(item => item.Entity == "localAccountPolicy.supplied" && item.Field == field);

        var configured = await SamplePolicy(new(Coverage.Observed, 0, 14));
        check(PolicyField(configured, "configuredPasswordHistoryEntries") is
                { Value: 0u, ValueStatus: "Present", Unit: "count", Classification: DataClassification.Restricted } &&
            PolicyField(configured, "configuredMinimumPasswordLength") is { Value: 14u, Unit: "characters" } &&
            configured.Observations.Single(item => item.Field == "observedGroupCount").ValueStatus == "NotAccessible",
            "A declared zero history and a denied group sample are separate from typed local policy evidence");
        check(PolicyField(await SamplePolicy(new(Coverage.AccessDenied)), "configuredPasswordHistoryEntries") is
                { Value: null, ValueStatus: "NotAccessible" } &&
            PolicyField(await SamplePolicy(new(Coverage.Unsupported)), "configuredMinimumPasswordLength") is
                { Value: null, ValueStatus: "NotSupported" } &&
            PolicyField(await SamplePolicy(new(Coverage.AccessDenied, 6)), "configuredPasswordHistoryEntries") is
                { Value: null, ValueStatus: "Unresolved" } &&
            PolicyField(await SamplePolicy(new(Coverage.Observed)), "configuredMinimumPasswordLength") is
                { Value: null, ValueStatus: "Missing" },
            "Denied, unsupported and conflicting declarations cannot become an apparent password policy");

        var fullPolicy = new Policy(Coverage.Observed, 6, 14, MinimumPasswordAgeSeconds: 0,
            MaximumPasswordAge: new(PolicyDurationMode.Finite, 3600), LockoutThreshold: 5,
            LockoutResetSeconds: 60, LockoutDuration: new(PolicyDurationMode.Finite, 120));
        var fullReport = await SamplePolicy(fullPolicy);
        check(PolicyField(fullReport, "configuredMinimumPasswordAge") is { Value: 0u, Unit: "seconds" } &&
            PolicyField(fullReport, "configuredMaximumPasswordAge").Value is 3600u &&
            PolicyField(fullReport, "configuredLockoutMode").Value is "Enabled" &&
            PolicyField(fullReport, "configuredLockoutDuration").Value is 120u,
            "Supplied policy reports finite password age, lockout threshold and durations independently.");
        var unbounded = await SamplePolicy(fullPolicy with
        {
            MaximumPasswordAge = new(PolicyDurationMode.Unlimited),
            LockoutDuration = new(PolicyDurationMode.UntilAdministratorUnlock)
        });
        check(PolicyField(unbounded, "configuredPasswordExpirationMode").Value is "Unlimited" &&
            PolicyField(unbounded, "configuredMaximumPasswordAge") is { Value: null, ValueStatus: "NotApplicable" } &&
            PolicyField(unbounded, "configuredLockoutDurationMode").Value is "UntilAdministratorUnlock" &&
            PolicyField(unbounded, "configuredLockoutDuration").Value is null,
            "No-expiration and administrator unlock are not finite zero-valued durations.");
        var disabled = await SamplePolicy(fullPolicy with { LockoutThreshold = 0 });
        var conflict = await SamplePolicy(fullPolicy with { MinimumPasswordAgeSeconds = 7200, LockoutResetSeconds = 240 });
        check(PolicyField(disabled, "configuredLockoutMode").Value is "Disabled" &&
            PolicyField(disabled, "configuredLockoutDuration").ValueStatus == "NotApplicable" &&
            PolicyField(conflict, "configuredPasswordExpirationMode").Value is "ConflictingRange" &&
            PolicyField(conflict, "configuredMaximumPasswordAge").Value is null &&
            PolicyField(conflict, "configuredLockoutDurationMode").Value is "ConflictingRange" &&
            PolicyField(conflict, "configuredLockoutResetWindow").Value is null,
            "Disabled settings and contradictory ranges cannot be presented as finite effective policy.");
        var invalidMode = await SamplePolicy(fullPolicy with
            { MaximumPasswordAge = new(PolicyDurationMode.Unlimited, 60), LockoutDuration = new(PolicyDurationMode.Finite, uint.MaxValue) });
        var deniedPolicies = await SamplePolicy(new(Coverage.AccessDenied, LockoutDuration: new(PolicyDurationMode.Finite, 120)));
        check(PolicyField(invalidMode, "configuredPasswordExpirationMode").ValueStatus == "Unresolved" &&
            PolicyField(invalidMode, "configuredLockoutDurationMode").ValueStatus == "Unresolved" &&
            PolicyField(deniedPolicies, "configuredLockoutDuration") is { Value: null, ValueStatus: "Unresolved" },
            "Sentinel-like durations, impossible mode/value pairs and denied payloads do not become policy values.");
        var policyDir = Directory.CreateTempSubdirectory("emi-local-account-policy-");
        try
        {
            var time = DateTimeOffset.UtcNow;
            var scan = new ScanReport("0.1.0", "0.1.0", Guid.NewGuid(), "fixture", "custom", time, time, fullReport.Status,
                [new(Guid.NewGuid(), new("05", "Users and groups"), time, time, 0, fullReport)]);
            ReportWriter.Write(scan, policyDir);
            var validator = ReportValidator.LoadSnapshot(policyDir);
            string html = File.ReadAllText(Path.Combine(policyDir.FullName, "index.html"));
            check(validator is { Validation.Valid: true, Classification: DataClassification.Restricted } &&
                html.Contains("configuredLockoutDuration", StringComparison.Ordinal) &&
                html.Contains("No account policy was queried", StringComparison.Ordinal) &&
                fullReport.Observations.Where(row => row.Entity == "localAccountPolicy.supplied")
                    .All(row => row is { EvidenceType: "Configured", Classification: DataClassification.Restricted }),
                "Validated bundles render scoped synthetic policy metadata without claiming live policy access.");
        }
        finally { policyDir.Delete(recursive: true); }

        var unsupported = new WindowsLocalGroupCollector(() => false, _ => throw new InvalidOperationException());
        check((await unsupported.CollectAsync(default)).Status == RunStatus.NotSupported,
            "Local group inventory avoids NetAPI when Windows is unavailable");
        try
        {
            await unsupported.CollectAsync(new CancellationToken(canceled: true));
            check(false, "Local group inventory propagates cancellation");
        }
        catch (OperationCanceledException)
        {
            check(true, "Local group inventory propagates cancellation");
        }
    }

    private static async Task CheckUserFlagsAsync(Action<bool, string> check)
    {
        static Task<Collection> Sample(UserFlagSample sample) => new WindowsLocalGroupCollector(() => true,
            _ => new WindowsLocalGroupCollector.GroupSnapshot([], "NotAccessible"), suppliedUserFlags: sample)
            .CollectAsync(default);
        static Observation Find(Collection report, string field) =>
            report.Observations.Single(item => item.Entity == "localUsers.supplied" && item.Field == field);
        const StateFlags disabled = StateFlags.Disabled;
        const StateFlags locked = StateFlags.Locked;
        const StateFlags both = disabled | locked;
        var partial = await Sample(new(UserFlagCoverage.Partial, [
            new(both, both), new(both, disabled), new(both, locked), new(disabled, 0), new(locked, 0), new(0, 0)
        ]));
        check(Find(partial, "sampleCoverage") is { Value: "Partial" } &&
            Find(partial, "sampledUserRows") is { Value: 6, Unit: "count" } &&
            Find(partial, "observedDisabledRows") is { Value: 2 } &&
            Find(partial, "observedNotDisabledRows") is { Value: 2 } &&
            Find(partial, "disabledFlagUnknownRows") is { Value: 2 } &&
            Find(partial, "observedLockedRows") is { Value: 2 } &&
            Find(partial, "observedNotLockedRows") is { Value: 2 } &&
            Find(partial, "lockoutFlagUnknownRows") is { Value: 2 },
            "Disabled and locked counts have independent unknown coverage and can both apply to the same row");
        check(partial.Observations.Single(item => item.Entity == "localGroups") is
                { Value: null, ValueStatus: "NotAccessible" } &&
            partial.Observations.Where(item => item.Entity == "localUsers.supplied")
                .All(item => item.Classification == DataClassification.Restricted && item.Value is string or int),
            "Supplied user flags preserve group coverage and expose only classified counts and coverage");
        var denied = await Sample(new(UserFlagCoverage.AccessDenied, []));
        var empty = await Sample(new(UserFlagCoverage.Observed, []));
        check(Find(denied, "sampledUserRows") is { Value: null, ValueStatus: "NotAccessible" } &&
            Find(empty, "sampledUserRows") is { Value: 0, ValueStatus: "Present" },
            "Access denial differs from an observed empty account sample");
        var mismatched = await Sample(new(UserFlagCoverage.Observed, [new(disabled, locked)]));
        var unexpected = await Sample(new(UserFlagCoverage.Partial, [new((StateFlags)1, 0)]));
        var deniedWithRows = await Sample(new(UserFlagCoverage.AccessDenied, [new(both, 0)]));
        check(new[] { mismatched, unexpected, deniedWithRows }.All(report =>
                Find(report, "sampleCoverage") is { Value: "InvalidEvidence" } &&
                Find(report, "observedLockedRows") is { Value: null, ValueStatus: "Unresolved" }),
            "Contradictory samples cannot produce apparent known account state");
        var excessive = await Sample(new(UserFlagCoverage.Observed,
            Enumerable.Repeat(new UserFlags(both, 0), WindowsLocalGroupCollector.MaximumUserRows + 1).ToArray()));
        check(Find(excessive, "sampleCoverage") is { Value: "LimitExceeded" } &&
            Find(excessive, "sampledUserRows") is { Value: null, ValueStatus: "Unresolved" },
            "Excessive account flag samples expose the limit without partial counts");
    }
    private static void CheckApprovedAccountStates(Action<bool, string> check)
    {
        Guid scope = Guid.NewGuid(), one = Guid.NewGuid(), two = Guid.NewGuid(), three = Guid.NewGuid();
        var now = new DateTimeOffset(2026, 12, 10, 0, 0, 0, TimeSpan.FromHours(3.5));
        var disabled = new LocalAccountClaim(one, LocalAccountFlagEvidence.Set, LocalAccountFlagEvidence.Cleared,
            LocalAccountLogonEvidence.Observed, now.AddMinutes(-1));
        var locked = new LocalAccountClaim(two, LocalAccountFlagEvidence.Cleared, LocalAccountFlagEvidence.Set,
            LocalAccountLogonEvidence.NoValueReported);
        var unknown = new LocalAccountClaim(three, LocalAccountFlagEvidence.AccessDenied, LocalAccountFlagEvidence.Unknown,
            LocalAccountLogonEvidence.Unknown);
        var sample = new LocalAccountSnapshot(scope, now, LocalAccountSampleCoverage.Complete, [disabled, locked, unknown]);
        Collection Project(LocalAccountSnapshot snapshot) => ApprovedLocalAccountSummary.Project(scope, snapshot);
        Observation Get(Collection report, Guid id, string field) => report.Observations.Single(row =>
            row.Entity == "local.account:" + id.ToString("N") && row.Field == field);

        var rows = Project(sample);
        check(rows.Status == RunStatus.Partial &&
            Get(rows, one, "disabled").Value is true && Get(rows, one, "locked").Value is false &&
            Get(rows, two, "disabled").Value is false && Get(rows, two, "locked").Value is true &&
            Get(rows, one, "lastLogonUtc").Value is string timestamp && timestamp.EndsWith("+00:00", StringComparison.Ordinal) &&
            Get(rows, two, "lastLogonEvidence").Value is "NoValueReported" &&
            Get(rows, three, "lastLogonEvidence").Value is "Unknown",
            "Opaque account observations preserve disabled, locked and unknown logon evidence separately.");
        var conflicted = Project(sample with { Accounts = [disabled,
            disabled with { Disabled = LocalAccountFlagEvidence.Cleared }, locked with
                { Logon = LocalAccountLogonEvidence.Observed, LastLogonAt = now.AddTicks(1) }] });
        check(Get(conflicted, one, "disabledEvidence").Value is "ConflictingEvidence" &&
            Get(conflicted, one, "locked").Value is false && Get(conflicted, one, "lastLogonEvidence").Value is "Observed" &&
            Get(conflicted, two, "lastLogonEvidence").Value is "InvalidEvidence" &&
            Get(conflicted, two, "lastLogonUtc").Value is null,
            "Contradictory flags and impossible timestamps invalidate only their own field.");
        var denied = Project(sample with { Coverage = LocalAccountSampleCoverage.AccessDenied, Accounts = [] });
        var empty = Project(sample with { Accounts = [] });
        var capped = Project(sample with { Accounts = new LocalAccountClaim[ApprovedLocalAccountSummary.MaximumAccounts + 1] });
        check(denied.Observations.Single(row => row.Field == "observedAccountCount").Value is null &&
            empty.Observations.Single(row => row.Field == "observedAccountCount").Value is 0 &&
            capped.Observations.Any(row => row.Value is "LimitExceeded") &&
            Project(sample with { Scope = Guid.NewGuid() }) is { ErrorCode: "LocalAccountScopeNotApproved", Observations.Count: 0 },
            "Denied, empty, budget-limited and unauthorized local-account observations stay distinct.");
        var directory = Directory.CreateTempSubdirectory("emi-approved-local-accounts-");
        try
        {
            var scan = new ScanReport("0.1.0", "0.1.0", Guid.NewGuid(), "fixture", "custom", now, now, rows.Status,
                [new(Guid.NewGuid(), new("05", "Users and groups"), now, now, 0, rows)]);
            ReportWriter.Write(scan, directory);
            var validator = ReportValidator.LoadSnapshot(directory);
            string html = File.ReadAllText(Path.Combine(directory.FullName, "index.html"));
            string json = JsonSerializer.Serialize(validator.Report, ReportWriter.Json);
            check(validator is { Validation.Valid: true, Classification: DataClassification.Restricted } &&
                html.Contains("NoValueReported", StringComparison.Ordinal) &&
                html.Contains("does not establish that an account never signed in", StringComparison.Ordinal) &&
                !html.Contains(scope.ToString("N"), StringComparison.Ordinal) &&
                !json.Contains(scope.ToString("N"), StringComparison.Ordinal),
                "Validated reports use only opaque account references without inferring never signed in.");
        }
        finally { directory.Delete(recursive: true); }
    }

    private static void CheckApprovedDesktopSessions(Action<bool, string> check)
    {
        Guid scope = Guid.NewGuid(), foreign = Guid.NewGuid(), consoleId = Guid.NewGuid(), rdpId = Guid.NewGuid();
        var now = new DateTimeOffset(2026, 12, 10, 0, 0, 0, TimeSpan.FromHours(3.5));
        const ApprovedDesktopChannels both = ApprovedDesktopChannels.LocalConsole | ApprovedDesktopChannels.RemoteDesktop;
        var consoleRow = new DesktopSessionClaim(consoleId, DesktopSessionState.Active, now.AddMinutes(-60),
            now.AddMinutes(-59), null);
        var rdpRow = new DesktopSessionClaim(rdpId, DesktopSessionState.Disconnected, now.AddMinutes(-19),
            now.AddMinutes(-18), now.AddMinutes(-1));
        var console = new DesktopSessionSample(scope, ApprovedDesktopChannels.LocalConsole, now,
            DesktopSessionCoverage.Complete, [consoleRow, consoleRow]);
        var rdp = new DesktopSessionSample(scope, ApprovedDesktopChannels.RemoteDesktop, now,
            DesktopSessionCoverage.Complete, [rdpRow]);
        Collection Project(ApprovedDesktopChannels granted, params DesktopSessionSample[] supplied) =>
            ApprovedDesktopSessionReport.Project(scope, granted, supplied, now);
        Observation Get(Collection report, string entity, string field) => report.Observations.Single(row =>
            row.Entity.StartsWith("desktop.session:", StringComparison.Ordinal) &&
            row.Entity["desktop.session:".Length..] == entity && row.Field == field);

        var valid = Project(both, console, rdp, rdp with { Scope = foreign });
        check(valid.Status == RunStatus.Success &&
            Get(valid, "LocalConsole", "observedSessionCount").Value is 1 &&
            Get(valid, "RemoteDesktop", "observedSessionCount").Value is 1 &&
            Get(valid, "RemoteDesktop:" + rdpId.ToString("N"), "observedSessionState").Value is "Disconnected" &&
            Get(valid, "RemoteDesktop:" + rdpId.ToString("N"), "disconnectUtc").Value is string timestamp &&
            timestamp.EndsWith("+00:00", StringComparison.Ordinal),
            "Approved local and RDP snapshots retain independent counts, state and UTC timestamps while ignoring foreign samples.");
        var onlyConsole = Project(ApprovedDesktopChannels.LocalConsole, console, rdp);
        var emptyRdp = Project(both, console, rdp with { Sessions = [] });
        var deniedRdp = Project(both, console, rdp with { Coverage = DesktopSessionCoverage.Denied, Sessions = [] });
        var missingRdp = Project(both, console, rdp with { Scope = foreign });
        check(onlyConsole.Observations.All(row => row.Entity.StartsWith("desktop.session:LocalConsole", StringComparison.Ordinal)) &&
            Get(emptyRdp, "RemoteDesktop", "observedSessionCount").Value is 0 &&
            Get(deniedRdp, "RemoteDesktop", "observedSessionCount").Value is null &&
            Get(deniedRdp, "RemoteDesktop", "channelCoverage").Value is "Denied" &&
            Get(missingRdp, "RemoteDesktop", "channelCoverage").Value is "NotCollected",
            "A separate field approval is required; denied and missing evidence never become empty sessions.");
        var conflicts = Project(both, console with { Sessions =
            [consoleRow, consoleRow with { State = DesktopSessionState.Idle, ConnectAt = now.AddTicks(1) }] },
            rdp with { Sessions = [rdpRow with { LogonAt = now.AddTicks(1) }] });
        var limited = Project(both, console, rdp with { Sessions = new DesktopSessionClaim[ApprovedDesktopSessionReport.MaximumSessionsPerChannel + 1] });
        check(conflicts.Status == RunStatus.Partial &&
            Get(conflicts, "LocalConsole:" + consoleId.ToString("N"), "observedSessionState").Value is "ConflictingEvidence" &&
            Get(conflicts, "LocalConsole:" + consoleId.ToString("N"), "connectUtc").ValueStatus == "ConflictingEvidence" &&
            Get(conflicts, "RemoteDesktop:" + rdpId.ToString("N"), "logonUtc").ValueStatus == "InvalidEvidence" &&
            Get(limited, "RemoteDesktop", "channelCoverage").Value is "LimitExceeded",
            "Contradictory states, future timestamps and excessive input fail independently.");
        var directory = Directory.CreateTempSubdirectory("emi-approved-desktop-sessions-");
        try
        {
            var scan = new ScanReport("0.1.0", "0.1.0", Guid.NewGuid(), "fixture", "custom", now, now, valid.Status,
                [new(Guid.NewGuid(), new("05", "Users and groups"), now, now, 0, valid)]);
            ReportWriter.Write(scan, directory);
            var validator = ReportValidator.LoadSnapshot(directory);
            string html = File.ReadAllText(Path.Combine(directory.FullName, "index.html"));
            string json = JsonSerializer.Serialize(validator.Report, ReportWriter.Json);
            check(validator is { Validation.Valid: true, Classification: DataClassification.Restricted } &&
                html.Contains("Approved supplied RDP snapshot", StringComparison.Ordinal) &&
                html.Contains("not proof of endpoint reachability", StringComparison.Ordinal) &&
                !html.Contains(scope.ToString("N"), StringComparison.Ordinal) &&
                !json.Contains(scope.ToString("N"), StringComparison.Ordinal),
                "Validated scoped reporting shows independently sourced sessions without a live connection claim.");
        }
        finally { directory.Delete(recursive: true); }
    }

    private static void CheckApprovedSidMembership(Action<bool, string> check)
    {
        Guid scope = Guid.NewGuid(), foreign = Guid.NewGuid(), root = Guid.NewGuid(), nested = Guid.NewGuid(),
            user = Guid.NewGuid(), unresolved = Guid.NewGuid(), external = Guid.NewGuid();
        const string rootSid = "S-1-5-32-544", nestedSid = "S-1-5-32-545", userSid = "S-1-5-21-10-20-30-1001",
            unknownSid = "S-1-5-21-12-34-56-9999";
        var approval = new LocalMembershipApproval(scope, root, [nested], 2);
        var now = new DateTimeOffset(2026, 12, 10, 0, 0, 0, TimeSpan.FromHours(3.5));
        var direct = new LocalMembershipSnapshot(scope, root, LocalMembershipCoverage.Complete,
            [new(Guid.NewGuid(), userSid), new(Guid.NewGuid(), nestedSid), new(unresolved, unknownSid)]);
        var child = new LocalMembershipSnapshot(scope, nested, LocalMembershipCoverage.Complete,
            [new(Guid.NewGuid(), rootSid)]);
        LocalMemberBinding[] bindings = [new(scope, rootSid, root, LocalMemberKind.Group),
            new(scope, nestedSid, nested, LocalMemberKind.Group), new(scope, userSid, user, LocalMemberKind.User),
            new(foreign, unknownSid, external, LocalMemberKind.User)];
        Collection Project(LocalMembershipApproval granted, params LocalMembershipSnapshot[] given) =>
            ApprovedLocalGroupMembership.Project(granted, given, bindings, now);
        Observation Get(Collection report, string field) => report.Observations.Single(row => row.Field == field);

        var both = Project(approval, direct, child);
        check(both.Status == RunStatus.Partial && Get(both, "observedGroupCount").Value is 2 &&
            Get(both, "resolvedUserEdgeCount").Value is 1 && Get(both, "resolvedGroupEdgeCount").Value is 2 &&
            Get(both, "nestedCycleBackEdgeCount").Value is 1 && Get(both, "unresolvedReferenceCount").Value is 1 &&
            both.Observations.Any(row => row.Entity.EndsWith(unresolved.ToString("N"), StringComparison.Ordinal) &&
                row.Value is "UnresolvedSid") && both.Observations.All(row => row.ObservedAtUtc.Offset == TimeSpan.Zero),
            "Exact local SIDs resolve independent user and nested-group edges; unresolved opaque evidence and observed cycles remain explicit.");
        var limited = Project(approval with { MaxDepth = 0 }, direct, child);
        var unapproved = Project(approval with { ApprovedNestedGroups = [] }, direct, child);
        var missing = Project(approval, direct, child with { Scope = foreign });
        check(Get(limited, "observedGroupCount").Value is 1 && Get(limited, "nestedDepthLimitedCount").Value is 1 &&
            Get(unapproved, "nestedNotApprovedCount").Value is 1 &&
            Get(missing, "incompleteGroupCount").Value is 1 &&
            Get(missing, "nestedCycleBackEdgeCount").Value is 0,
            "Unapproved or depth-limited nesting is not expanded, and a foreign snapshot is missing evidence.");
        var denied = Project(approval, direct with { Coverage = LocalMembershipCoverage.AccessDenied, Claims = [] });
        var capped = Project(approval, direct with { Claims = new LocalMemberClaim[2049] });
        var conflict = Project(approval, direct with { Claims =
            [new(unresolved, "S-1-5-4294967296"), new(unresolved, userSid)] }, child);
        check(Get(denied, "rootCoverage").Value is "AccessDenied" && Get(denied, "observedGroupCount").Value is 0 &&
            Get(capped, "rowLimitExceeded").Value is true &&
            conflict.Observations.Any(row => row.Value is "ConflictingSid") &&
            Project(approval with { Scope = Guid.Empty }, direct)
                is { ErrorCode: "LocalMembershipScopeOrLimit", Observations.Count: 0 },
            "Denied, oversized, contradictory and invalid scopes stay distinct.");

        var directory = Directory.CreateTempSubdirectory("emi-approved-local-membership-");
        try
        {
            var scan = new ScanReport("0.1.0", "0.1.0", Guid.NewGuid(), "fixture", "custom", now, now, both.Status,
                [new(Guid.NewGuid(), new("05", "Users and groups"), now, now, 0, both)]);
            ReportWriter.Write(scan, directory);
            var validator = ReportValidator.LoadSnapshot(directory);
            string html = File.ReadAllText(Path.Combine(directory.FullName, "index.html"));
            string json = JsonSerializer.Serialize(validator.Report, ReportWriter.Json);
            check(validator is { Validation.Valid: true, Classification: DataClassification.Restricted } &&
                html.Contains(unresolved.ToString("N"), StringComparison.Ordinal) &&
                html.Contains("nestedCycleBackEdgeCount", StringComparison.Ordinal) &&
                new[] { rootSid, nestedSid, userSid, unknownSid, root.ToString("N"), user.ToString("N"),
                    scope.ToString("N") }.All(marker => !html.Contains(marker, StringComparison.Ordinal) &&
                    !json.Contains(marker, StringComparison.Ordinal)),
                "Standard bundles keep opaque unresolved references and coverage without raw SIDs, accounts or scope IDs.");
        }
        finally { directory.Delete(recursive: true); }
    }
}
