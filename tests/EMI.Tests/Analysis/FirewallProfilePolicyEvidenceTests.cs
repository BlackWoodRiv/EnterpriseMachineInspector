using EMI.Reporting;
using EMI.Domain;
using System.Text.Json;
using EMI.Application.Analysis;

internal static class FirewallProfilePolicyEvidenceTests
{
    internal static void Run(Action<bool, string> check)
    {
        CheckApprovedFilterAssociations(check);
        CheckApprovedStoreComparison(check);
        CheckApprovedThirdPartyPolicy(check);
        const FirewallProfileScope domain = FirewallProfileScope.Domain;
        const FirewallProfileScope privateProfile = FirewallProfileScope.Private;
        const FirewallProfileScope publicProfile = FirewallProfileScope.Public;
        const FirewallPolicySource local = FirewallPolicySource.LocalDeclaration;
        const FirewallPolicySource policy = FirewallPolicySource.GroupPolicyDeclaration;
        const FirewallPolicySource effective = FirewallPolicySource.EffectiveProvider;
        const FirewallDefaultAction allow = FirewallDefaultAction.Allow;
        const FirewallDefaultAction block = FirewallDefaultAction.Block;
        var localDomain = new FirewallPolicySample(domain, local, true, block, allow);
        var rows = FirewallProfilePolicyEvidence.Summarize([
            localDomain, localDomain, new(domain, policy, false, null, allow),
            new(publicProfile, effective, true, block, null), new(publicProfile, effective, null, allow, null)
        ]);
        FirewallPolicyCoverage Find(FirewallProfileScope a, FirewallPolicySource b) =>
            rows.Single(row => row.Profile == a && row.Source == b);
        check(rows.Count == 9 && Find(domain, local) == new FirewallPolicyCoverage(domain, local, 3, 0, 0) &&
            Find(domain, policy) == new FirewallPolicyCoverage(domain, policy, 2, 1, 0) &&
            Find(domain, effective) == new FirewallPolicyCoverage(domain, effective, 0, 3, 0),
            "Local and policy declarations cannot stand in for observed effective firewall policy");
        check(Find(publicProfile, effective) == new FirewallPolicyCoverage(publicProfile, effective, 1, 1, 1) &&
            Find(privateProfile, effective) == new FirewallPolicyCoverage(privateProfile, effective, 0, 3, 0),
            "Missing and conflicting fields from the same source remain distinct in coverage");
        check(Reject(() => FirewallProfilePolicyEvidence.Summarize([localDomain with { DefaultInbound = (FirewallDefaultAction)9 }])) &&
            Reject(() => FirewallProfilePolicyEvidence.Summarize(
                Enumerable.Repeat(localDomain, FirewallProfilePolicyEvidence.MaxSamples + 1))),
            "Unsupported or oversized inputs cannot create a profile coverage claim");
    }

    private static bool Reject(Action operation)
    {
        try { operation(); }
        catch (ArgumentException) { return true; }
        return false;
    }
    private static void CheckApprovedFilterAssociations(Action<bool, string> check)
    {
        Guid scope = Guid.NewGuid(), foreign = Guid.NewGuid(), rule = Guid.NewGuid(), other = Guid.NewGuid();
        var now = new DateTimeOffset(2026, 12, 9, 20, 0, 0, TimeSpan.FromHours(3.5));
        var declaration = new SuppliedFirewallRule(scope, rule, now.AddMinutes(-1),
            SuppliedFirewallDirection.Inbound, SuppliedFirewallAction.Block);
        SuppliedFirewallFilter[] rows =
        [
            new(scope, rule, now, FirewallFilterFamily.Address, FirewallFilterState.Observed, FirewallFilterCategory.RestrictedAddress),
            new(scope, rule, now, FirewallFilterFamily.Port, FirewallFilterState.Observed, FirewallFilterCategory.RestrictedPort),
            new(scope, rule, now, FirewallFilterFamily.Application, FirewallFilterState.Observed, FirewallFilterCategory.ApplicationReference),
            new(scope, rule, now, FirewallFilterFamily.Service, FirewallFilterState.Observed, FirewallFilterCategory.ServiceReference),
            new(scope, rule, now, FirewallFilterFamily.Protocol, FirewallFilterState.Observed, FirewallFilterCategory.Tcp)
        ];
        Collection Project(SuppliedFirewallRule[] declarations, params SuppliedFirewallFilter[] captured) =>
            ApprovedFirewallFilterReport.Project(scope, [rule], declarations, captured, now);
        Observation Get(Collection report, string suffix, string field) =>
            report.Observations.Single(row => row.Entity == "firewall.approvedRule:1" + suffix && row.Field == field);

        var valid = Project([declaration], [.. rows, rows[0], rows[0] with { Scope = foreign }, rows[1] with { RuleReference = other }]);
        check(valid.Status == RunStatus.Success &&
            Get(valid, "", "declaredAction").Value is "Block" &&
            Get(valid, ".Address", "declaredFilterCategory").Value is "RestrictedAddress" &&
            Get(valid, ".Port", "declaredFilterCategory").Value is "RestrictedPort" &&
            Get(valid, ".Application", "declaredFilterCategory").Value is "ApplicationReference" &&
            Get(valid, ".Service", "declaredFilterCategory").Value is "ServiceReference" &&
            Get(valid, ".Protocol", "declaredFilterCategory").Value is "Tcp" &&
            valid.Observations.All(row => row.ObservedAtUtc.Offset == TimeSpan.Zero),
            "Approved local rule selects only exact same-scope filter declarations for the five filter families.");
        var limited = Project([declaration], rows[0] with { Category = null, State = FirewallFilterState.AccessDenied },
            rows[1] with { Category = FirewallFilterCategory.AnyDeclared }, rows[4] with { ObservedAt = now.AddHours(-1) });
        check(limited.Status == RunStatus.Partial &&
            Get(limited, ".Address", "filterCoverage").Value is "AccessDenied" &&
            Get(limited, ".Application", "filterCoverage").Value is "NotCollected" &&
            Get(limited, ".Protocol", "filterCoverage").Value is "OutsideComparisonWindow" &&
            Get(limited, ".Port", "declaredFilterCategory").Value is "AnyDeclared",
            "Denied, missing and stale fields do not become implicitly unrestricted filters.");
        var conflict = Project([declaration], rows[1], rows[1] with { Category = FirewallFilterCategory.AnyDeclared },
            rows[2] with { Category = FirewallFilterCategory.Tcp });
        var badRule = Project([declaration, declaration with { Action = SuppliedFirewallAction.Allow }], rows);
        check(Get(conflict, ".Port", "filterCoverage").Value is "Ambiguous" &&
            Get(conflict, ".Application", "filterCoverage").Value is "InvalidEvidence" &&
            Get(badRule, "", "ruleCoverage").Value is "Ambiguous" && badRule.Observations.Count == 1,
            "Contradictory rule and malformed filter associations cannot choose arbitrary declarations.");

        var directory = Directory.CreateTempSubdirectory("emi-approved-firewall-filters-");
        try
        {
            var scan = new ScanReport("0.1.0", "0.1.0", Guid.NewGuid(), "fixture", "custom", now, now, valid.Status,
                [new(Guid.NewGuid(), new("07", "Windows Firewall"), now, now, 0, valid)]);
            ReportWriter.Write(scan, directory);
            var validator = ReportValidator.LoadSnapshot(directory);
            string html = File.ReadAllText(Path.Combine(directory.FullName, "index.html"));
            string json = JsonSerializer.Serialize(validator.Report, ReportWriter.Json);
            check(validator is { Validation.Valid: true, Classification: DataClassification.Restricted } &&
                html.Contains("declaredFilterCategory", StringComparison.Ordinal) &&
                html.Contains("No firewall operation", StringComparison.Ordinal) &&
                new[] {scope, rule, foreign, other}.All(identifier => !html.Contains(identifier.ToString("N"), StringComparison.Ordinal) &&
                    !json.Contains(identifier.ToString("N"), StringComparison.Ordinal)),
                "Standard reports preserve categories only, with no rule identity or endpoint assessment.");
        }
        finally { directory.Delete(recursive: true); }
    }
    private static void CheckApprovedStoreComparison(Action<bool, string> check)
    {
        Guid scope = Guid.NewGuid(), snapshot = Guid.NewGuid(), rule = Guid.NewGuid(), foreign = Guid.NewGuid();
        var now = new DateTimeOffset(2026, 12, 9, 20, 0, 0, TimeSpan.FromHours(3.5));
        const FirewallPolicySource local = FirewallPolicySource.LocalDeclaration;
        const FirewallPolicySource policy = FirewallPolicySource.GroupPolicyDeclaration;
        const FirewallPolicySource effective = FirewallPolicySource.EffectiveProvider;
        const SuppliedFirewallStoreCoverage complete = SuppliedFirewallStoreCoverage.Complete;
        var localStore = new SuppliedFirewallStore(scope, snapshot, local, now, complete);
        var policyStore = localStore with { Source = policy };
        var effectiveStore = localStore with { Source = effective };
        var item = new SuppliedFirewallStoreRule(scope, snapshot, local, rule, SuppliedFirewallStoreFilters.Complete);
        Collection Project(SuppliedFirewallStore[] stores, params SuppliedFirewallStoreRule[] rules) =>
            ApprovedFirewallStoreComparison.Project(scope, snapshot, now, [rule], stores, rules);
        Observation Get(Collection report, FirewallPolicySource source, string field, bool isRule = true) =>
            report.Observations.Single(row => row.Entity == "firewall.approvedStore." + source +
                (isRule ? ".rule:1" : "") && row.Field == field);

        var exact = Project([localStore, policyStore, effectiveStore],
            item, item, item with { Source = effective, Snapshot = foreign },
            item with { Source = policy, Scope = foreign }, item with { Source = policy, RuleReference = foreign });
        check(exact.Status == RunStatus.Success &&
            Get(exact, local, "ruleCoverage").Value is "PresentInSuppliedStore" &&
            Get(exact, effective, "ruleCoverage").Value is "AbsentFromCompleteComparableStore" &&
            Get(exact, policy, "ruleCoverage").Value is "AbsentFromCompleteComparableStore" &&
            Get(exact, effective, "filterCoverage").Value is "NotApplicable" &&
            Get(exact, effective, "storeCoverage", false).EvidenceType == "Observed" &&
            Get(exact, policy, "storeCoverage", false).EvidenceType == "Configured",
            "A complete store supports only exact supplied scoped reference comparisons, with source provenance.");
        var gaps = Project([localStore, policyStore with { Coverage = SuppliedFirewallStoreCoverage.Partial },
            effectiveStore with { Coverage = SuppliedFirewallStoreCoverage.AccessDenied }],
            item with { Filters = SuppliedFirewallStoreFilters.Partial });
        check(gaps.Status == RunStatus.Partial &&
            Get(gaps, local, "ruleCoverage").Value is "PresentInSuppliedStore" &&
            Get(gaps, local, "filterCoverage").Value is "Partial" &&
            Get(gaps, policy, "ruleCoverage").Value is "UnknownInPartialStore" &&
            Get(gaps, effective, "ruleCoverage").Value is "AccessDenied",
            "Filter gaps and denied or partial source coverage stay independent of observed rule presence.");
        var bad = Project([localStore, policyStore with { Coverage = SuppliedFirewallStoreCoverage.AccessDenied },
            effectiveStore with { ObservedAt = now.AddSeconds(1) }],
            item, item with { Filters = SuppliedFirewallStoreFilters.Unavailable }, item with { Source = policy });
        check(bad.Status == RunStatus.Partial &&
            Get(bad, local, "ruleCoverage").Value is "Ambiguous" &&
            Get(bad, policy, "storeCoverage", false).Value is "InvalidEvidence" &&
            Get(bad, effective, "storeCoverage", false).Value is "InvalidEvidence" &&
            Get(Project([localStore]), effective, "ruleCoverage").Value is "NotCollected",
            "Conflicting rules, inconsistent sources and future evidence never produce authoritative store comparisons.");
        var invalid = ApprovedFirewallStoreComparison.Project(scope, snapshot, now, [rule, rule], [], []);
        check(invalid.Status == RunStatus.Partial && invalid.Observations.Count == 0,
            "Duplicate approvals fail closed before projecting any rule.");

        var directory = Directory.CreateTempSubdirectory("emi-approved-firewall-stores-");
        try
        {
            var scan = new ScanReport("0.1.0", "0.1.0", Guid.NewGuid(), "fixture", "custom", now, now, gaps.Status,
                [new(Guid.NewGuid(), new("07", "Windows Firewall"), now, now, 0, gaps)]);
            ReportWriter.Write(scan, directory);
            var validator = ReportValidator.LoadSnapshot(directory);
            string html = File.ReadAllText(Path.Combine(directory.FullName, "index.html"));
            string json = JsonSerializer.Serialize(validator.Report, ReportWriter.Json);
            check(validator is { Validation.Valid: true, Classification: DataClassification.Restricted } &&
                html.Contains("UnknownInPartialStore", StringComparison.Ordinal) &&
                html.Contains("No enforcement, precedence, removal, or reachability inference", StringComparison.Ordinal) &&
                new[] {scope, snapshot, rule, foreign}.All(identifier =>
                    !html.Contains(identifier.ToString("D"), StringComparison.OrdinalIgnoreCase) &&
                    !json.Contains(identifier.ToString("D"), StringComparison.OrdinalIgnoreCase)),
                "Standard report preserves coverage gaps and excludes opaque reference tokens.");
        }
        finally { directory.Delete(recursive: true); }
    }
    private static void CheckApprovedThirdPartyPolicy(Action<bool, string> check)
    {
        Guid scope = Guid.NewGuid(), snapshot = Guid.NewGuid(), provider = Guid.NewGuid(), other = Guid.NewGuid();
        var now = new DateTimeOffset(2026, 12, 9, 20, 0, 0, TimeSpan.FromHours(3.5));
        var entry = new SuppliedAdapterPolicy(scope, snapshot, provider, SuppliedFirewallPolicyOrigin.ThirdPartyAdapter,
            1, now, SuppliedAdapterPolicyCoverage.Complete, new(3, 5, 1));
        var windows = entry with { Origin = SuppliedFirewallPolicyOrigin.WindowsPolicy, Counts = new(97, 0, 0) };
        Collection Project(params SuppliedAdapterPolicy[] rows) =>
            ApprovedThirdPartyFirewallPolicy.Project(scope, snapshot, now, [provider], rows);
        Observation Get(Collection report, string field) => report.Observations.Single(row => row.Field == field);

        var valid = Project(entry, entry, windows, entry with { Provider = other }, entry with { Snapshot = other },
            entry with { Scope = other });
        check(valid.Status == RunStatus.Success && Get(valid, "declaredAllowCount").Value is 3 &&
            Get(valid, "declaredBlockCount").Value is 5 && Get(valid, "declaredUnclassifiedCount").Value is 1 &&
            valid.Observations.All(o => o.EvidenceType == "Configured" && o.ObservedAtUtc.Offset == TimeSpan.Zero),
            "Only supplied approved third-party declarations from the exact snapshot and scope are projected.");
        var noThirdParty = Project(windows);
        check(noThirdParty.Status == RunStatus.Partial &&
            Get(noThirdParty, "policyCoverage").Value is "NotCollected" && noThirdParty.Observations.Count == 1,
            "Windows declarations cannot substantiate third-party policy coverage.");
        var limited = ApprovedThirdPartyFirewallPolicy.Project(scope, snapshot, now, [provider, other],
            [entry with { Coverage = SuppliedAdapterPolicyCoverage.Partial },
             entry with { Provider = other, Coverage = SuppliedAdapterPolicyCoverage.AccessDenied, Counts = null }]);
        check(limited.Status == RunStatus.Partial &&
            limited.Observations.Count(o => o.Field == "policyCoverage") == 2 &&
            limited.Observations.Any(o => o.Field == "policyCoverage" && o.Value is "AccessDenied") &&
            limited.Observations.Any(o => o.Field == "policyCoverage" && o.Value is "Partial") &&
            limited.Observations.Count(o => o.Field == "declaredAllowCount") == 1,
            "Missing third-party evidence is per provider; denied coverage does not invent a zero count.");
        check(Get(Project(entry with { SchemaVersion = 2 }), "policyCoverage").Value is "UnsupportedSchema" &&
            Get(Project(entry with { Origin = (SuppliedFirewallPolicyOrigin)99 }), "policyCoverage").Value is "UnsupportedOrigin" &&
            Get(Project(entry with { Counts = new(int.MaxValue, int.MaxValue, 0) }), "policyCoverage").Value is "InvalidEvidence" &&
            Get(Project(entry with { ObservedAt = now.AddTicks(1) }), "policyCoverage").Value is "InvalidEvidence" &&
            Get(Project(entry, entry with { Counts = new(2, 5, 1) }), "policyCoverage").Value is "Ambiguous",
            "Unsupported, malformed, contradictory and future inputs do not produce policy claims.");
        check(ApprovedThirdPartyFirewallPolicy.Project(scope, snapshot, now, [provider, provider], []).Observations.Count == 0,
            "Ambiguous approved providers fail closed before projecting any declaration.");

        var directory = Directory.CreateTempSubdirectory("emi-approved-third-party-firewall-");
        try
        {
            var scan = new ScanReport("0.1.0", "0.1.0", Guid.NewGuid(), "fixture", "custom", now, now, valid.Status,
                [new(Guid.NewGuid(), new("07", "Windows Firewall"), now, now, 0, valid)]);
            ReportWriter.Write(scan, directory);
            var validator = ReportValidator.LoadSnapshot(directory);
            string html = File.ReadAllText(Path.Combine(directory.FullName, "index.html"));
            string json = JsonSerializer.Serialize(validator.Report, ReportWriter.Json);
            check(validator is { Validation.Valid: true, Classification: DataClassification.Restricted } &&
                html.Contains("declaredAllowCount", StringComparison.Ordinal) &&
                html.Contains("not evidence of enforcement, exposure, or reachability", StringComparison.Ordinal) &&
                new[] {scope, snapshot, provider, other}.All(identifier =>
                    !html.Contains(identifier.ToString("D"), StringComparison.OrdinalIgnoreCase) &&
                    !json.Contains(identifier.ToString("D"), StringComparison.OrdinalIgnoreCase)),
                "Standard reports preserve declared third-party counts and exclude opaque tokens or exposure assertions.");
        }
        finally { directory.Delete(recursive: true); }
    }
}
