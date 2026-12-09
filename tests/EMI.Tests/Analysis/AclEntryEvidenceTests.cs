using System.Text.Json;
using EMI.Application.Analysis;
using EMI.Domain;
using EMI.Reporting;

internal static class AclEntryEvidenceTests
{
    internal static void Run(Action<bool, string> check)
    {
        var principal = new Guid("00000000-0000-0000-0000-000000000025");
        var inheritedAllow = new AclEntry(AclEntryKind.Allow,
            AclInheritance.Inherited | AclInheritance.ContainerInherit, principal, 0x03);
        var explicitDeny = new AclEntry(AclEntryKind.Deny, AclInheritance.ObjectInherit, principal, 0x02);
        var unsupported = new AclEntry(AclEntryKind.Unsupported,
            AclInheritance.Inherited | AclInheritance.InheritOnly);
        var explicitAllow = new AclEntry(AclEntryKind.Allow, AclInheritance.None, principal, 0);
        var entries = new[] { inheritedAllow, explicitDeny, unsupported, explicitAllow, explicitDeny };
        var snapshot = AclEntryEvidence.Preserve(AclObservationStatus.Observed, entries);
        entries[0] = default;
        check(snapshot.Status == AclObservationStatus.Observed &&
            snapshot.Entries.SequenceEqual([inheritedAllow, explicitDeny, unsupported, explicitAllow, explicitDeny]),
            "Preserve order, duplicates, mixed inheritance, and unsupported positions in a detached snapshot");

        check(AclEntryEvidence.Preserve(AclObservationStatus.Observed, []) is { Status: AclObservationStatus.Observed } empty &&
            empty.Entries.Count == 0 &&
            AclEntryEvidence.Preserve(AclObservationStatus.NoDiscretionaryAcl).Status == AclObservationStatus.NoDiscretionaryAcl &&
            AclEntryEvidence.Preserve(AclObservationStatus.AccessDenied).Status == AclObservationStatus.AccessDenied,
            "Empty, absent, and denied ACL observations remain distinct");
        check(AclEntryEvidence.Preserve(AclObservationStatus.Observed).Status == AclObservationStatus.InvalidEvidence &&
            AclEntryEvidence.Preserve(AclObservationStatus.AccessDenied, [explicitAllow]).Status ==
                AclObservationStatus.InvalidEvidence &&
            AclEntryEvidence.Preserve(AclObservationStatus.NoDiscretionaryAcl, []).Status == AclObservationStatus.InvalidEvidence,
            "A declared ACL status cannot conflict with its entry payload");

        foreach (var invalid in new[]
        {
            explicitDeny with { PrincipalReference = Guid.Empty },
            explicitAllow with { AccessMask = null },
            explicitAllow with { Inheritance = (AclInheritance)32 },
            unsupported with { AccessMask = 1 },
            unsupported with { Kind = (AclEntryKind)99 }
        })
            check(AclEntryEvidence.Preserve(AclObservationStatus.Observed, [explicitAllow, invalid])
                is { Status: AclObservationStatus.InvalidEvidence, Entries.Count: 0 },
                "Malformed ACL rows invalidate the supplied sequence without returning a partial ACL");

        check(AclEntryEvidence.Preserve(AclObservationStatus.Observed,
            Enumerable.Repeat(explicitAllow, AclEntryEvidence.MaximumEntries + 1).ToArray())
            is { Status: AclObservationStatus.LimitExceeded, Entries.Count: 0 },
            "Oversized ACL observations return explicit limit coverage");
        CheckPrincipalResolution(check);
        CheckAccessEstimate(check);
    }

    private static void CheckAccessEstimate(Action<bool, string> check)
    {
        Guid scope = Guid.NewGuid(), enabled = Guid.NewGuid(), denyOnly = Guid.NewGuid(), disabled = Guid.NewGuid();
        AclEstimatePrincipal[] token = [new(enabled, AclEstimateMembership.Enabled),
            new(denyOnly, AclEstimateMembership.DenyOnly), new(disabled, AclEstimateMembership.Disabled)];
        var at = new DateTimeOffset(2026, 12, 9, 23, 55, 0, TimeSpan.FromHours(3.5));
        AclEntry Allow(Guid principal, uint bits, AclInheritance flags = AclInheritance.None) =>
            new(AclEntryKind.Allow, flags, principal, bits);
        AclEntry Deny(Guid principal, uint bits) => new(AclEntryKind.Deny, AclInheritance.None, principal, bits);
        Collection Project(AclEntryEvidence acl, uint requested = 3, bool complete = true,
            IReadOnlyList<AclEstimatePrincipal>? identity = null, Guid? evidenceScope = null) =>
            ApprovedAclAccessEstimate.Project(scope, evidenceScope ?? scope, acl, identity ?? token, complete, requested, at);
        string? Status(params AclEntry[] entries) => Project(AclEntryEvidence.Preserve(AclObservationStatus.Observed, entries))
            .Observations.Single(row => row.Field == "estimateState").Value as string;
        check(Status(Deny(denyOnly, 2), Allow(enabled, 3)) == "EstimatedDenied" &&
            Status(Allow(enabled, 3), Deny(denyOnly, 2)) == "EstimatedAllowed" &&
            Status(Allow(enabled, 1), Deny(denyOnly, 1), Allow(enabled, 2)) == "EstimatedAllowed",
            "The supported estimate preserves supplied ACE order and denies only remaining requested bits.");
        check(Status(Allow(denyOnly, 3), Deny(disabled, 1), Allow(enabled, 2)) == "NotGrantedBySuppliedAcl" &&
            Status(Allow(enabled, 3, AclInheritance.InheritOnly)) == "NotGrantedBySuppliedAcl" &&
            Status(Deny(disabled, 2), Allow(enabled, 1, AclInheritance.Inherited), Allow(enabled, 2)) == "EstimatedAllowed",
            "Deny-only members cannot allow, disabled members do not apply, and inherit-only ACEs do not govern the current file.");
        check(Status() == "NotGrantedBySuppliedAcl" &&
            Status(Allow(enabled, 3), new(AclEntryKind.Unsupported, AclInheritance.None)) == "Indeterminate" &&
            Status(new(AclEntryKind.Unsupported, AclInheritance.InheritOnly), Allow(enabled, 3)) == "EstimatedAllowed",
            "An observed empty ACL differs from unsupported applicable ACEs; inherit-only unsupported ACEs do not affect the current file.");
        AclEntryEvidence ready = AclEntryEvidence.Preserve(AclObservationStatus.Observed, [Allow(enabled, 3)]);
        Collection[] unknown =
        [
            Project(ready, 0), Project(ready, 0x80000000), Project(ready, complete: false),
            Project(ready, identity: [new(enabled, AclEstimateMembership.Enabled), new(enabled, AclEstimateMembership.DenyOnly)]),
            Project(AclEntryEvidence.Preserve(AclObservationStatus.AccessDenied)),
            Project(AclEntryEvidence.Preserve(AclObservationStatus.NoDiscretionaryAcl))
        ];
        check(unknown.All(report => report.Status == RunStatus.Partial &&
            report.Observations.Any(row => row is { Field: "estimateState", Value: "Indeterminate" })) &&
            Project(ready, evidenceScope: Guid.NewGuid()) is { ErrorCode: "AclEstimateScopeNotApproved", Observations.Count: 0 },
            "Unknown, conflicting, unsupported or unauthorized inputs cannot acquire an access estimate.");
        var directory = Directory.CreateTempSubdirectory("emi-approved-acl-estimate-");
        try
        {
            var projected = Project(ready);
            var scan = new ScanReport("0.1.0", "0.1.0", Guid.NewGuid(), "fixture", "custom", at, at, projected.Status,
                [new(Guid.NewGuid(), new("25", "NTFS Permissions"), at, at, 0, projected)]);
            ReportWriter.Write(scan, directory);
            var validator = ReportValidator.LoadSnapshot(directory);
            string html = File.ReadAllText(Path.Combine(directory.FullName, "index.html"));
            string json = JsonSerializer.Serialize(validator.Report, ReportWriter.Json);
            check(validator is { Validation.Valid: true, Classification: DataClassification.Restricted } &&
                html.Contains("EstimatedAllowed", StringComparison.Ordinal) &&
                html.Contains("No actual access decision", StringComparison.Ordinal) &&
                projected.Observations.All(row => row.ObservedAtUtc.Offset == TimeSpan.Zero) &&
                new[] { scope, enabled, denyOnly, disabled }.All(identifier => !html.Contains(identifier.ToString("N"),
                    StringComparison.Ordinal) && !json.Contains(identifier.ToString("N"), StringComparison.Ordinal)),
                "Validated bundles communicate scope and estimates without exporting token principals.");
        }
        finally { directory.Delete(recursive: true); }
    }

    private static void CheckPrincipalResolution(Action<bool, string> check)
    {
        Guid scope = Guid.NewGuid(), foreign = Guid.NewGuid();
        Guid known = Guid.NewGuid(), unknown = Guid.NewGuid(), invalid = Guid.NewGuid(),
            missing = Guid.NewGuid(), conflict = Guid.NewGuid(), unreferenced = Guid.NewGuid();
        const string unknownSid = "S-1-5-21-729001-729002-729003-2501";
        const string malformedSid = "S-1-5-4294967296";
        var at = new DateTimeOffset(2026, 12, 9, 23, 30, 0, TimeSpan.FromHours(3.5));
        AclEntry Allow(Guid principal) => new(AclEntryKind.Allow, AclInheritance.None, principal, 1);
        var acl = AclEntryEvidence.Preserve(AclObservationStatus.Observed,
            [Allow(known), Allow(unknown), Allow(known), Allow(invalid), Allow(missing), Allow(conflict)]);
        AclPrincipalSidBinding[] bindings =
        [
            new(scope, known, "S-1-5-18"), new(scope, known, "S-1-5-18"),
            new(scope, unknown, unknownSid), new(scope, invalid, malformedSid),
            new(foreign, known, "S-1-5-19"), new(foreign, missing, "S-1-5-32-544"),
            new(scope, conflict, "S-1-5-11"), new(scope, conflict, "S-1-1-0"),
            new(scope, unreferenced, "S-1-5-20")
        ];
        Collection Project(Guid requestedScope, AclEntryEvidence input, IReadOnlyList<AclPrincipalSidBinding> supplied) =>
            ApprovedAclPrincipalEvidence.Project(scope, requestedScope, input, supplied, at);
        var report = Project(scope, acl, bindings);
        Observation Get(Guid principal, string field) => report.Observations.Single(row =>
            row.Entity == "acl.principal:" + principal.ToString("N") && row.Field == field);
        check(report.Status == RunStatus.Partial &&
            Get(known, "principalResolution").Value is "ResolvedWellKnownRole" &&
            Get(known, "principalRole").Value is "System" &&
            report.Observations.Count == 10 && report.Observations.All(row => row.ObservedAtUtc.Offset == TimeSpan.Zero),
            "Approved ACL references retain order, deduplication and UTC provenance and resolve exact well-known offline roles.");
        check(report.Observations.Where(row => row.Field == "principalResolution").Select(row => row.Value)
            .SequenceEqual(new object[] { "ResolvedWellKnownRole", "UnsupportedSid", "InvalidSid", "BindingMissing",
                "AmbiguousBinding" }) &&
            new[] { unknown, invalid, missing, conflict }.All(principal =>
                Get(principal, "principalRole") is { Value: null, ValueStatus: "Unresolved" }),
            "Unsupported, malformed, missing and ambiguous bindings retain distinct opaque unresolved evidence.");
        check(Project(foreign, acl, bindings) is { ErrorCode: "AclPrincipalScopeNotApproved", Observations.Count: 0 } &&
            Project(scope, AclEntryEvidence.Preserve(AclObservationStatus.AccessDenied), bindings)
                is { ErrorCode: "AclPrincipalEvidenceUnavailable", Observations.Count: 0 } &&
            Project(scope, acl, new AclPrincipalSidBinding[AclEntryEvidence.MaximumEntries + 1])
                is { ErrorCode: "AclPrincipalLimit", Observations.Count: 0 } &&
            Project(scope, AclEntryEvidence.Preserve(AclObservationStatus.Observed, []), bindings)
                is { Status: RunStatus.Success, Observations.Count: 0 },
            "Foreign, denied and oversized scopes fail closed and remain distinct from an observed empty ACL.");

        var directory = Directory.CreateTempSubdirectory("emi-approved-acl-principal-");
        try
        {
            var scan = new ScanReport("0.1.0", "0.1.0", Guid.NewGuid(), "fixture", "custom", at, at, report.Status,
                [new(Guid.NewGuid(), new("25", "NTFS Permissions"), at, at, 0, report)]);
            ReportWriter.Write(scan, directory);
            var validator = ReportValidator.LoadSnapshot(directory);
            string html = File.ReadAllText(Path.Combine(directory.FullName, "index.html"));
            string json = JsonSerializer.Serialize(validator.Report, ReportWriter.Json);
            check(validator is { Validation.Valid: true, Classification: DataClassification.Restricted } &&
                html.Contains("UnsupportedSid", StringComparison.Ordinal) &&
                html.Contains(unknown.ToString("N"), StringComparison.Ordinal) &&
                new[] { unknownSid, malformedSid, "S-1-5-18", unreferenced.ToString("N"), scope.ToString("N") }
                    .All(marker => !html.Contains(marker, StringComparison.Ordinal) &&
                        !json.Contains(marker, StringComparison.Ordinal)),
                "Reports keep unresolved opaque references without account names, raw SIDs, foreign or extra bindings.");
        }
        finally { directory.Delete(recursive: true); }
    }
}
