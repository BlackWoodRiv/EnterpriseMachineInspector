using System.Text.Json;
using EMI.Reporting;
using EMI.Application.Analysis;
using EMI.Domain;
using EMI.Infrastructure.Windows;
using EMI.Infrastructure.Windows.Collectors;
using Entry = EMI.Infrastructure.Windows.Collectors.WindowsShareCollector.ShareEntry;
using Snapshot = EMI.Infrastructure.Windows.Collectors.WindowsShareCollector.ShareSnapshot;

internal static class WindowsShareTests
{
    internal static async Task RunAsync(Action<bool, string> check)
    {
        CheckScopedShareMetadata(check);
        CheckScopedShareAcl(check);
        CheckApprovedShareValues(check);
        CheckApprovedShareActivity(check);
        var collector = new WindowsShareCollector(() => true, _ => new Snapshot(
            [new Entry("Fixture", 0), new Entry("IPC$", 0x80000003), new Entry("Future", 71)], true));
        var result = await collector.CollectAsync(default);
        Observation Find(string entity, string field) =>
            result.Observations.Single(item => item.Entity == entity && item.Field == field);

        check(result.Status == RunStatus.Partial && result.ErrorCode == "ShareInventoryLimit" &&
            Find("localShares", "observedShareCount").Value is 3,
            "Bounded inventory reports observed count and explicit truncation");
        check(Find("share:Fixture", "type").Value is "Disk" &&
            Find("share:IPC$", "type").Value is "IPC" && Find("share:IPC$", "specialShare").Value is true &&
            Find("share:IPC$", "typeCode").Value is 0x80000003u,
            "Share type flags stay separate from the base type");
        check(Find("share:Future", "type").ValueStatus == "Unresolved" &&
            result.Observations.All(item => item.Classification == DataClassification.Restricted),
            "Unknown types remain explicit and share metadata is Restricted");

        var offline = await new WindowsShareCollector(() => true, _ => new Snapshot([], false, false))
            .CollectAsync(default);
        check(offline.ErrorCode == "ShareServiceUnavailable" &&
            offline.Observations.Single() is { Value: null, ValueStatus: "NotAccessible" },
            "An unavailable service is distinct from an empty inventory");

        var emptyComplete = await new WindowsShareCollector(() => true, _ => new Snapshot([], false))
            .CollectAsync(default);
        var emptyLimited = await new WindowsShareCollector(() => true, _ => new Snapshot([], true))
            .CollectAsync(default);
        check(emptyComplete.ErrorCode is null && emptyLimited.ErrorCode == "ShareInventoryLimit" &&
            emptyComplete.Observations.Single() is { Field: "observedShareCount", Value: 0, ValueStatus: "Present" } &&
            emptyLimited.Observations.Single() is { Field: "observedShareCount", Value: 0, ValueStatus: "Present" },
            "An empty observed page retains an explicit pagination limit instead of establishing complete inventory");
        var expectedShareFields = new[] { "name", "specialShare", "type", "typeCode" };
        check(result.Observations.Where(item => item.Entity.StartsWith("share:", StringComparison.Ordinal))
            .GroupBy(item => item.Entity).All(rows =>
                rows.Select(row => row.Field).Order(StringComparer.Ordinal).SequenceEqual(expectedShareFields)),
            "A truncated local-share sample still exposes only existing name and type metadata");

        var unsupported = new WindowsShareCollector(() => false, _ => throw new InvalidOperationException());
        check((await unsupported.CollectAsync(default)).Status == RunStatus.NotSupported &&
            WindowsInventory.CreateCollectors().Single(module => module.Descriptor.Id == "24") is WindowsShareCollector,
            "Module 24 is independently registered and platform-guarded");
    }
    private static void CheckScopedShareAcl(Action<bool, string> check)
    {
        Guid scope = Guid.NewGuid(), share = Guid.NewGuid(), ntfsId = Guid.NewGuid(), principal = Guid.NewGuid();
        var now = new DateTimeOffset(2026, 12, 10, 0, 0, 0, TimeSpan.FromHours(3.5));
        var authorized = new ShareAclApproval(scope, share, ntfsId);
        AclEntry[] entries =
        [
            new(AclEntryKind.Deny, AclInheritance.None, principal, 2),
            new(AclEntryKind.Allow, AclInheritance.Inherited, principal, 3)
        ];
        var source = new ShareAclObservation(scope, share, now,
            AclEntryEvidence.Preserve(AclObservationStatus.Observed, entries));
        var ntfs = new ShareNtfsReference(scope, share, ntfsId, now.AddMinutes(-1), NtfsReferenceStatus.Observed);
        Collection Project(ShareAclApproval approval, ShareAclObservation evidence, ShareNtfsReference? related) =>
            ApprovedShareAclEvidence.Project(approval, evidence, related);
        Observation Get(Collection report, string field) => report.Observations.Single(row => row.Field == field);

        var matched = Project(authorized, source, ntfs);
        var aceKinds = matched.Observations.Where(row => row.Field == "shareAceKind").ToArray();
        check(matched.Status == RunStatus.Success && Get(matched, "shareAceCount").Value is 2 &&
            aceKinds.Select(row => row.Value).SequenceEqual(new object[] { "Deny", "Allow" }) &&
            aceKinds.Select(row => row.Entity).SequenceEqual(new[] { "share.acl.ace:0", "share.acl.ace:1" }) &&
            Get(matched, "ntfsEvidenceReference") is { Value: string id } && id == ntfsId.ToString("N") &&
            Get(matched, "ntfsEvidenceReference").ObservedAtUtc == ntfs.ObservedAt.ToUniversalTime() &&
            Get(matched, "ntfsEvidenceReference").Source != aceKinds[0].Source,
            "Approved ordered share ACEs and a separate NTFS reference retain distinct provenance.");
        var noNtfsApproval = Project(authorized with { ApprovedNtfsReference = null }, source, ntfs);
        var wrongNtfs = Project(authorized, source, ntfs with { Share = Guid.NewGuid() });
        var deniedNtfs = Project(authorized, source, ntfs with { Status = NtfsReferenceStatus.AccessDenied });
        check(Get(noNtfsApproval, "ntfsReferenceStatus").Value is "NotApproved" &&
            Get(wrongNtfs, "ntfsReferenceStatus").Value is "Unresolved" &&
            Get(deniedNtfs, "ntfsReferenceStatus").Value is "AccessDenied" &&
            new[] { noNtfsApproval, wrongNtfs, deniedNtfs }.All(result =>
                Get(result, "ntfsEvidenceReference").Value is null && Get(result, "shareAceCount").Value is 2),
            "An absent approval, mismatched and denied NTFS sources never introduce a reference or alter the share ACL.");
        var deniedShare = Project(authorized, source with { Acl = AclEntryEvidence.Preserve(AclObservationStatus.AccessDenied) }, ntfs);
        var emptyShare = Project(authorized, source with { Acl = AclEntryEvidence.Preserve(AclObservationStatus.Observed, []) }, ntfs);
        var unsupported = Project(authorized, source with { Acl = AclEntryEvidence.Preserve(AclObservationStatus.Observed,
            [new(AclEntryKind.Unsupported, AclInheritance.None)]) }, ntfs);
        check(Get(deniedShare, "shareAceCount").Value is null && Get(emptyShare, "shareAceCount").Value is 0 &&
            Get(deniedShare, "ntfsEvidenceReference").Value is string &&
            unsupported.Status == RunStatus.Partial && Get(unsupported, "shareAceKind").Value is "Unsupported" &&
            Project(authorized, source with { Scope = Guid.NewGuid() }, ntfs) is
                { ErrorCode: "ShareAclScopeNotApproved", Observations.Count: 0 },
            "Denied, empty, unsupported and unauthorized share evidence stay independent from related NTFS evidence.");
        var directory = Directory.CreateTempSubdirectory("emi-share-acl-");
        try
        {
            var scan = new ScanReport("0.1.0", "0.1.0", Guid.NewGuid(), "fixture", "custom", now, now, matched.Status,
                [new(Guid.NewGuid(), new("24", "Shared folders"), now, now, 0, matched)]);
            ReportWriter.Write(scan, directory);
            var validator = ReportValidator.LoadSnapshot(directory);
            string html = File.ReadAllText(Path.Combine(directory.FullName, "index.html"));
            string json = JsonSerializer.Serialize(validator.Report, ReportWriter.Json);
            check(validator is { Validation.Valid: true, Classification: DataClassification.Restricted } &&
                html.Contains("shareAceKind", StringComparison.Ordinal) &&
                html.Contains("ntfsEvidenceReference", StringComparison.Ordinal) &&
                html.Contains("No combined permissions", StringComparison.Ordinal) &&
                new[] { scope, share }.All(identifier => !html.Contains(identifier.ToString("N"), StringComparison.Ordinal) &&
                    !json.Contains(identifier.ToString("N"), StringComparison.Ordinal)),
                "Standard bundles keep independent share and NTFS provenance without approval IDs or effective access claims.");
        }
        finally { directory.Delete(recursive: true); }
    }

    private static void CheckApprovedShareValues(Action<bool, string> check)
    {
        Guid scope = Guid.NewGuid(), share = Guid.NewGuid();
        var now = new DateTimeOffset(2026, 12, 10, 0, 0, 0, TimeSpan.FromHours(3.5));
        const string path = @"C:\EMI Share\synthetic";
        const string description = "EMI fixture <draft>";
        var approval = new ShareMetadataApproval(scope, share, ApprovedShareFields.Path | ApprovedShareFields.Description);
        var presence = new ShareMetadataObservation(scope, share, ShareFieldEvidence.ObservedPresent,
            ShareFieldEvidence.ObservedPresent);
        var source = new SuppliedShareMetadata(presence, now, path, description);
        Collection Project(ShareMetadataApproval requested, SuppliedShareMetadata data) =>
            ApprovedShareMetadataReport.Project(requested, data);
        Observation Get(Collection report, string field) => report.Observations.Single(row => row.Field == field);

        var both = Project(approval, source);
        var pathOnly = Project(approval with { Fields = ApprovedShareFields.Path }, source);
        var descriptionOnly = Project(approval with { Fields = ApprovedShareFields.Description }, source);
        check(both.Status == RunStatus.Success && Equals(Get(both, "sharePath").Value, path) &&
            Equals(Get(both, "shareDescription").Value, description) &&
            pathOnly.Observations.All(row => row.Field.StartsWith("sharePath", StringComparison.Ordinal)) &&
            descriptionOnly.Observations.All(row => row.Field.StartsWith("shareDescription", StringComparison.Ordinal)) &&
            both.Observations.All(row => row.ObservedAtUtc.Offset == TimeSpan.Zero),
            "Exact share field approvals preserve approved literal values and UTC source metadata independently.");
        var denied = Project(approval, source with { Presence = presence with
            { PathPresence = ShareFieldEvidence.ObservedAbsent, DescriptionPresence = ShareFieldEvidence.AccessDenied } });
        var absent = Project(approval, source with { Path = null, Presence = presence with
            { PathPresence = ShareFieldEvidence.ObservedAbsent } });
        check(Get(denied, "sharePathCoverage").Value is "ConflictingPayload" &&
            Get(denied, "shareDescriptionCoverage").Value is "AccessDenied" &&
            Get(denied, "sharePath").Value is null && Get(denied, "shareDescription").Value is null &&
            Get(absent, "sharePathCoverage").Value is "Absent" && Get(absent, "sharePath").ValueStatus == "Missing",
            "Contradictory, denied and absent fields stay distinct and never expose unavailable payload.");
        string[] invalidPaths = [@"\\isolated-fixture\share", @"\\?\C:\Fixture", @"C:relative",
            @"C:\Fixture\..\Sibling", @"C:\Fixture\NUL.txt", @"C:\Fixture:stream", @"C:\Fixture."];
        check(invalidPaths.All(candidate => Project(approval, source with { Path = candidate }) is { Status: RunStatus.Partial } invalid &&
            Get(invalid, "sharePathCoverage").Value is "InvalidOrMissingPayload" && Get(invalid, "sharePath").Value is null) &&
            Get(Project(approval, source with { Description = "bad\nlabel" }), "shareDescription").Value is null &&
            Project(approval, source with { Presence = presence with { ShareId = Guid.NewGuid() } })
                is { ErrorCode: "ShareMetadataScopeNotApproved", Observations.Count: 0 },
            "Remote, device, traversal, reserved, control-bearing and foreign data fails closed without path access.");
        var directory = Directory.CreateTempSubdirectory("emi-approved-share-metadata-");
        try
        {
            var scan = new ScanReport("0.1.0", "0.1.0", Guid.NewGuid(), "fixture", "custom", now, now, both.Status,
                [new(Guid.NewGuid(), new("24", "Shared folders"), now, now, 0, both)]);
            ReportWriter.Write(scan, directory);
            var validator = ReportValidator.LoadSnapshot(directory);
            string html = File.ReadAllText(Path.Combine(directory.FullName, "index.html"));
            string json = JsonSerializer.Serialize(validator.Report, ReportWriter.Json);
            check(validator is { Validation.Valid: true, Classification: DataClassification.Restricted } &&
                html.Contains("EMI Share", StringComparison.Ordinal) && html.Contains("&lt;draft&gt;", StringComparison.Ordinal) &&
                !html.Contains("<draft>", StringComparison.Ordinal) &&
                new[] { scope, share }.All(identifier => !html.Contains(identifier.ToString("N"), StringComparison.Ordinal) &&
                    !json.Contains(identifier.ToString("N"), StringComparison.Ordinal)),
                "Standard restricted bundles render approved data safely and omit scope/share approval identifiers.");
        }
        finally { directory.Delete(recursive: true); }
    }

    private static void CheckApprovedShareActivity(Action<bool, string> check)
    {
        Guid scope = Guid.NewGuid(), share = Guid.NewGuid(), session = Guid.NewGuid(), other = Guid.NewGuid(),
            linked = Guid.NewGuid(), unknown = Guid.NewGuid(), conflict = Guid.NewGuid();
        var now = new DateTimeOffset(2026, 12, 10, 0, 0, 0, TimeSpan.FromHours(3.5));
        var approval = new ShareActivityApproval(scope, share, ApprovedShareActivityFields.Sessions | ApprovedShareActivityFields.OpenFiles);
        var sessions = new ShareSessionEvidence(scope, share, now, ShareActivityCoverage.Complete, [session, session]);
        var file = new ShareOpenFileEvidence(scope, share, now, ShareActivityCoverage.Complete,
            [new(linked, session), new(linked, session), new(unknown, null),
             new(conflict, session), new(conflict, other)]);
        Collection Project(ShareActivityApproval request, ShareSessionEvidence? sessionEvidence, ShareOpenFileEvidence? fileEvidence) =>
            ApprovedShareActivityEvidence.Project(request, sessionEvidence, fileEvidence, now);
        Observation Get(Collection report, string field) => report.Observations.Single(row => row.Field == field);

        var both = Project(approval, sessions, file);
        check(both.Status == RunStatus.Partial && Get(both, "observedSessionCount").Value is 1 &&
            Get(both, "observedOpenItemCount").Value is 3 && Get(both, "linkedOpenItemCount").Value is 1 &&
            Get(both, "unresolvedOpenItemCount").Value is 1 && Get(both, "ambiguousOpenItemCount").Value is 1 &&
            both.Observations.All(row => row.ObservedAtUtc.Offset == TimeSpan.Zero),
            "Approved local snapshots deduplicate opaque rows and distinguish linked, unknown and conflicting file references.");
        var limited = Project(approval, sessions with { Coverage = ShareActivityCoverage.Truncated }, file);
        var denied = Project(approval, sessions with { Coverage = ShareActivityCoverage.AccessDenied, OpaqueSessions = [] }, file);
        var differentTime = Project(approval, sessions, file with { ObservedAt = now.AddTicks(-1) });
        var empty = Project(approval, sessions with { OpaqueSessions = [] }, file with { OpenFiles = [] });
        check(Get(limited, "observedSessionCount").Value is 1 &&
            Get(denied, "observedSessionCount").Value is null &&
            new[] { limited, denied, differentTime }.All(result => Get(result, "openItemAssociationCoverage").Value is "NotComparable" &&
                Get(result, "linkedOpenItemCount").Value is null) &&
            Get(empty, "observedSessionCount").Value is 0 && Get(empty, "observedOpenItemCount").Value is 0,
            "Incomplete, denied and different-time evidence cannot imply file links; confirmed empty sources report zero.");
        var onlyFile = Project(approval with { Fields = ApprovedShareActivityFields.OpenFiles }, sessions, file);
        var foreign = Project(approval, sessions with { Scope = Guid.NewGuid() }, file);
        var capped = Project(approval, sessions with
            { OpaqueSessions = new Guid[ApprovedShareActivityEvidence.MaximumRecordsPerSource + 1] }, file);
        check(onlyFile.Observations.Select(row => row.Field).SequenceEqual(new[] { "openItemCoverage", "observedOpenItemCount" }) &&
            Get(foreign, "sessionCoverage").Value is "ScopeMismatch" && Get(foreign, "observedSessionCount").Value is null &&
            Get(capped, "sessionCoverage").Value is "LimitExceeded" &&
            Project(approval with { Fields = ApprovedShareActivityFields.None }, sessions, file)
                is { ErrorCode: "ShareActivityScopeNotApproved", Observations.Count: 0 },
            "Separate approvals omit unapproved fields and reject foreign or oversized evidence.");

        var directory = Directory.CreateTempSubdirectory("emi-approved-share-activity-");
        try
        {
            var scan = new ScanReport("0.1.0", "0.1.0", Guid.NewGuid(), "fixture", "custom", now, now, both.Status,
                [new(Guid.NewGuid(), new("24", "Shared folders"), now, now, 0, both)]);
            ReportWriter.Write(scan, directory);
            var validator = ReportValidator.LoadSnapshot(directory);
            string html = File.ReadAllText(Path.Combine(directory.FullName, "index.html"));
            string json = JsonSerializer.Serialize(validator.Report, ReportWriter.Json);
            check(validator is { Validation.Valid: true, Classification: DataClassification.Restricted } &&
                html.Contains("ambiguousOpenItemCount", StringComparison.Ordinal) &&
                html.Contains("no session queries", StringComparison.Ordinal) &&
                new[] { scope, share, session, other, linked, unknown, conflict }.All(identifier =>
                    !html.Contains(identifier.ToString("N"), StringComparison.Ordinal) &&
                    !json.Contains(identifier.ToString("N"), StringComparison.Ordinal)),
                "Standard bundles contain scoped aggregate evidence, no share, file or session identifiers.");
        }
        finally { directory.Delete(recursive: true); }
    }

    private static void CheckScopedShareMetadata(Action<bool, string> check)
    {
        var scope = Guid.Parse("247a0feb-42f3-4848-bccf-92397390d34b");
        var share = Guid.Parse("956e3194-b535-4029-a724-d5d37b049f6c");
        var observed = new ShareMetadataObservation(scope, share, ShareFieldEvidence.ObservedPresent,
            ShareFieldEvidence.ObservedAbsent);
        var path = ShareMetadataScope.Assess(new(scope, share, ApprovedShareFields.Path), observed);
        var description = ShareMetadataScope.Assess(new(scope, share, ApprovedShareFields.Description), observed);
        check(path == new ShareMetadataCoverage(ShareFieldCoverage.ObservedPresent, ShareFieldCoverage.NotApproved) &&
            description == new ShareMetadataCoverage(ShareFieldCoverage.NotApproved, ShareFieldCoverage.ObservedAbsent),
            "An approval for one metadata field cannot disclose presence or absence of the other field");
        var denial = ShareMetadataScope.Assess(new(scope, share, ApprovedShareFields.Path | ApprovedShareFields.Description),
            observed with { PathPresence = ShareFieldEvidence.AccessDenied, DescriptionPresence = ShareFieldEvidence.Unavailable });
        check(denial == new ShareMetadataCoverage(ShareFieldCoverage.AccessDenied, ShareFieldCoverage.Unavailable) &&
            ShareMetadataScope.Assess(new(share, scope, ApprovedShareFields.Path), observed) ==
                new ShareMetadataCoverage(ShareFieldCoverage.NotApproved, ShareFieldCoverage.NotApproved),
            "A different scope exposes neither field, and scoped access denial is not absence");
        bool rejected = false;
        try { _ = ShareMetadataScope.Assess(new(scope, share, (ApprovedShareFields)64), observed); }
        catch (ArgumentException) { rejected = true; }
        check(rejected, "Unrecognized approvals cannot broaden the share metadata allowlist");
    }

}
