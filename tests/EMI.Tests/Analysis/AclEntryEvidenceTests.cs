using EMI.Application.Analysis;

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
    }
}
