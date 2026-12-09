namespace EMI.Application.Analysis;

public enum AclEntryKind { Allow, Deny, Unsupported }

[Flags]
public enum AclInheritance
{
    None = 0,
    ObjectInherit = 1,
    ContainerInherit = 2,
    NoPropagateInherit = 4,
    InheritOnly = 8,
    Inherited = 16
}

public enum AclObservationStatus
{
    Observed, NoDiscretionaryAcl, AccessDenied, Unavailable, NotCollected, InvalidEvidence, LimitExceeded
}

/// <summary>One normalized ACL entry. Principal references are opaque, scope-local identifiers.</summary>
public readonly record struct AclEntry(AclEntryKind Kind, AclInheritance Inheritance,
    Guid? PrincipalReference = null, uint? AccessMask = null);

public sealed record AclEntryEvidence
{
    public const int MaximumEntries = 4096;
    private const AclInheritance SupportedFlags = AclInheritance.ObjectInherit | AclInheritance.ContainerInherit |
        AclInheritance.NoPropagateInherit | AclInheritance.InheritOnly | AclInheritance.Inherited;

    public AclObservationStatus Status { get; }
    public IReadOnlyList<AclEntry> Entries { get; }

    private AclEntryEvidence(AclObservationStatus status, IReadOnlyList<AclEntry> entries)
    {
        Status = status;
        Entries = entries;
    }

    /// <summary>
    /// Preserves ordered evidence from an authorized discretionary ACL observation. A missing DACL
    /// and an observed empty DACL are distinct. Unsupported entries keep their position and flags.
    /// </summary>
    public static AclEntryEvidence Preserve(AclObservationStatus status, IReadOnlyList<AclEntry>? entries = null)
    {
        if (status != AclObservationStatus.Observed)
            return entries is null && status is (AclObservationStatus.NoDiscretionaryAcl or
                AclObservationStatus.AccessDenied or AclObservationStatus.Unavailable or AclObservationStatus.NotCollected)
                ? new(status, [])
                : new(AclObservationStatus.InvalidEvidence, []);

        if (entries is null)
            return new(AclObservationStatus.InvalidEvidence, []);
        if (entries.Count > MaximumEntries)
            return new(AclObservationStatus.LimitExceeded, []);

        var preserved = new AclEntry[entries.Count];
        for (int i = 0; i < preserved.Length; i++)
        {
            AclEntry entry = entries[i];
            bool validBody = entry.Kind switch
            {
                AclEntryKind.Allow or AclEntryKind.Deny => entry.PrincipalReference is Guid principal &&
                    principal != Guid.Empty && entry.AccessMask.HasValue,
                AclEntryKind.Unsupported => entry.PrincipalReference is null && entry.AccessMask is null,
                _ => false
            };
            if (!validBody || (entry.Inheritance & ~SupportedFlags) != 0)
                return new(AclObservationStatus.InvalidEvidence, []);
            preserved[i] = entry;
        }

        return new(AclObservationStatus.Observed, Array.AsReadOnly(preserved));
    }
}
