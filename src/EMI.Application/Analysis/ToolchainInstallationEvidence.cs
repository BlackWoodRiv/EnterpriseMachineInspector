namespace EMI.Application.Analysis;

public enum ToolchainArchitecture { X86, X64, Arm64 }
public enum ToolchainComponentKind { Sdk, Runtime, ApprovedTool }
public enum ToolchainInventoryScope { NotCollected, AccessDenied, ObservedPartial, ObservedComplete }
public enum ToolchainMatchState
{
    BothSources, RegisteredOnly, RegisteredWithoutDiskCoverage, ObservedUnregistered, OnDiskWithoutRegistryCoverage
}

public sealed record ToolchainIdentity(Guid ComponentId, ToolchainComponentKind Kind, ToolchainArchitecture Architecture,
    Version NumericVersion);
public sealed record ToolchainInventory(Guid ScopeId, ToolchainInventoryScope Scope, IReadOnlyList<ToolchainIdentity> Rows);
public sealed record ToolchainComponentMatch(ToolchainIdentity Identity, ToolchainMatchState State);
public sealed record ToolchainEvidenceSummary(ToolchainInventoryScope RegisteredScope, ToolchainInventoryScope OnDiskScope,
    IReadOnlyList<ToolchainComponentMatch> Matches);

/// <summary>Compares typed toolchain evidence already collected within one explicitly matched scope.</summary>
public static class ToolchainInstallationEvidence
{
    public const int MaxRowsPerSource = 1024;

    /// <summary>
    /// An actual on-disk source remains distinct from registry declarations. Completeness is supplied
    /// by the source adapter and limited to the caller's matching approved scope. No locations or
    /// binaries are opened, and neither source establishes successful runtime execution.
    /// </summary>
    public static ToolchainEvidenceSummary Reconcile(ToolchainInventory registered, ToolchainInventory onDisk)
    {
        ArgumentNullException.ThrowIfNull(registered);
        ArgumentNullException.ThrowIfNull(onDisk);
        if (registered.ScopeId == Guid.Empty || registered.ScopeId != onDisk.ScopeId)
            throw new ArgumentException("Only a shared explicit inventory scope can be reconciled.", nameof(onDisk));

        var declarations = Read(registered, nameof(registered));
        var diskObservations = Read(onDisk, nameof(onDisk));

        var matched = declarations.Union(diskObservations).OrderBy(row => row.ComponentId)
            .ThenBy(row => row.Kind).ThenBy(row => row.Architecture).ThenBy(row => row.NumericVersion)
            .Select(row =>
            {
                bool wasRegistered = declarations.Contains(row);
                bool wasObserved = diskObservations.Contains(row);
                var state = wasRegistered && wasObserved ? ToolchainMatchState.BothSources :
                    wasRegistered ? onDisk.Scope == ToolchainInventoryScope.ObservedComplete
                        ? ToolchainMatchState.RegisteredOnly : ToolchainMatchState.RegisteredWithoutDiskCoverage :
                    registered.Scope == ToolchainInventoryScope.ObservedComplete
                        ? ToolchainMatchState.ObservedUnregistered : ToolchainMatchState.OnDiskWithoutRegistryCoverage;
                return new ToolchainComponentMatch(row, state);
            }).ToArray();

        return new(registered.Scope, onDisk.Scope, Array.AsReadOnly(matched));
    }

    private static HashSet<ToolchainIdentity> Read(ToolchainInventory inventory, string parameter)
    {
        ArgumentNullException.ThrowIfNull(inventory, parameter);
        if (!Enum.IsDefined(inventory.Scope) || inventory.Rows is null ||
            inventory.Rows.Count > MaxRowsPerSource ||
            (inventory.Scope is ToolchainInventoryScope.NotCollected or ToolchainInventoryScope.AccessDenied &&
                inventory.Rows.Count > 0))
            throw new ArgumentException("Expected a bounded typed inventory scope.", parameter);

        var rows = new HashSet<ToolchainIdentity>();
        int seen = 0;
        foreach (var row in inventory.Rows)
        {
            if (++seen > MaxRowsPerSource || row is null || row.ComponentId == Guid.Empty ||
                !Enum.IsDefined(row.Kind) || !Enum.IsDefined(row.Architecture) || row.NumericVersion is null ||
                inventory.Scope is ToolchainInventoryScope.NotCollected or ToolchainInventoryScope.AccessDenied)
                throw new ArgumentException("Invalid toolchain component evidence.", parameter);
            rows.Add(row);
        }
        return rows;
    }
}
