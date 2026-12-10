namespace EMI.Application.Analysis;

[Flags]
public enum ScopedVirtualizationProviders { None = 0, HyperV = 1, Wsl = 2 }

public enum VirtualizationEvidenceCoverage { Observed, Partial, AccessDenied, Unsupported, NotCollected }
public enum SuppliedHyperVState { Running, Off, Paused, Saved, Transitional }
public enum SuppliedWslState { Running, Stopped }
public enum SuppliedWslGeneration { Wsl1 = 1, Wsl2 = 2 }

public sealed record ApprovedVirtualizationScope(Guid Scope, Guid Snapshot, DateTimeOffset StartsAt,
    DateTimeOffset ExpiresAt, ScopedVirtualizationProviders Providers);

public readonly record struct SuppliedVirtualizationValue<T>(VirtualizationEvidenceCoverage Coverage,
    T? Value = null) where T : struct;

/// <summary>Normalized in-memory evidence for a single provider. A null result means not collected.
/// The rows use snapshot-local ordinals, not host, guest, disk, interface or distribution identifiers.</summary>
public sealed record SuppliedVirtualizationSnapshot<T>(Guid Scope, Guid Snapshot, DateTimeOffset CapturedAt,
    ScopedVirtualizationProviders Provider, VirtualizationEvidenceCoverage Coverage,
    IReadOnlyList<T>? Rows) where T : class;

/// <summary>RAM is assigned memory in bytes; association values are counts, not link identities.</summary>
public sealed record SuppliedHyperVInventoryRow(int Ordinal,
    SuppliedVirtualizationValue<SuppliedHyperVState>? State = null,
    SuppliedVirtualizationValue<int>? VirtualProcessors = null,
    SuppliedVirtualizationValue<long>? AssignedMemoryBytes = null,
    SuppliedVirtualizationValue<int>? VirtualDiskAssociations = null,
    SuppliedVirtualizationValue<int>? VirtualNetworkAssociations = null);

public sealed record SuppliedWslInventoryRow(int Ordinal, SuppliedVirtualizationValue<SuppliedWslState>? State = null,
    SuppliedVirtualizationValue<SuppliedWslGeneration>? Generation = null);
