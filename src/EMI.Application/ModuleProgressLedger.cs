namespace EMI.Application;

/// <summary>Explicit delivery definitions for all catalog modules, in catalog order.</summary>
public static class ModuleProgressLedger
{
    private static readonly ModuleDeliveryDefinition[] Definitions =
        [.. ModuleProgressCriteria01To20.All, .. ModuleProgressCriteria21To40.All];

    /// <summary>
    /// Returns an independent snapshot. Editing a supplied criteria array cannot modify the ledger.
    /// </summary>
    public static IReadOnlyList<ModuleDeliveryDefinition> All => Array.AsReadOnly(
        Definitions.Select(definition => definition with { Criteria = [.. definition.Criteria] }).ToArray());
}
