namespace EMI.Application.Analysis;

public enum MemorySlotPopulation { Unavailable, Empty, Populated }
public enum MemoryModuleSource { FirmwareTable, ManagementInventory }
public enum MemoryTopologyCoverage { Invalid, LimitExceeded, NoSlots, Partial, Complete }

public readonly record struct MemoryModuleClaim(
    Guid Slot, MemoryModuleSource Source, MemorySlotPopulation Population,
    ulong? CapacityBytes = null, int? RatedTransfersPerSecondMillions = null,
    int? ConfiguredTransfersPerSecondMillions = null);

public readonly record struct MemoryTransferRateSummary(int KnownSlots, int ConflictingSlots, int? Minimum, int? Maximum);

public readonly record struct MemoryModuleTopologyResult(
    MemoryTopologyCoverage Coverage, int ExpectedSlots = 0, int EmptySlots = 0, int PopulatedSlots = 0,
    int MissingSlots = 0, int UnavailableSlots = 0, int PopulationConflicts = 0,
    int CapacityKnownSlots = 0, int CapacityConflicts = 0, ulong? ObservedCapacityBytes = null,
    MemoryTransferRateSummary RatedMtPerSecond = default, MemoryTransferRateSummary ConfiguredMtPerSecond = default);

/// <summary>Reconciles opaque, caller-scoped memory-slot observations without accessing hardware.</summary>
public static class MemoryModuleTopology
{
    public const int MaximumSlots = 256;
    public const int MaximumClaims = 1024;
    private const ulong MaximumModuleBytes = 16UL * 1024 * 1024 * 1024 * 1024;
    private const int MaximumMtPerSecond = 100_000;

    public static MemoryModuleTopologyResult Summarize(
        IReadOnlyList<Guid> expectedSlots, IReadOnlyList<MemoryModuleClaim> claims)
    {
        ArgumentNullException.ThrowIfNull(expectedSlots);
        ArgumentNullException.ThrowIfNull(claims);
        if (expectedSlots.Count > MaximumSlots || claims.Count > MaximumClaims)
            return new(MemoryTopologyCoverage.LimitExceeded);

        var expected = new HashSet<Guid>();
        foreach (var slot in expectedSlots)
            if (slot == Guid.Empty || !expected.Add(slot))
                return new(MemoryTopologyCoverage.Invalid);

        var bySlot = new Dictionary<Guid, List<MemoryModuleClaim>>();
        foreach (var claim in claims)
        {
            if (!expected.Contains(claim.Slot) || !Valid(claim))
                return new(MemoryTopologyCoverage.Invalid);
            if (!bySlot.TryGetValue(claim.Slot, out var slotClaims))
                bySlot.Add(claim.Slot, slotClaims = []);
            slotClaims.Add(claim);
        }
        if (expected.Count == 0)
            return new(MemoryTopologyCoverage.NoSlots);

        int empty = 0, populated = 0, unavailable = 0, populationConflicts = 0, capacityKnown = 0, capacityConflicts = 0;
        ulong capacityBytes = 0;
        var rated = new RateRange();
        var configured = new RateRange();
        foreach (var slotClaims in bySlot.Values)
        {
            var occupied = slotClaims.Where(claim => claim.Population == MemorySlotPopulation.Populated).ToArray();
            if (slotClaims.Any(claim => claim.Population == MemorySlotPopulation.Empty))
            {
                if (occupied.Length > 0) populationConflicts++;
                else empty++;
                continue;
            }
            if (occupied.Length == 0)
            {
                unavailable++;
                continue;
            }

            populated++;
            var capacities = occupied.Select(claim => claim.CapacityBytes).OfType<ulong>().Distinct().Take(2).ToArray();
            if (capacities.Length == 1) { capacityKnown++; capacityBytes += capacities[0]; }
            else if (capacities.Length > 1) capacityConflicts++;
            rated.Add(occupied.Select(claim => claim.RatedTransfersPerSecondMillions));
            configured.Add(occupied.Select(claim => claim.ConfiguredTransfersPerSecondMillions));
        }

        // Complete describes expected slot population and capacity. Rates have independent coverage and
        // missing slots never turn a known-capacity subtotal into a machine-wide installed RAM measurement.
        var coverage = empty + populated == expected.Count && capacityKnown == populated
            ? MemoryTopologyCoverage.Complete : MemoryTopologyCoverage.Partial;
        ulong? observedBytes = capacityKnown > 0 ? capacityBytes : empty == expected.Count ? 0UL : null;
        return new(coverage, expected.Count, empty, populated, expected.Count - bySlot.Count, unavailable,
            populationConflicts, capacityKnown, capacityConflicts, observedBytes, rated.Result, configured.Result);
    }

    private static bool Valid(MemoryModuleClaim claim) =>
        Enum.IsDefined(claim.Source) && Enum.IsDefined(claim.Population) &&
        claim.CapacityBytes is not (0 or > MaximumModuleBytes) &&
        claim.RatedTransfersPerSecondMillions is not (<= 0 or > MaximumMtPerSecond) &&
        claim.ConfiguredTransfersPerSecondMillions is not (<= 0 or > MaximumMtPerSecond) &&
        (claim.Population == MemorySlotPopulation.Populated ||
            (claim.CapacityBytes, claim.RatedTransfersPerSecondMillions, claim.ConfiguredTransfersPerSecondMillions) is (null, null, null));

    private sealed class RateRange
    {
        internal MemoryTransferRateSummary Result { get; private set; }

        internal void Add(IEnumerable<int?> values)
        {
            var distinct = values.OfType<int>().Distinct().Take(2).ToArray();
            if (distinct.Length == 2)
                Result = Result with { ConflictingSlots = Result.ConflictingSlots + 1 };
            else if (distinct.Length == 1)
            {
                int value = distinct[0];
                Result = Result with
                {
                    KnownSlots = Result.KnownSlots + 1,
                    Minimum = Math.Min(Result.Minimum ?? value, value),
                    Maximum = Math.Max(Result.Maximum ?? value, value)
                };
            }
        }
    }
}
