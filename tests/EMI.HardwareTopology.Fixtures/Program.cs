using System.Text.Json;
using EMI.Application.Analysis;

int checks = 0;
void Check(bool condition, string message)
{
    if (!condition) throw new InvalidOperationException(message);
    checks++;
}

Guid a = Guid.NewGuid(), b = Guid.NewGuid(), c = Guid.NewGuid();
const ulong gib = 1024UL * 1024 * 1024;
var firmware = new MemoryModuleClaim(a, MemoryModuleSource.FirmwareTable, MemorySlotPopulation.Populated, 16 * gib, 5600);
var management = new MemoryModuleClaim(a, MemoryModuleSource.ManagementInventory, MemorySlotPopulation.Populated, 16 * gib,
    ConfiguredTransfersPerSecondMillions: 4800);
var empty = new MemoryModuleClaim(b, MemoryModuleSource.FirmwareTable, MemorySlotPopulation.Empty);

var partial = MemoryModuleTopology.Summarize([a, b, c], [firmware, management, empty]);
Check(partial is { Coverage: MemoryTopologyCoverage.Partial, ExpectedSlots: 3, PopulatedSlots: 1, EmptySlots: 1, MissingSlots: 1,
    CapacityKnownSlots: 1, ObservedCapacityBytes: 16 * gib }, "Agreement across input sources must not double-count the module.");
Check(partial.RatedMtPerSecond == new MemoryTransferRateSummary(1, 0, 5600, 5600) &&
    partial.ConfiguredMtPerSecond == new MemoryTransferRateSummary(1, 0, 4800, 4800),
    "Rated and configured transfer rates are independent MT/s values.");
Check(MemoryModuleTopology.Summarize([b, a, c], [empty, management, firmware, firmware]) == partial,
    "Input order and duplicate corroboration do not change totals.");
Check(MemoryModuleTopology.Summarize([a, b], [firmware, management, empty]) is { Coverage: MemoryTopologyCoverage.Complete },
    "Every expected slot and populated capacity can be covered even if speed evidence is limited.");
Check(MemoryModuleTopology.Summarize([b], [empty]) is { Coverage: MemoryTopologyCoverage.Complete, ObservedCapacityBytes: 0 } &&
    MemoryModuleTopology.Summarize([b], []) is { Coverage: MemoryTopologyCoverage.Partial, ObservedCapacityBytes: null } &&
    MemoryModuleTopology.Summarize([b], [empty with { Population = MemorySlotPopulation.Unavailable }]) is
        { UnavailableSlots: 1, MissingSlots: 0, ObservedCapacityBytes: null },
    "Explicitly empty, not reported and unavailable slots are not interchangeable.");
Check(MemoryModuleTopology.Summarize([a], [firmware, management with { CapacityBytes = 32 * gib }]) is
    { PopulatedSlots: 1, CapacityConflicts: 1, ObservedCapacityBytes: null, RatedMtPerSecond.KnownSlots: 1 },
    "Disagreement on capacity does not erase consistent population or independent transfer-rate evidence.");
Check(MemoryModuleTopology.Summarize([a], [firmware, management with { RatedTransfersPerSecondMillions = 6000 }]) is
    { ObservedCapacityBytes: 16 * gib, RatedMtPerSecond.ConflictingSlots: 1, ConfiguredMtPerSecond.KnownSlots: 1 },
    "A rated-speed conflict cannot invent a range or erase configured speed evidence.");
Check(MemoryModuleTopology.Summarize([a], [firmware, empty with { Slot = a }]) is
    { PopulationConflicts: 1, PopulatedSlots: 0, EmptySlots: 0, ObservedCapacityBytes: null },
    "Population disagreement is a separate state.");
Check(MemoryModuleTopology.Summarize([b], [empty with { CapacityBytes = 1 }]).Coverage == MemoryTopologyCoverage.Invalid &&
    MemoryModuleTopology.Summarize([a], [empty]).Coverage == MemoryTopologyCoverage.Invalid &&
    MemoryModuleTopology.Summarize([a, a], []).Coverage == MemoryTopologyCoverage.Invalid &&
    MemoryModuleTopology.Summarize([a], Enumerable.Repeat(firmware, MemoryModuleTopology.MaximumClaims + 1).ToArray()).Coverage ==
        MemoryTopologyCoverage.LimitExceeded, "Impossible, outside-scope, repeated expected slots and over-budget evidence are rejected.");
Check(!JsonSerializer.Serialize(partial).Contains(a.ToString(), StringComparison.Ordinal), "Output contains aggregates, not slot keys.");
Console.WriteLine($"Memory module topology fixture: {checks} checks passed.");
