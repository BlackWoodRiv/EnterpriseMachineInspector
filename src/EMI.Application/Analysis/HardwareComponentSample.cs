namespace EMI.Application.Analysis;

public enum ProcessorClockKind { DeclaredBase, DeclaredMaximum, ObservedCurrent }

public sealed record DimmComponentSample(Guid ModuleId, ulong? CapacityBytes, uint? ConfiguredTransfersMtPerSecond);
public sealed record ProcessorClockSample(Guid ProcessorId, ProcessorClockKind Kind, uint? FrequencyMhz);
public sealed record ProcessorClockSampleSummary(ProcessorClockKind Kind, int Reported, int Unavailable, int Invalid,
    uint? MinimumMhz, uint? MaximumMhz);
public sealed record HardwareComponentSummary(int DimmsSampled, int CapacitiesReported, int CapacitiesUnavailable,
    int CapacitiesInvalid, ulong? SumOfReportedCapacityBytes, bool CapacitySumOverflow,
    IReadOnlyList<uint> ConfiguredDimmRatesMtPerSecond, IReadOnlyList<ProcessorClockSampleSummary> ProcessorClocks);

/// <summary>Summarizes supplied component samples, never inferring physical topology or measured rate.</summary>
public static class HardwareComponentSample
{
    public const int MaxDimms = 128;
    public const int MaxClockRows = 384;

    public static HardwareComponentSummary Summarize(IEnumerable<DimmComponentSample> dimms,
        IEnumerable<ProcessorClockSample> clocks)
    {
        ArgumentNullException.ThrowIfNull(dimms);
        ArgumentNullException.ThrowIfNull(clocks);

        var modules = new HashSet<Guid>();
        var rates = new SortedSet<uint>();
        int known = 0, missing = 0, invalid = 0;
        ulong total = 0;
        bool overflow = false;
        foreach (var row in dimms)
        {
            if (row is null || modules.Count >= MaxDimms || row.ModuleId == Guid.Empty || !modules.Add(row.ModuleId))
                throw new ArgumentException("Expected unique bounded DIMM samples.", nameof(dimms));
            if (row.CapacityBytes is { } bytes)
            {
                if (bytes == 0)
                    invalid++;
                else
                {
                    known++;
                    if (ulong.MaxValue - total < bytes)
                        overflow = true;
                    if (!overflow)
                        total += bytes;
                }
            }
            else
                missing++;

            if (row.ConfiguredTransfersMtPerSecond is > 0 and { } rate)
                rates.Add(rate);
        }

        var clockIds = new HashSet<(Guid ProcessorId, ProcessorClockKind Kind)>();
        var clockSamples = new Dictionary<ProcessorClockKind, List<ProcessorClockSample>>();
        foreach (var row in clocks)
        {
            if (row is null || clockIds.Count >= MaxClockRows || row.ProcessorId == Guid.Empty ||
                !Enum.IsDefined(row.Kind) || !clockIds.Add((row.ProcessorId, row.Kind)))
                throw new ArgumentException("Expected unique bounded clock samples by processor and kind.", nameof(clocks));
            if (!clockSamples.TryGetValue(row.Kind, out var group))
                clockSamples.Add(row.Kind, group = []);
            group.Add(row);
        }
        var groups = clockSamples.OrderBy(pair => pair.Key).Select(pair =>
        {
            var valid = pair.Value.Where(row => row.FrequencyMhz is > 0).Select(row => row.FrequencyMhz!.Value).ToArray();
            return new ProcessorClockSampleSummary(pair.Key, valid.Length,
                pair.Value.Count(row => row.FrequencyMhz is null), pair.Value.Count(row => row.FrequencyMhz == 0),
                valid.Length > 0 ? valid.Min() : null, valid.Length > 0 ? valid.Max() : null);
        }).ToArray();

        return new(modules.Count, known, missing, invalid, known == 0 || overflow ? null : total,
            overflow, Array.AsReadOnly(rates.ToArray()), Array.AsReadOnly(groups));
    }
}
