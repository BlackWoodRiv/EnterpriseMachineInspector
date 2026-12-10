using EMI.Domain;

namespace EMI.Application.Analysis;

public sealed record SuppliedCpuInventory(Guid Scope, Guid Snapshot, DateTimeOffset CapturedAt,
    CpuEvidenceCoverage SocketCoverage, IReadOnlyList<CpuSocketClaim>? Sockets,
    CpuEvidenceCoverage CacheCoverage, IReadOnlyList<CpuCacheClaim>? Caches, IReadOnlyList<CpuClockClaim>? Clocks);
public sealed record SuppliedDimmInventory(Guid Scope, Guid Snapshot, DateTimeOffset CapturedAt,
    CpuEvidenceCoverage Coverage, IReadOnlyList<DimmComponentSample>? Modules);

/// <summary>Reports supplied memory module inventory, distinct from OS-visible memory and processor clock observations.</summary>
public static class HardwareDimmEvidenceReport
{
    public static Collection Project(SuppliedDimmInventory? input, DateTimeOffset observedAt)
    {
        const string guidance = "Supplied DIMM evidence only. No installed or usable OS RAM, or measured bandwidth claim.";
        const string entity = "hardware.dimmCoverage";
        const string source = "Supplied normalized DIMM records";
        var rows = new List<Observation>();
        if (input is null || input.Coverage == CpuEvidenceCoverage.Unavailable && input.Modules is { Count: 0 })
        {
            Add("inventoryCoverage", "Unavailable");
            return new(RunStatus.Partial, guidance, rows.AsReadOnly());
        }
        if (!Enum.IsDefined(input.Coverage) || input.Coverage == CpuEvidenceCoverage.Unavailable ||
            input.Modules is null)
            return Invalid();

        if (input.Modules.Count > HardwareComponentSample.MaxDimms)
            return LimitExceeded();

        var bounded = input.Modules.Take(HardwareComponentSample.MaxDimms + 1).ToArray();
        if (bounded.Length > HardwareComponentSample.MaxDimms)
            return LimitExceeded();
        if (bounded.Any(row => row is null || row.ModuleId == Guid.Empty))
            return Invalid();
        var distinct = bounded.Distinct().ToArray();
        if (distinct.Select(row => row.ModuleId).Distinct().Count() != distinct.Length)
            return Invalid();

        var summary = HardwareComponentSample.Summarize(distinct, []);
        bool explicitComplete = input.Coverage == CpuEvidenceCoverage.Complete;
        bool completeCapacity = explicitComplete && summary.CapacitiesReported == summary.DimmsSampled &&
            !summary.CapacitySumOverflow;
        int validRates = distinct.Count(row => row.ConfiguredTransfersMtPerSecond is > 0 and <= 65_535);
        int missingRates = distinct.Count(row => row.ConfiguredTransfersMtPerSecond is null);
        int invalidRates = distinct.Length - validRates - missingRates;
        bool complete = completeCapacity && validRates == distinct.Length;
        Add("inventoryCoverage", complete ? "Complete" : "Partial");
        Add("observedModuleCount", summary.DimmsSampled, "count");
        Add("reportedCapacityCount", summary.CapacitiesReported, "count");
        Add("missingCapacityCount", summary.CapacitiesUnavailable, "count");
        Add("invalidCapacityCount", summary.CapacitiesInvalid, "count");
        Add("completeCapacityBytes", completeCapacity ? summary.SumOfReportedCapacityBytes ?? 0UL : null, "bytes");
        Add("capacitySumOverflow", summary.CapacitySumOverflow);
        Add("reportedConfiguredRateCount", validRates, "count");
        Add("missingConfiguredRateCount", missingRates, "count");
        Add("invalidConfiguredRateCount", invalidRates, "count");
        var rates = summary.ConfiguredDimmRatesMtPerSecond.Where(rate => rate <= 65_535).ToArray();
        Add("minimumConfiguredRate", rates.Length > 0 ? rates.Min() : null, "MT/s");
        Add("maximumConfiguredRate", rates.Length > 0 ? rates.Max() : null, "MT/s");
        return new(complete ? RunStatus.Success : RunStatus.Partial, guidance, rows.AsReadOnly());

        Collection LimitExceeded()
        {
            Add("inventoryCoverage", "LimitExceeded");
            return new(RunStatus.Partial, guidance, rows.AsReadOnly(), "DimmEvidenceLimitExceeded");
        }
        Collection Invalid()
        {
            Add("inventoryCoverage", "InvalidOrConflicting");
            return new(RunStatus.Partial, guidance, rows.AsReadOnly(), "DimmEvidenceInvalid");
        }
        void Add(string field, object? value, string? unit = null) =>
            rows.Add(new(entity, field, value, source, observedAt.ToUniversalTime(), unit,
                value is null ? "Unresolved" : "Present", EvidenceType: "Inferred", Classification: DataClassification.Restricted));
    }
}
