using EMI.Domain;

namespace EMI.Application.Analysis;

public sealed record SuppliedProcessCounterEvidence(Guid Scope, Guid Timebase, DateTimeOffset CapturedAt,
    ProcessCounterSample Counters);

/// <summary>Reports only authorized matched process-counter windows; all I/O devices are included in observed process I/O.</summary>
public static class ApprovedProcessCounterWindowReport
{
    private const string CoverageText = "Supplied matched process counter evidence. Process I/O spans all devices; it is not physical disk I/O. No live process was queried.";
    private const string Source = "Approved supplied monotonic process counter window";

    public static Collection Project(Guid approvedScope, Guid approvedTimebase, DateTimeOffset assessedAt,
        SuppliedProcessCounterEvidence? start, SuppliedProcessCounterEvidence? end, int? logicalProcessors)
    {
        if (approvedScope == Guid.Empty || approvedTimebase == Guid.Empty || assessedAt == default ||
            (logicalProcessors is < 1 or > 4096))
            return new(RunStatus.Partial, CoverageText, [], "ProcessCounterScopeOrLimit");
        var at = assessedAt.ToUniversalTime();
        const string entity = "process.counterWindow";
        var rows = new List<Observation>();
        if (start is null || end is null)
            return Missing("NotCollected");
        if (start.Scope != approvedScope || end.Scope != approvedScope ||
            start.Timebase != approvedTimebase || end.Timebase != approvedTimebase)
            return Missing("ScopeMismatch");
        if (start.CapturedAt == default || start.CapturedAt > end.CapturedAt || end.CapturedAt > assessedAt)
            return Missing("InvalidCaptureTime");

        var delta = ProcessCounterDelta.Calculate(start.Counters, end.Counters, logicalProcessors);
        if (delta is not { } valid)
            return Missing("NoComparableInstanceOrWindow");
        at = end.CapturedAt.ToUniversalTime();
        var seconds = (decimal)valid.Elapsed.Ticks / TimeSpan.TicksPerSecond;
        var cpu = valid.ProcessorTimeDelta;
        Add("windowCoverage", "Compared");
        Add("windowDuration", seconds, "seconds");
        string cpuEvidence = CounterState(start.Counters.Process.CumulativeProcessorTicks,
            end.Counters.Process.CumulativeProcessorTicks);
        Add("processorTimeDelta", cpu.HasValue ? (decimal)cpu.Value.Ticks / TimeSpan.TicksPerMillisecond : null,
            "milliseconds", cpuEvidence);
        Add("machineCpuCapacityUsed", valid.MachineCpuPercent, "percent",
            valid.MachineCpuPercent is null ? "Unresolved" : "Present");
        var previous = start.Counters.CumulativeIo;
        var latest = end.Counters.CumulativeIo;
        var io = valid.IoDelta;
        AddIo("AllDeviceReadOperations", previous.ReadOperations, latest.ReadOperations, io.ReadOperations, "operations");
        AddIo("AllDeviceWriteOperations", previous.WriteOperations, latest.WriteOperations, io.WriteOperations, "operations");
        AddIo("AllDeviceOtherOperations", previous.OtherOperations, latest.OtherOperations, io.OtherOperations, "operations");
        AddIo("AllDeviceReadBytes", previous.ReadBytes, latest.ReadBytes, io.ReadBytes, "bytes");
        AddIo("AllDeviceWrittenBytes", previous.WrittenBytes, latest.WrittenBytes, io.WrittenBytes, "bytes");
        AddIo("AllDeviceOtherBytes", previous.OtherBytes, latest.OtherBytes, io.OtherBytes, "bytes");
        return new(rows.All(row => row.ValueStatus == "Present") ? RunStatus.Success : RunStatus.Partial, CoverageText, rows.AsReadOnly());

        Collection Missing(string reason)
        {
            Add("windowCoverage", reason);
            return new(RunStatus.Partial, CoverageText, rows.AsReadOnly());
        }
        void AddIo(string name, ulong? left, ulong? right, ulong? count, string unit)
        {
            string status = left is null || right is null ? "NotCollected" : right < left ? "ResetOrWrap" : "Present";
            Add("delta" + name, count, unit, status);
            Add("rate" + name, count.HasValue ? count.Value / seconds : null, unit + "/second", status);
        }
        void Add(string field, object? value, string? unit = null, string status = "Present") =>
            rows.Add(new(entity, field, value, Source, at, unit, ValueStatus: status,
                EvidenceType: "Inferred", Classification: DataClassification.Restricted));
    }

    private static string CounterState(long? left, long? right) => left is null || right is null ? "NotCollected" :
        left < 0 || right < 0 ? "InvalidEvidence" : right < left ? "ResetOrWrap" : "Present";
}
