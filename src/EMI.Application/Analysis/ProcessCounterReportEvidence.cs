using EMI.Domain;

namespace EMI.Application.Analysis;

/// <summary>Produces anonymous report observations from two already-supplied monotonic process samples.</summary>
public static class ProcessCounterReportEvidence
{
    public static Collection Project(ProcessCounterSample start, ProcessCounterSample end,
        int? logicalProcessorCount, DateTimeOffset projectedAt)
    {
        const string entity = "processCounterWindow";
        const string source = "Supplied monotonic process samples";
        var at = projectedAt.ToUniversalTime();
        Observation Field(string name, object? value, string? unit = null) =>
            new(entity, name, value, source, at, unit, value is null ? "Unresolved" : "Present", "Inferred");

        var delta = ProcessCounterDelta.Calculate(start, end, logicalProcessorCount);
        if (delta is not { } valid)
            return new(RunStatus.Partial, "No comparable process-counter window was observed.",
                [Field("comparableWindow", false)]);

        var io = valid.IoDelta;
        decimal Milliseconds(TimeSpan elapsed) => (decimal)elapsed.Ticks / TimeSpan.TicksPerMillisecond;
        Observation[] observations =
        [
            Field("comparableWindow", true),
            Field("windowDuration", Milliseconds(valid.Elapsed), "milliseconds"),
            Field("processorTimeDelta", valid.ProcessorTimeDelta is { } time ? Milliseconds(time) : null, "milliseconds"),
            Field("machineCpuCapacityUsed", valid.MachineCpuPercent, "percent"),
            Field("allDeviceReadOperations", io.ReadOperations, "operations"),
            Field("allDeviceWriteOperations", io.WriteOperations, "operations"),
            Field("allDeviceOtherOperations", io.OtherOperations, "operations"),
            Field("allDeviceReadBytes", io.ReadBytes, "bytes"),
            Field("allDeviceWrittenBytes", io.WrittenBytes, "bytes"),
            Field("allDeviceOtherBytes", io.OtherBytes, "bytes")
        ];
        return new(observations.All(row => row.Value is not null) ? RunStatus.Success : RunStatus.Partial,
            "CPU time and cumulative all-device I/O deltas over one monotonic comparison window.", Array.AsReadOnly(observations));
    }
}
