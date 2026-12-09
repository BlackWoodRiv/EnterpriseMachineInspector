using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using EMI.Abstractions;
using EMI.Domain;

namespace EMI.Infrastructure.Windows.Collectors;

public sealed class WindowsProcessCollector : ICollector
{
    internal const int MaximumProcesses = 2048;

    private readonly Func<bool> isSupported;
    private readonly Func<CancellationToken, ProcessSnapshot> takeSnapshot;

    public WindowsProcessCollector() : this(OperatingSystem.IsWindows, ReadLocalProcesses)
    {
    }

    internal WindowsProcessCollector(Func<bool> isSupported, Func<CancellationToken, ProcessSnapshot> takeSnapshot)
    {
        this.isSupported = isSupported;
        this.takeSnapshot = takeSnapshot;
    }

    public CollectorDescriptor Descriptor { get; } = new("10", "Processes and performance");

    public Task<Collection> CollectAsync(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (!isSupported())
            return Task.FromResult(new Collection(RunStatus.NotSupported, "Live collection requires Windows.", []));

        var snapshot = takeSnapshot(cancellationToken);
        var observations = new List<Observation>();
        int workingReported = 0, workingDenied = 0, workingUnresolved = 0, workingZero = 0;
        int cpuReported = 0, cpuDenied = 0, cpuUnresolved = 0, cpuObservedZero = 0;
        int threadsReported = 0, threadsDenied = 0, threadsUnresolved = 0;
        const string handleSource = "Process.HandleCount";
        int handlesReported = 0, handlesDenied = 0, handlesUnresolved = 0;
        long sampledHandles = 0;
        foreach (var process in snapshot.Entries)
        {
            cancellationToken.ThrowIfCancellationRequested();
            string pid = process.Id.ToString(CultureInfo.InvariantCulture);
            string entity = process.StartTime.Value is DateTimeOffset start
                ? $"process:{pid}@{start.ToUniversalTime():O}" : $"process:{pid}";
            observations.Add(new Observation(entity, "processId", process.Id, "Process.Id", process.ObservedAtUtc));
            observations.Add(new Observation(entity, "name", process.Name.Value, "Process.ProcessName", process.ObservedAtUtc,
                ValueStatus: process.Name.Status));
            observations.Add(new Observation(entity, "startTimeUtc", process.StartTime.Value, "Process.StartTime",
                process.ObservedAtUtc, ValueStatus: process.StartTime.Status));
            var workingSet = process.WorkingSet;
            string workingStatus = workingSet.Status == "Present" && workingSet.Value is >= 0 ? "Present"
                : workingSet.Status == "NotAccessible" ? "NotAccessible" : "Unresolved";
            if (workingStatus == "Present")
            {
                workingReported++;
                if (workingSet.Value == 0) workingZero++;
            }
            else if (workingStatus == "NotAccessible")
                workingDenied++;
            else
                workingUnresolved++;
            observations.Add(new Observation(entity, "workingSet", workingStatus == "Present" ? workingSet.Value : null,
                "Process.WorkingSet64", process.ObservedAtUtc, "bytes", workingStatus));
            observations.Add(new Observation(entity, "privateMemory", process.PrivateMemory.Value, "Process.PrivateMemorySize64",
                process.ObservedAtUtc, "bytes", process.PrivateMemory.Status));
            var processorTime = process.TotalProcessorMilliseconds;
            string cpuStatus = processorTime.Status == "Present" && processorTime.Value is double time &&
                double.IsFinite(time) && time >= 0 ? "Present"
                : processorTime.Status == "NotAccessible" ? "NotAccessible" : "Unresolved";
            switch (cpuStatus)
            {
                case "Present":
                    cpuReported++;
                    if (processorTime.Value == 0) cpuObservedZero++;
                    break;
                case "NotAccessible": cpuDenied++; break;
                default: cpuUnresolved++; break;
            }
            observations.Add(new Observation(entity, "totalProcessorTime", cpuStatus == "Present" ? processorTime.Value : null,
                "Process.TotalProcessorTime", process.ObservedAtUtc, "milliseconds", cpuStatus));
            const string threadSource = "Process.Threads.Count";
            string threadStatus = process.ThreadCount is { Status: "Present", Value: >= 0 } ? "Present"
                : process.ThreadCount?.Status == "NotAccessible" ? "NotAccessible" : "Unresolved";
            switch (threadStatus)
            {
                case "Present": threadsReported++; break;
                case "NotAccessible": threadsDenied++; break;
                default: threadsUnresolved++; break;
            }
            observations.Add(new Observation(entity, "threadCount",
                threadStatus == "Present" ? process.ThreadCount?.Value : null,
                threadSource, process.ObservedAtUtc, "count", threadStatus));
            if (process.HandleCount is { Status: "Present", Value: int handles } && handles >= 0)
            {
                handlesReported++;
                sampledHandles += handles;
            }
            else if (process.HandleCount?.Status == "NotAccessible")
                handlesDenied++;
            else
                handlesUnresolved++;
        }

        var coverageAt = DateTimeOffset.UtcNow;
        observations.Add(new Observation("process:coverage", "processSampleTruncated", snapshot.Truncated,
            "Process.GetProcesses", coverageAt, EvidenceType: "Inferred"));
        AddCoverageCount("sampledProcesses", snapshot.Entries.Count, "Process.GetProcesses");
        AddCoverageCount("workingSetReported", workingReported, "Process.WorkingSet64");
        AddCoverageCount("workingSetDenied", workingDenied, "Process.WorkingSet64");
        AddCoverageCount("workingSetUnresolved", workingUnresolved, "Process.WorkingSet64");
        AddCoverageCount("workingSetReportedZero", workingZero, "Process.WorkingSet64");
        AddCoverageCount("totalProcessorTimeReported", cpuReported, "Process.TotalProcessorTime");
        AddCoverageCount("totalProcessorTimeDenied", cpuDenied, "Process.TotalProcessorTime");
        AddCoverageCount("totalProcessorTimeUnresolved", cpuUnresolved, "Process.TotalProcessorTime");
        AddCoverageCount("totalProcessorTimeReportedZero", cpuObservedZero, "Process.TotalProcessorTime");
        AddCoverageCount("threadCountReported", threadsReported, "Process.Threads.Count");
        AddCoverageCount("threadCountDenied", threadsDenied, "Process.Threads.Count");
        AddCoverageCount("threadCountUnresolved", threadsUnresolved, "Process.Threads.Count");
        AddCoverageCount("handleCountReportedProcesses", handlesReported, handleSource);
        AddCoverageCount("handleCountDeniedProcesses", handlesDenied, handleSource);
        AddCoverageCount("handleCountUnresolvedProcesses", handlesUnresolved, handleSource);
        observations.Add(new Observation("process:coverage", "handlesInReportedProcessSample",
            handlesReported > 0 ? sampledHandles : null, handleSource, coverageAt, "count",
            handlesReported > 0 ? "Present" : "Unresolved", EvidenceType: "Inferred"));

        void AddCoverageCount(string field, int count, string source) =>
            observations.Add(new Observation("process:coverage", field, count, source, coverageAt, "count",
                EvidenceType: "Inferred"));

        return Task.FromResult(new Collection(RunStatus.Partial,
            "Local process identity, thread count, memory, cumulative CPU time and aggregate handle counts. CPU utilization sampling, I/O and network attribution are pending.",
            observations, snapshot.Truncated ? "ProcessEnumerationLimit" : null));
    }

    private static ProcessSnapshot ReadLocalProcesses(CancellationToken token)
    {
        var processes = Process.GetProcesses();
        try
        {
            var entries = new List<ProcessEntry>();
            foreach (var process in processes.OrderBy(process => process.Id).Take(MaximumProcesses))
            {
                token.ThrowIfCancellationRequested();
                entries.Add(new ProcessEntry(process.Id, DateTimeOffset.UtcNow,
                    ReadField<string?>(() => process.ProcessName),
                    ReadField<DateTimeOffset?>(() => new DateTimeOffset(process.StartTime).ToUniversalTime()),
                    ReadField<long?>(() => process.WorkingSet64),
                    ReadField<long?>(() => process.PrivateMemorySize64),
                    ReadField<double?>(() => process.TotalProcessorTime.TotalMilliseconds),
                    ReadField<int?>(() => process.Threads.Count),
                    // This is a scalar from the process snapshot, not an enumeration of handle targets.
                    ReadField<int?>(() => process.HandleCount)));
            }

            return new ProcessSnapshot(entries, processes.Length > MaximumProcesses);
        }
        finally
        {
            foreach (var process in processes)
                process.Dispose();
        }
    }

    private static Field<T> ReadField<T>(Func<T> read)
    {
        try
        {
            return new Field<T>(read(), "Present");
        }
        catch (Win32Exception error) when (error.NativeErrorCode == 5)
        {
            return new Field<T>(default, "NotAccessible");
        }
        catch (Exception error) when (error is InvalidOperationException or Win32Exception)
        {
            // A process can exit between enumeration and property access.
            return new Field<T>(default, "Unresolved");
        }
    }

    internal sealed record Field<T>(T? Value, string Status);
    internal sealed record ProcessEntry(int Id, DateTimeOffset ObservedAtUtc, Field<string?> Name,
        Field<DateTimeOffset?> StartTime, Field<long?> WorkingSet, Field<long?> PrivateMemory,
        Field<double?> TotalProcessorMilliseconds, Field<int?>? ThreadCount = null, Field<int?>? HandleCount = null);
    internal sealed record ProcessSnapshot(IReadOnlyList<ProcessEntry> Entries, bool Truncated);
}
