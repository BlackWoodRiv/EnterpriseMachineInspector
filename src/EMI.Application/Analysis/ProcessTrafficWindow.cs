namespace EMI.Application.Analysis;

public enum ProcessTrafficDirection { Send, Receive }
public enum ProcessTrafficProtocol { Unknown, Tcp, Udp }
public enum ProcessTrafficCoverage { Invalid, LimitExceeded, Unknown, Partial, Complete }

/// <summary>Inert caller-supplied evidence. The key denotes a process instance, never just a PID.</summary>
public readonly record struct NormalizedProcessTraffic(Guid? InstanceKey, long SampleTicks,
    ProcessTrafficDirection Direction, uint ObservedBytes, ProcessTrafficProtocol Protocol = ProcessTrafficProtocol.Unknown);

public readonly record struct ProcessTrafficWindowEvidence(ProcessTrafficCoverage Coverage,
    int? DroppedEvents = null, int? MatchedEvents = null, int? UnattributedEvents = null,
    int? RejectedEvents = null, int? MatchedInstances = null, long? ObservedSentBytes = null, long? ObservedReceivedBytes = null,
    long? ObservedUnattributedBytes = null)
{
    public int? MatchedEventsWithoutProtocol { get; init; }
    public bool ProtocolCoverageComplete { get; init; }
    public long? TcpSentBytes { get; init; }
    public long? TcpReceivedBytes { get; init; }
    public long? UdpSentBytes { get; init; }
    public long? UdpReceivedBytes { get; init; }
}

/// <summary>Projects already authorized traffic metadata. Does not enable tracing or expose keys, addresses or payloads.</summary>
public static class ProcessTrafficWindow
{
    public const int MaximumEvents = 4096;

    /// <summary>TimeSpan ticks on one monotonic time base. The window includes its start and excludes its end.</summary>
    public static ProcessTrafficWindowEvidence Project(long startTicks, long endTicks,
        IReadOnlyList<Guid> approvedInstances, IReadOnlyList<NormalizedProcessTraffic> events,
        bool captureComplete, int? droppedEvents)
    {
        ArgumentNullException.ThrowIfNull(approvedInstances);
        ArgumentNullException.ThrowIfNull(events);
        if (startTicks < 0 || endTicks <= startTicks || droppedEvents is < 0 ||
            approvedInstances.Count < 1 || events.Count < 0)
            return new(ProcessTrafficCoverage.Invalid);
        if (endTicks - startTicks > ProcessSamplingWindow.MaximumWindowTicks ||
            events.Count > MaximumEvents || approvedInstances.Count > ProcessSamplingWindow.MaximumObservationsPerSnapshot)
            return new(ProcessTrafficCoverage.LimitExceeded);

        int expectedInstances = approvedInstances.Count;
        var known = new HashSet<Guid>();
        foreach (var id in approvedInstances)
            if (id == Guid.Empty || !known.Add(id) || known.Count > expectedInstances)
                return new(ProcessTrafficCoverage.Invalid);
        if (known.Count != expectedInstances) return new(ProcessTrafficCoverage.Invalid);

        int expectedEvents = events.Count;
        int seen = 0, matched = 0, rejected = 0, unattributed = 0, sends = 0, receives = 0;
        int unknownProtocol = 0;
        var protocolCounts = new int[4];
        var protocolBytes = new long[4];
        var matchedInstances = new HashSet<Guid>();
        long sentBytes = 0, receivedBytes = 0, unattributedBytes = 0;
        foreach (var entry in events)
        {
            if (++seen > expectedEvents) return new(ProcessTrafficCoverage.Invalid);
            if (entry.SampleTicks < startTicks || entry.SampleTicks >= endTicks ||
                entry.Direction is not (ProcessTrafficDirection.Send or ProcessTrafficDirection.Receive) ||
                entry.InstanceKey == Guid.Empty || !Enum.IsDefined(entry.Protocol))
            { rejected++; continue; }
            if (entry.InstanceKey is not Guid instance)
            { unattributed++; unattributedBytes += entry.ObservedBytes; continue; }
            if (!known.Contains(instance))
            { rejected++; continue; }

            matched++;
            matchedInstances.Add(instance);
            if (entry.Protocol == ProcessTrafficProtocol.Unknown)
                unknownProtocol++;
            else
            {
                int slot = (entry.Protocol == ProcessTrafficProtocol.Tcp ? 0 : 2) +
                    (entry.Direction == ProcessTrafficDirection.Send ? 0 : 1);
                protocolCounts[slot]++;
                protocolBytes[slot] += entry.ObservedBytes;
            }
            if (entry.Direction == ProcessTrafficDirection.Send)
            { sends++; sentBytes += entry.ObservedBytes; }
            else
            { receives++; receivedBytes += entry.ObservedBytes; }
        }
        if (seen != expectedEvents) return new(ProcessTrafficCoverage.Invalid);

        var state = !captureComplete || droppedEvents is > 0 || rejected > 0 || unattributed > 0
            ? ProcessTrafficCoverage.Partial
            : droppedEvents is null ? ProcessTrafficCoverage.Unknown : ProcessTrafficCoverage.Complete;
        bool protocolComplete = state == ProcessTrafficCoverage.Complete && unknownProtocol == 0;
        return new(state, droppedEvents, matched, unattributed, rejected, matchedInstances.Count,
            state == ProcessTrafficCoverage.Complete || sends > 0 ? sentBytes : null,
            state == ProcessTrafficCoverage.Complete || receives > 0 ? receivedBytes : null,
            state == ProcessTrafficCoverage.Complete || unattributed > 0 ? unattributedBytes : null)
        {
            MatchedEventsWithoutProtocol = unknownProtocol,
            ProtocolCoverageComplete = protocolComplete,
            TcpSentBytes = ReadProtocol(0),
            TcpReceivedBytes = ReadProtocol(1),
            UdpSentBytes = ReadProtocol(2),
            UdpReceivedBytes = ReadProtocol(3)
        };

        long? ReadProtocol(int slot) => protocolComplete || protocolCounts[slot] > 0 ? protocolBytes[slot] : null;
    }
}
