using EMI.Abstractions;
using EMI.Domain;

namespace EMI.Application.Analysis;

public sealed record ApprovedProcessTrafficScope(Guid Scope, Guid Snapshot, Guid Timebase,
    Guid ProcessInstance, DateTimeOffset StartsAt, DateTimeOffset ExpiresAt);

/// <summary>Normalized evidence from one previously authorized offline sample.</summary>
public sealed record SuppliedProcessTrafficWindow(Guid Scope, Guid Snapshot, Guid Timebase,
    DateTimeOffset StartedAt, DateTimeOffset EndedAt, long StartTicks, long EndTicks,
    bool CaptureComplete, int? DroppedEvents, IReadOnlyList<NormalizedProcessTraffic> Events);

/// <summary>Adapts supplied process traffic aggregates to the collector contract without starting capture.</summary>
public sealed class ScopedProcessTrafficCollector(ApprovedProcessTrafficScope? approval,
    Func<ApprovedProcessTrafficScope, CancellationToken, ValueTask<SuppliedProcessTrafficWindow?>> provider,
    TimeProvider clock) : ICollector
{
    private const string Entity = "process.approvedTraffic";
    private const string Summary = "Explicitly supplied process traffic aggregates only. Partial byte counts are observations, not whole-window totals. Rates are averages for complete supplied windows only, not current throughput. Unattributed bytes are separate from the selected process totals. Protocol subtotals are incomplete when event protocol is missing. No live trace or endpoint was queried.";
    private readonly Func<ApprovedProcessTrafficScope, CancellationToken, ValueTask<SuppliedProcessTrafficWindow?>> read =
        provider ?? throw new ArgumentNullException(nameof(provider));
    private readonly TimeProvider time = clock ?? throw new ArgumentNullException(nameof(clock));

    public CollectorDescriptor Descriptor { get; } = new("10", "Processes and performance");

    public async Task<Collection> CollectAsync(CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        var started = time.GetUtcNow();
        if (approval is not { } allowed || allowed.Scope == Guid.Empty || allowed.Snapshot == Guid.Empty ||
            allowed.Timebase == Guid.Empty || allowed.ProcessInstance == Guid.Empty || allowed.StartsAt == default ||
            started < allowed.StartsAt || started >= allowed.ExpiresAt)
            return new(RunStatus.Skipped, Summary, [], "ProcessTrafficScopeNotApproved");
        var supplied = await read(allowed, token).ConfigureAwait(false);
        token.ThrowIfCancellationRequested();
        var acceptedAt = time.GetUtcNow();
        if (acceptedAt < started || acceptedAt >= allowed.ExpiresAt)
            return new(RunStatus.Partial, Summary, [], "ProcessTrafficWindowClosed");
        var at = acceptedAt;
        var rows = new List<Observation>();
        if (supplied is null) return Missing("NotSupplied");
        if (supplied.Scope != allowed.Scope || supplied.Snapshot != allowed.Snapshot || supplied.Timebase != allowed.Timebase)
            return Missing("ScopeMismatch");
        if (supplied.StartedAt < allowed.StartsAt || supplied.EndedAt > acceptedAt ||
            supplied.EndedAt <= supplied.StartedAt)
            return Missing("OutsideCaptureWindow");
        if (supplied.Events is null || supplied.StartTicks < 0 || supplied.EndTicks <= supplied.StartTicks)
            return Missing("Invalid");
        long elapsed = supplied.EndTicks - supplied.StartTicks;
        if (elapsed > ProcessSamplingWindow.MaximumWindowTicks ||
            (supplied.EndedAt - supplied.StartedAt).Ticks > ProcessSamplingWindow.MaximumWindowTicks)
            return Missing("LimitExceeded");
        if (Math.Abs((supplied.EndedAt - supplied.StartedAt).Ticks - elapsed) > TimeSpan.TicksPerSecond)
            return Missing("CaptureTimeMismatch");

        var evidence = ProcessTrafficWindow.Project(supplied.StartTicks, supplied.EndTicks,
            [allowed.ProcessInstance], supplied.Events, supplied.CaptureComplete, supplied.DroppedEvents);
        token.ThrowIfCancellationRequested();
        var finished = time.GetUtcNow();
        if (finished < acceptedAt || finished >= allowed.ExpiresAt)
            return new(RunStatus.Partial, Summary, [], "ProcessTrafficWindowClosed");
        if (evidence.Coverage is ProcessTrafficCoverage.Invalid or ProcessTrafficCoverage.LimitExceeded)
            return Missing(evidence.Coverage.ToString());
        at = supplied.EndedAt;
        bool complete = evidence.Coverage == ProcessTrafficCoverage.Complete;
        Add("trafficCoverage", evidence.Coverage.ToString());
        decimal durationSeconds = (decimal)elapsed / TimeSpan.TicksPerSecond;
        Add("sampleDuration", durationSeconds, "seconds");
        Add("droppedEventCount", evidence.DroppedEvents, "count", evidence.DroppedEvents.HasValue ? "Present" : "Unresolved");
        Add("matchedTrafficEventCount", evidence.MatchedEvents, "count");
        Add("unattributedTrafficEventCount", evidence.UnattributedEvents, "count");
        Add("rejectedTrafficEventCount", evidence.RejectedEvents, "count");
        AddBytes("observedSentBytes", evidence.ObservedSentBytes);
        AddBytes("observedReceivedBytes", evidence.ObservedReceivedBytes);
        AddBytes("observedUnattributedBytes", evidence.ObservedUnattributedBytes);
        AddAverageRate("averageSentBytesPerSecond", evidence.ObservedSentBytes);
        AddAverageRate("averageReceivedBytesPerSecond", evidence.ObservedReceivedBytes);
        Add("trafficProtocolCoverage", evidence.ProtocolCoverageComplete ? "Complete" : "Incomplete");
        Add("matchedEventsWithoutProtocol", evidence.MatchedEventsWithoutProtocol, "count");
        AddProtocolBytes("observedTcpSentBytes", evidence.TcpSentBytes);
        AddProtocolBytes("observedTcpReceivedBytes", evidence.TcpReceivedBytes);
        AddProtocolBytes("observedUdpSentBytes", evidence.UdpSentBytes);
        AddProtocolBytes("observedUdpReceivedBytes", evidence.UdpReceivedBytes);
        AddAverageRate("averageTcpSentBytesPerSecond", evidence.TcpSentBytes, evidence.ProtocolCoverageComplete);
        AddAverageRate("averageTcpReceivedBytesPerSecond", evidence.TcpReceivedBytes, evidence.ProtocolCoverageComplete);
        AddAverageRate("averageUdpSentBytesPerSecond", evidence.UdpSentBytes, evidence.ProtocolCoverageComplete);
        AddAverageRate("averageUdpReceivedBytesPerSecond", evidence.UdpReceivedBytes, evidence.ProtocolCoverageComplete);
        return new(complete ? RunStatus.Success : RunStatus.Partial, Summary, rows.AsReadOnly());

        Collection Missing(string reason)
        {
            Add("trafficCoverage", reason);
            return new(RunStatus.Partial, Summary, rows.AsReadOnly());
        }
        void AddAverageRate(string field, long? bytes, bool coverageComplete = true)
        {
            decimal? rate = complete && coverageComplete && bytes is { } measured
                ? decimal.Round(measured / durationSeconds, 3, MidpointRounding.ToEven)
                : null;
            Add(field, rate, "bytes/second", rate.HasValue ? "Present" : "Unresolved");
        }
        void AddProtocolBytes(string field, long? value) =>
            Add(field, value, "bytes", value is null ? "Unresolved" : evidence.ProtocolCoverageComplete ? "Present" : "Partial");
        void AddBytes(string field, long? value) =>
            Add(field, value, "bytes", value is null ? "Unresolved" : complete ? "Present" : "Partial");
        void Add(string field, object? value, string? unit = null, string status = "Present") =>
            rows.Add(new(Entity, field, value, "Scoped supplied monotonic process traffic evidence", at.ToUniversalTime(),
                unit, ValueStatus: status, EvidenceType: "Inferred", Classification: DataClassification.Restricted));
    }
}
