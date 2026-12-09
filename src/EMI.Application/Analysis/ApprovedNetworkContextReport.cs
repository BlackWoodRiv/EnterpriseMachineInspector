using System.Globalization;
using EMI.Domain;

namespace EMI.Application.Analysis;

public enum SuppliedNetworkContextSource { InterfaceIdentity, Ipv4Protocol, Ipv6Protocol, Ipv4Routes, Ipv6Routes, Ipv4Neighbors, Ipv6Neighbors }
public enum SuppliedNetworkContextCoverage { Complete, Partial, AccessDenied, Unavailable }
public enum SuppliedLinkCategory { Physical, Virtual, Loopback, Tunnel }
public enum SuppliedProtocolMode { Manual, Dhcp, RouterAdvertised, Disabled }
public readonly record struct SuppliedNeighborCounts(int Entries, int Unresolved);
public sealed record SuppliedNetworkContext(Guid Scope, Guid Snapshot, Guid InterfaceReference, SuppliedNetworkContextSource Source,
    DateTimeOffset ObservedAt, SuppliedNetworkContextCoverage Coverage, SuppliedLinkCategory? Link = null,
    SuppliedProtocolMode? Protocol = null, IReadOnlyList<PassiveRouteRow>? Routes = null, SuppliedNeighborCounts? Neighbors = null);

/// <summary>Joins already-supplied local metadata by approved opaque interface reference. No network activity.</summary>
public static class ApprovedNetworkContextReport
{
    private const int MaxInterfaces = 64, MaxSlices = 512, MaxTotalRouteRows = 4096, MaxNeighbors = 65_536;
    private static readonly SuppliedNetworkContextSource[] Sources = Enum.GetValues<SuppliedNetworkContextSource>();
    private const string ScopeText = "Approved supplied local interface, protocol, route and neighbor-cache evidence. Coverage is not proof of connectivity, reachability, or policy.";

    public static Collection Project(Guid scope, Guid snapshot, DateTimeOffset asOf,
        IReadOnlyList<Guid> approvedInterfaces, IReadOnlyList<SuppliedNetworkContext> input)
    {
        ArgumentNullException.ThrowIfNull(approvedInterfaces);
        ArgumentNullException.ThrowIfNull(input);
        if (scope == Guid.Empty || snapshot == Guid.Empty || asOf == default ||
            approvedInterfaces.Count is 0 or > MaxInterfaces || input.Count > MaxSlices ||
            approvedInterfaces.Contains(Guid.Empty) || approvedInterfaces.Distinct().Count() != approvedInterfaces.Count ||
            input.Any(item => item is null) || input.Sum(item => (long)(item.Routes?.Count ?? 0)) > MaxTotalRouteRows)
            return new(RunStatus.Partial, ScopeText, [], "NetworkContextScopeOrLimit");

        DateTimeOffset reportAt = asOf.ToUniversalTime();
        var rows = new List<Observation>();
        var approved = approvedInterfaces.ToHashSet();
        var evidence = input.Where(item => item.Scope == scope && item.Snapshot == snapshot && approved.Contains(item.InterfaceReference))
            .ToLookup(item => (item.InterfaceReference, item.Source));
        bool complete = evidence.All(group => Enum.IsDefined(group.Key.Source));
        if (!complete) Add("network.approvedContext", "sourceCoverage", "UnsupportedSource", null, reportAt);

        for (int i = 0; i < approvedInterfaces.Count; i++)
        {
            string entity = "network.approvedInterface:" + (i + 1).ToString(CultureInfo.InvariantCulture);
            foreach (var source in Sources)
            {
                string slice = entity + "." + source;
                var records = evidence[(approvedInterfaces[i], source)].Distinct().Take(2).ToArray();
                var item = records.Length == 1 ? records[0] : null;
                string state = records.Length switch
                {
                    0 => "NotCollected",
                    2 => "Ambiguous",
                    _ when !Valid(item!, asOf) => "InvalidEvidence",
                    _ => item!.Coverage.ToString()
                };
                PassiveRouteFamilySummary? routes = null;
                if ((state is "Complete" or "Partial") && item!.Routes is { } routeRows)
                {
                    try
                    {
                        var family = source == SuppliedNetworkContextSource.Ipv4Routes ? PassiveRouteFamily.Ipv4 : PassiveRouteFamily.Ipv6;
                        var summary = PassiveRouteCoverage.Summarize(state == "Complete" ?
                            PassiveRouteScope.ObservedComplete : PassiveRouteScope.ObservedPartial, routeRows);
                        routes = summary.Families.Single(data => data.Family == family);
                        if (summary.AmbiguousIdentities != 0)
                            state = "Partial";
                    }
                    catch (ArgumentException) { state = "InvalidEvidence"; }
                }
                DateTimeOffset at = item is not null && state != "InvalidEvidence" ? item.ObservedAt.ToUniversalTime() : reportAt;
                Add(slice, "sourceCoverage", state, source, at);
                if (state is "Complete" or "Partial")
                {
                    if (item!.Link is { } link) Add(slice, "linkCategory", link.ToString(), source, at);
                    if (item.Protocol is { } mode) Add(slice, "suppliedProtocolMode", mode.ToString(), source, at);
                    if (routes is { } routeCounts)
                    {
                        Add(slice, "boundedRouteCount", routeCounts.Rows, source, at);
                        Add(slice, "defaultPrefixCount", routeCounts.DefaultPrefixRows, source, at);
                    }
                    if (item.Neighbors is { } neighbors)
                    {
                        Add(slice, "boundedNeighborCacheCount", neighbors.Entries, source, at);
                        Add(slice, "unresolvedNeighborCacheCount", neighbors.Unresolved, source, at);
                    }
                }
                complete &= state == "Complete";
            }
        }
        return new(complete ? RunStatus.Success : RunStatus.Partial, ScopeText, rows.AsReadOnly());

        void Add(string group, string field, object value, SuppliedNetworkContextSource? source, DateTimeOffset at) =>
            rows.Add(new(group, field, value, "Approved supplied local metadata: " + (source?.ToString() ?? "scope"),
                at, ValueStatus: "Present", EvidenceType: "Configured", Classification: DataClassification.Restricted));
    }

    private static bool Valid(SuppliedNetworkContext item, DateTimeOffset asOf)
    {
        if (item.ObservedAt == default || item.ObservedAt > asOf || !Enum.IsDefined(item.Coverage))
            return false;
        int payloadCount = (item.Link.HasValue ? 1 : 0) + (item.Protocol.HasValue ? 1 : 0) +
            (item.Routes is not null ? 1 : 0) + (item.Neighbors.HasValue ? 1 : 0);
        if (item.Coverage is SuppliedNetworkContextCoverage.AccessDenied or SuppliedNetworkContextCoverage.Unavailable)
            return payloadCount == 0;
        if (payloadCount == 0)
            return item.Coverage == SuppliedNetworkContextCoverage.Partial;
        if (payloadCount != 1)
            return false;
        return item.Source switch
        {
            SuppliedNetworkContextSource.InterfaceIdentity => item.Link is { } link && Enum.IsDefined(link),
            SuppliedNetworkContextSource.Ipv4Protocol => item.Protocol is SuppliedProtocolMode.Manual or SuppliedProtocolMode.Dhcp or SuppliedProtocolMode.Disabled,
            SuppliedNetworkContextSource.Ipv6Protocol => item.Protocol is SuppliedProtocolMode.Manual or SuppliedProtocolMode.Dhcp or
                SuppliedProtocolMode.RouterAdvertised or SuppliedProtocolMode.Disabled,
            SuppliedNetworkContextSource.Ipv4Routes or SuppliedNetworkContextSource.Ipv6Routes =>
                item.Routes is { Count: <= PassiveRouteCoverage.MaxRows } routes && routes.All(route => route is not null &&
                    route.Family == (item.Source == SuppliedNetworkContextSource.Ipv4Routes ? PassiveRouteFamily.Ipv4 : PassiveRouteFamily.Ipv6)),
            SuppliedNetworkContextSource.Ipv4Neighbors or SuppliedNetworkContextSource.Ipv6Neighbors =>
                item.Neighbors is { Entries: >= 0 and <= MaxNeighbors, Unresolved: >= 0 } neighbors &&
                neighbors.Unresolved <= neighbors.Entries,
            _ => false
        };
    }
}
