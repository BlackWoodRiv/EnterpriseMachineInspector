namespace EMI.Application.Analysis;

public enum PassiveRouteFamily { Ipv4, Ipv6 }
public enum PassiveRouteScope { NotCollected, AccessDenied, ObservedPartial, ObservedComplete }

public sealed record PassiveRouteRow(Guid Identity, PassiveRouteFamily Family, int PrefixLength, uint? ReportedMetric = null);
public sealed record PassiveRouteFamilySummary(
    PassiveRouteFamily Family, int Rows, int DefaultPrefixRows, int SpecificPrefixRows, int MissingMetrics);
public sealed record PassiveRouteSummary(
    PassiveRouteScope Scope, IReadOnlyList<PassiveRouteFamilySummary> Families, int AmbiguousIdentities);

/// <summary>Summarizes preselected local route types without destinations, next hops, probes or reachability inference.</summary>
public static class PassiveRouteCoverage
{
    public const int MaxRows = 2048;

    public static PassiveRouteSummary Summarize(PassiveRouteScope scope, IEnumerable<PassiveRouteRow> rows)
    {
        ArgumentNullException.ThrowIfNull(rows);
        if (!Enum.IsDefined(scope))
            throw new ArgumentOutOfRangeException(nameof(scope));

        var accepted = new Dictionary<Guid, PassiveRouteRow>();
        var conflicts = new HashSet<Guid>();
        int seen = 0;
        foreach (var row in rows)
        {
            if (++seen > MaxRows || scope is PassiveRouteScope.NotCollected or PassiveRouteScope.AccessDenied ||
                row is null || row.Identity == Guid.Empty || !Enum.IsDefined(row.Family) || row.PrefixLength < 0 ||
                row.PrefixLength > (row.Family == PassiveRouteFamily.Ipv4 ? 32 : 128))
                throw new ArgumentException("Expected bounded, typed rows for an observed local scope.", nameof(rows));
            if (accepted.TryGetValue(row.Identity, out var first) && first != row)
                conflicts.Add(row.Identity);
            else
                accepted.TryAdd(row.Identity, row);
        }

        if (scope is PassiveRouteScope.NotCollected or PassiveRouteScope.AccessDenied)
            return new(scope, [], 0);

        var valid = accepted.Values.Where(row => !conflicts.Contains(row.Identity)).ToLookup(row => row.Family);
        var families = Enum.GetValues<PassiveRouteFamily>().Select(family =>
        {
            var familyRows = valid[family].ToArray();
            int defaults = familyRows.Count(row => row.PrefixLength == 0);
            return new PassiveRouteFamilySummary(family, familyRows.Length, defaults,
                familyRows.Length - defaults, familyRows.Count(row => row.ReportedMetric is null));
        }).ToArray();
        return new(conflicts.Count > 0 ? PassiveRouteScope.ObservedPartial : scope, Array.AsReadOnly(families), conflicts.Count);
    }
}
