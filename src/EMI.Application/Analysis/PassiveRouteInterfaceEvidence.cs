namespace EMI.Application.Analysis;

[Flags]
public enum ScopedInterfaceFamilies { None = 0, Ipv4 = 1, Ipv6 = 2 }

public enum RouteInterfaceAssessment { Valid, Invalid, LimitExceeded }

public readonly record struct ScopedInterfaceClaim(Guid InterfaceKey, ScopedInterfaceFamilies Families, bool FamilyEvidenceComplete);
public readonly record struct ScopedRouteInterfaceClaim(Guid RouteKey, Guid? InterfaceKey, PassiveRouteFamily Family);

public readonly record struct RouteInterfaceCounts(
    int StableRoutes, int InterfaceFamilyObserved, int InterfaceFamilyUnknown, int FamilyMismatch,
    int UnmatchedInCompleteInterfaceSample, int InterfaceInventoryIncomplete, int NoAssociationSupplied,
    int ConflictingInterfaceClaims, int ConflictingRouteClaims);

public readonly record struct RouteInterfaceResult(RouteInterfaceAssessment Assessment,
    PassiveRouteScope InterfaceScope, PassiveRouteScope RouteScope, RouteInterfaceCounts? Counts = null);

/// <summary>Correlates only supplied opaque local records. Does not expose identities, route paths or reachability.</summary>
public static class PassiveRouteInterfaceEvidence
{
    public const int MaximumInterfaces = 1024;
    public const int MaximumRoutes = 2048;

    public static RouteInterfaceResult Summarize(PassiveRouteScope interfaceScope, IReadOnlyList<ScopedInterfaceClaim> interfaces,
        PassiveRouteScope routeScope, IReadOnlyList<ScopedRouteInterfaceClaim> routes)
    {
        ArgumentNullException.ThrowIfNull(interfaces);
        ArgumentNullException.ThrowIfNull(routes);
        RouteInterfaceResult Empty(RouteInterfaceAssessment assessment) => new(assessment, interfaceScope, routeScope);
        if (!Enum.IsDefined(interfaceScope) || !Enum.IsDefined(routeScope) ||
            (!Observed(interfaceScope) && interfaces.Count > 0) || (!Observed(routeScope) && routes.Count > 0))
            return Empty(RouteInterfaceAssessment.Invalid);
        if (interfaces.Count > MaximumInterfaces || routes.Count > MaximumRoutes)
            return Empty(RouteInterfaceAssessment.LimitExceeded);

        var verifiedInterfaces = new Dictionary<Guid, ScopedInterfaceClaim>();
        var conflictingInterfaces = new HashSet<Guid>();
        const ScopedInterfaceFamilies allowed = ScopedInterfaceFamilies.Ipv4 | ScopedInterfaceFamilies.Ipv6;
        foreach (var claim in interfaces)
        {
            if (claim.InterfaceKey == Guid.Empty || (claim.Families & ~allowed) != 0)
                return Empty(RouteInterfaceAssessment.Invalid);
            if (!verifiedInterfaces.TryAdd(claim.InterfaceKey, claim) && verifiedInterfaces[claim.InterfaceKey] != claim)
                conflictingInterfaces.Add(claim.InterfaceKey);
        }
        if (!Observed(routeScope))
            return Empty(RouteInterfaceAssessment.Valid);

        var uniqueRoutes = new Dictionary<Guid, ScopedRouteInterfaceClaim>();
        var conflictingRoutes = new HashSet<Guid>();
        foreach (var claim in routes)
        {
            if (claim.RouteKey == Guid.Empty || claim.InterfaceKey == Guid.Empty || !Enum.IsDefined(claim.Family))
                return Empty(RouteInterfaceAssessment.Invalid);
            if (!uniqueRoutes.TryAdd(claim.RouteKey, claim) && uniqueRoutes[claim.RouteKey] != claim)
                conflictingRoutes.Add(claim.RouteKey);
        }

        int matched = 0, unknownFamily = 0, mismatch = 0, unmatched = 0, incomplete = 0, noReference = 0, ambiguous = 0;
        foreach (var claim in uniqueRoutes.Values)
        {
            if (conflictingRoutes.Contains(claim.RouteKey))
                continue;
            if (claim.InterfaceKey is not { } target) { noReference++; continue; }
            if (conflictingInterfaces.Contains(target)) { ambiguous++; continue; }
            if (!verifiedInterfaces.TryGetValue(target, out var known))
            {
                if (interfaceScope == PassiveRouteScope.ObservedComplete) unmatched++;
                else incomplete++;
                continue;
            }

            var family = claim.Family == PassiveRouteFamily.Ipv4 ? ScopedInterfaceFamilies.Ipv4 : ScopedInterfaceFamilies.Ipv6;
            if ((known.Families & family) != 0) matched++;
            else if (known.FamilyEvidenceComplete) mismatch++;
            else unknownFamily++;
        }

        return new(RouteInterfaceAssessment.Valid, interfaceScope, routeScope,
            new(uniqueRoutes.Count - conflictingRoutes.Count, matched, unknownFamily, mismatch, unmatched, incomplete,
                noReference, ambiguous, conflictingRoutes.Count));
    }

    private static bool Observed(PassiveRouteScope scope) =>
        scope is PassiveRouteScope.ObservedComplete or PassiveRouteScope.ObservedPartial;
}
