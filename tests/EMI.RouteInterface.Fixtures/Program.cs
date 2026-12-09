using System.Text.Json;
using EMI.Application.Analysis;

int checks = 0;
void Check(bool pass, string message)
{
    if (!pass) throw new InvalidOperationException(message);
    checks++;
}

const PassiveRouteScope complete = PassiveRouteScope.ObservedComplete;
const PassiveRouteScope partial = PassiveRouteScope.ObservedPartial;
const PassiveRouteScope denied = PassiveRouteScope.AccessDenied;
var v4 = new ScopedInterfaceClaim(Guid.Parse("7d9c17ae-d692-4d85-b19b-3b47bfd097b4"), ScopedInterfaceFamilies.Ipv4, true);
var v6Partial = new ScopedInterfaceClaim(Guid.NewGuid(), ScopedInterfaceFamilies.Ipv6, false);
var matching = new ScopedRouteInterfaceClaim(Guid.NewGuid(), v4.InterfaceKey, PassiveRouteFamily.Ipv4);
var mismatched = new ScopedRouteInterfaceClaim(Guid.NewGuid(), v4.InterfaceKey, PassiveRouteFamily.Ipv6);
var unavailableFamily = new ScopedRouteInterfaceClaim(Guid.NewGuid(), v6Partial.InterfaceKey, PassiveRouteFamily.Ipv4);
var unmatched = new ScopedRouteInterfaceClaim(Guid.NewGuid(), Guid.NewGuid(), PassiveRouteFamily.Ipv6);
var unspecified = new ScopedRouteInterfaceClaim(Guid.NewGuid(), null, PassiveRouteFamily.Ipv6);
var evidence = PassiveRouteInterfaceEvidence.Summarize(complete, [v4, v6Partial], partial,
    [matching, mismatched, unavailableFamily, unmatched, unspecified, matching]);

Check(evidence is { InterfaceScope: complete, RouteScope: partial, Assessment: RouteInterfaceAssessment.Valid,
    Counts: { StableRoutes: 5, InterfaceFamilyObserved: 1, FamilyMismatch: 1, InterfaceFamilyUnknown: 1,
        UnmatchedInCompleteInterfaceSample: 1, NoAssociationSupplied: 1 } },
    "Route counts retain interface family provenance without turning the partial route table into a complete table.");
Check(PassiveRouteInterfaceEvidence.Summarize(denied, [], complete, [unmatched]).Counts is
    { InterfaceInventoryIncomplete: 1, UnmatchedInCompleteInterfaceSample: 0 },
    "A denied interface table cannot imply that a supplied route's interface is absent.");
Check(PassiveRouteInterfaceEvidence.Summarize(complete, [v4], denied, []).Counts is null &&
    PassiveRouteInterfaceEvidence.Summarize(complete, [v4], complete, []).Counts is { StableRoutes: 0 },
    "An unobserved route table differs from a completely observed empty table.");
Check(PassiveRouteInterfaceEvidence.Summarize(complete, [v4, v4 with { Families = ScopedInterfaceFamilies.Ipv6 }],
    complete, [matching]).Counts is { ConflictingInterfaceClaims: 1, InterfaceFamilyObserved: 0 },
    "Contradictory claims on an interface cannot establish a family association.");
Check(PassiveRouteInterfaceEvidence.Summarize(complete, [v4], complete,
    [matching, matching with { InterfaceKey = v6Partial.InterfaceKey }, mismatched]).Counts is
    { StableRoutes: 1, ConflictingRouteClaims: 1, FamilyMismatch: 1 },
    "Conflicting route identities do not affect independently supported route claims.");
Check(PassiveRouteInterfaceEvidence.Summarize(denied, [v4], complete, [matching]).Assessment == RouteInterfaceAssessment.Invalid &&
    PassiveRouteInterfaceEvidence.Summarize(complete, [v4], complete,
        [matching with { InterfaceKey = Guid.Empty }]).Assessment == RouteInterfaceAssessment.Invalid,
    "Contradictory scope and uninitialized identities are not accepted.");
Check(PassiveRouteInterfaceEvidence.Summarize(complete, [v4], complete,
    Enumerable.Repeat(matching, PassiveRouteInterfaceEvidence.MaximumRoutes + 1).ToArray()).Assessment ==
    RouteInterfaceAssessment.LimitExceeded, "Source budgets are checked before any correlation.");
Check(PassiveRouteInterfaceEvidence.Summarize(complete, [v4 with { Families = (ScopedInterfaceFamilies)4 }], complete, []).Assessment ==
    RouteInterfaceAssessment.Invalid, "Unsupported family flags are not accepted.");
Check(!JsonSerializer.Serialize(evidence).Contains(v4.InterfaceKey.ToString(), StringComparison.Ordinal),
    "No interface key is exported in the aggregate.");
Console.WriteLine($"Passive route/interface evidence fixture: {checks} checks passed.");
