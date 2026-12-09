using EMI.Application.Analysis;

internal static class FirewallProfilePolicyEvidenceTests
{
    internal static void Run(Action<bool, string> check)
    {
        const FirewallProfileScope domain = FirewallProfileScope.Domain;
        const FirewallProfileScope privateProfile = FirewallProfileScope.Private;
        const FirewallProfileScope publicProfile = FirewallProfileScope.Public;
        const FirewallPolicySource local = FirewallPolicySource.LocalDeclaration;
        const FirewallPolicySource policy = FirewallPolicySource.GroupPolicyDeclaration;
        const FirewallPolicySource effective = FirewallPolicySource.EffectiveProvider;
        const FirewallDefaultAction allow = FirewallDefaultAction.Allow;
        const FirewallDefaultAction block = FirewallDefaultAction.Block;
        var localDomain = new FirewallPolicySample(domain, local, true, block, allow);
        var rows = FirewallProfilePolicyEvidence.Summarize([
            localDomain, localDomain, new(domain, policy, false, null, allow),
            new(publicProfile, effective, true, block, null), new(publicProfile, effective, null, allow, null)
        ]);
        FirewallPolicyCoverage Find(FirewallProfileScope a, FirewallPolicySource b) =>
            rows.Single(row => row.Profile == a && row.Source == b);
        check(rows.Count == 9 && Find(domain, local) == new FirewallPolicyCoverage(domain, local, 3, 0, 0) &&
            Find(domain, policy) == new FirewallPolicyCoverage(domain, policy, 2, 1, 0) &&
            Find(domain, effective) == new FirewallPolicyCoverage(domain, effective, 0, 3, 0),
            "Local and policy declarations cannot stand in for observed effective firewall policy");
        check(Find(publicProfile, effective) == new FirewallPolicyCoverage(publicProfile, effective, 1, 1, 1) &&
            Find(privateProfile, effective) == new FirewallPolicyCoverage(privateProfile, effective, 0, 3, 0),
            "Missing and conflicting fields from the same source remain distinct in coverage");
        check(Reject(() => FirewallProfilePolicyEvidence.Summarize([localDomain with { DefaultInbound = (FirewallDefaultAction)9 }])) &&
            Reject(() => FirewallProfilePolicyEvidence.Summarize(
                Enumerable.Repeat(localDomain, FirewallProfilePolicyEvidence.MaxSamples + 1))),
            "Unsupported or oversized inputs cannot create a profile coverage claim");
    }

    private static bool Reject(Action operation)
    {
        try { operation(); }
        catch (ArgumentException) { return true; }
        return false;
    }
}
