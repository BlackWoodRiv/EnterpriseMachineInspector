namespace EMI.Application.Analysis;

public enum FirewallProfileScope { Domain, Private, Public }
public enum FirewallPolicySource { LocalDeclaration, GroupPolicyDeclaration, EffectiveProvider }
public enum FirewallDefaultAction { Allow, Block }

public sealed record FirewallPolicySample(FirewallProfileScope Profile, FirewallPolicySource Source,
    bool? Enabled, FirewallDefaultAction? DefaultInbound, FirewallDefaultAction? DefaultOutbound);
public sealed record FirewallPolicyCoverage(FirewallProfileScope Profile, FirewallPolicySource Source,
    int ObservedFields, int UnavailableFields, int ConflictingFields);

/// <summary>Aggregates coverage of supplied firewall profiles without exposing values or asserting effective policy.</summary>
public static class FirewallProfilePolicyEvidence
{
    public const int MaxSamples = 144;

    public static IReadOnlyList<FirewallPolicyCoverage> Summarize(IEnumerable<FirewallPolicySample> samples)
    {
        ArgumentNullException.ThrowIfNull(samples);
        var grouped = new Dictionary<(FirewallProfileScope Profile, FirewallPolicySource Source), List<FirewallPolicySample>>();
        int seen = 0;
        foreach (var row in samples)
        {
            if (++seen > MaxSamples || row is null || !Enum.IsDefined(row.Profile) || !Enum.IsDefined(row.Source) ||
                row.DefaultInbound is { } inbound && !Enum.IsDefined(inbound) ||
                row.DefaultOutbound is { } outbound && !Enum.IsDefined(outbound))
                throw new ArgumentException("Expected bounded typed profile evidence.", nameof(samples));
            if (!grouped.TryGetValue((row.Profile, row.Source), out var bucket))
                grouped.Add((row.Profile, row.Source), bucket = []);
            bucket.Add(row);
        }

        var result = new List<FirewallPolicyCoverage>(9);
        foreach (var profile in Enum.GetValues<FirewallProfileScope>())
        foreach (var source in Enum.GetValues<FirewallPolicySource>())
        {
            var rows = grouped.GetValueOrDefault((profile, source)) ?? [];
            int[] fieldCounts = [Count(rows.Select(row => row.Enabled)), Count(rows.Select(row => row.DefaultInbound)),
                Count(rows.Select(row => row.DefaultOutbound))];
            result.Add(new(profile, source, fieldCounts.Count(n => n == 1), fieldCounts.Count(n => n == 0),
                fieldCounts.Count(n => n > 1)));
        }
        return result.AsReadOnly();
    }

    private static int Count<T>(IEnumerable<T?> values) where T : struct =>
        values.Where(value => value.HasValue).Distinct().Take(2).Count();
}
