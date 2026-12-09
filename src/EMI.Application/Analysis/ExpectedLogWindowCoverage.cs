namespace EMI.Application.Analysis;

/// <summary>A caller-normalized claim; no source path, message, or timestamp is retained.</summary>
public readonly record struct LogWindowClaim(Guid WindowKey, LogReadEvidence Evidence);

public readonly record struct ExpectedLogWindowCounts(
    int Expected, int Unobserved, int Readable, int AccessDenied, int Locked, int UnsupportedFormat,
    int Empty, int CoverageGap, int InvalidEvidence, int Ambiguous,
    bool InvalidScope = false, bool LimitExceeded = false);

public static class ExpectedLogWindowCoverage
{
    public const int MaximumWindows = 2048;
    public const int MaximumClaims = 4096;

    /// <summary>
    /// Summarizes an explicit set of expected opaque windows. A missing claim is unobserved, not empty.
    /// Exact repetitions are deduplicated and conflicting claims remain ambiguous. No actual log is read.
    /// </summary>
    public static ExpectedLogWindowCounts Summarize(
        IReadOnlyList<Guid> expectedWindows, IReadOnlyList<LogWindowClaim> claims)
    {
        ArgumentNullException.ThrowIfNull(expectedWindows);
        ArgumentNullException.ThrowIfNull(claims);

        if (expectedWindows.Count > MaximumWindows || claims.Count > MaximumClaims)
            return default(ExpectedLogWindowCounts) with { LimitExceeded = true };

        var windowKeys = new HashSet<Guid>();
        foreach (var key in expectedWindows)
            if (key == Guid.Empty || !windowKeys.Add(key))
                return default(ExpectedLogWindowCounts) with { InvalidScope = true };

        var observed = new Dictionary<Guid, (LogReadEvidence Evidence, bool Conflicting)>();
        foreach (var claim in claims)
        {
            if (!windowKeys.Contains(claim.WindowKey))
                return default(ExpectedLogWindowCounts) with { InvalidScope = true };

            if (!observed.TryAdd(claim.WindowKey, (claim.Evidence, false)) &&
                observed[claim.WindowKey].Evidence != claim.Evidence)
                observed[claim.WindowKey] = (default, true);
        }

        int unobserved = windowKeys.Count - observed.Count;
        int readable = 0, denied = 0, locked = 0, unsupported = 0, empty = 0, gap = 0, invalid = 0, ambiguous = 0;
        foreach (var (evidence, conflicting) in observed.Values)
        {
            if (conflicting)
            {
                ambiguous++;
                continue;
            }

            switch (ApplicationLogAccessCoverage.Classify(evidence))
            {
                case LogReadOutcome.Unobserved: unobserved++; break;
                case LogReadOutcome.Readable: readable++; break;
                case LogReadOutcome.AccessDenied: denied++; break;
                case LogReadOutcome.Locked: locked++; break;
                case LogReadOutcome.UnsupportedFormat: unsupported++; break;
                case LogReadOutcome.EmptyWindow: empty++; break;
                case LogReadOutcome.RetentionOrCoverageGap: gap++; break;
                default: invalid++; break;
            }
        }

        return new(windowKeys.Count, unobserved, readable, denied, locked, unsupported, empty, gap, invalid, ambiguous);
    }
}
