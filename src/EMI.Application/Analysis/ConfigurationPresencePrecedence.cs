namespace EMI.Application.Analysis;

public enum ConfigurationPresence { Unknown, Present, Absent }
public enum ConfigurationPresenceOutcome { Unknown, Present, Absent, Ambiguous, InvalidEvidence }

public readonly record struct ConfigurationPresenceEvidence(int Priority, ConfigurationPresence Presence);

public readonly record struct ConfigurationPresenceResolution(
    ConfigurationPresenceOutcome Outcome, int? DecisivePriority);

public readonly record struct ConfigurationScopeCoverage(
    int Priority, bool ObservedPresent, bool ObservedAbsent, bool HasUnknown)
{
    public bool HasContradiction => ObservedPresent && ObservedAbsent;
}

public sealed record ConfigurationPresenceAssessment(
    ConfigurationPresenceResolution Resolution, IReadOnlyList<ConfigurationScopeCoverage> Scopes);

/// <summary>Aggregate outcomes for caller-defined independent settings, without identities or values.</summary>
public readonly record struct ConfigurationPresenceOutcomeCounts(
    int Present, int Absent, int Unknown, int Ambiguous, int InvalidEvidence, bool LimitExceeded);

public static class ConfigurationPresencePrecedence
{
    public const int MaxEvidence = 128;

    /// <summary>
    /// Resolves normalized presence for one caller-selected setting across explicitly supplied scopes.
    /// Higher nonnegative numbers take precedence; each number uniquely identifies a logical scope.
    /// A known absence falls through while unavailable evidence stops resolution. Callers must
    /// include unknown records for applicable but unexamined scopes. No effective value is inferred.
    /// </summary>
    public static ConfigurationPresenceResolution Resolve(IEnumerable<ConfigurationPresenceEvidence> evidence) =>
        Assess(evidence).Resolution;

    /// <summary>
    /// Returns normalized coverage in descending priority, including scopes below the decisive one.
    /// No scope coverage is returned when any evidence is invalid or exceeds the shared budget.
    /// </summary>
    public static ConfigurationPresenceAssessment Assess(IEnumerable<ConfigurationPresenceEvidence> evidence)
    {
        ArgumentNullException.ThrowIfNull(evidence);
        var scopes = new SortedDictionary<int, EvidenceFlags>();
        int seen = 0;
        foreach (var item in evidence)
        {
            if (++seen > MaxEvidence || item.Priority < 0 || !Enum.IsDefined(item.Presence))
                return InvalidAssessment();
            var flag = item.Presence switch
            {
                ConfigurationPresence.Present => EvidenceFlags.Present,
                ConfigurationPresence.Absent => EvidenceFlags.Absent,
                _ => EvidenceFlags.Unknown
            };
            scopes[item.Priority] = scopes.GetValueOrDefault(item.Priority) | flag;
        }

        var coverage = scopes.Reverse().Select(pair => new ConfigurationScopeCoverage(
            pair.Key, (pair.Value & EvidenceFlags.Present) != 0, (pair.Value & EvidenceFlags.Absent) != 0,
            (pair.Value & EvidenceFlags.Unknown) != 0)).ToArray();
        return new(ResolveCoverage(coverage), Array.AsReadOnly(coverage));
    }

    /// <summary>
    /// Uses an explicit expected scope list so an unexamined applicable priority cannot be
    /// mistaken for an observed absence or skipped when deciding precedence.
    /// </summary>
    public static ConfigurationPresenceAssessment AssessExpectedScopes(
        IReadOnlyList<int> expectedPriorities, IReadOnlyList<ConfigurationPresenceEvidence> evidence)
    {
        ArgumentNullException.ThrowIfNull(expectedPriorities);
        ArgumentNullException.ThrowIfNull(evidence);
        if (expectedPriorities.Count is 0 or > MaxEvidence || evidence.Count > MaxEvidence)
            return InvalidAssessment();

        var expected = new HashSet<int>();
        foreach (int priority in expectedPriorities)
        {
            if (priority < 0 || !expected.Add(priority))
                return InvalidAssessment();
        }

        var seen = new HashSet<int>();
        foreach (var row in evidence)
        {
            if (!expected.Contains(row.Priority))
                return InvalidAssessment();
            seen.Add(row.Priority);
        }
        var missing = expected.Where(priority => !seen.Contains(priority))
            .Select(priority => new ConfigurationPresenceEvidence(priority, ConfigurationPresence.Unknown)).ToArray();
        if (evidence.Count + missing.Length > MaxEvidence)
            return InvalidAssessment();

        return Assess(evidence.Concat(missing));
    }

    /// <summary>
    /// Counts normalized outcomes for independent settings. Invalid evidence stays distinct from absence.
    /// An empty list supplies no evidence; excessive input returns no partial counts.
    /// </summary>
    public static ConfigurationPresenceOutcomeCounts SummarizeOutcomes(
        IReadOnlyList<ConfigurationPresenceOutcome> outcomes)
    {
        ArgumentNullException.ThrowIfNull(outcomes);
        if (outcomes.Count > MaxEvidence)
            return new(0, 0, 0, 0, 0, true);

        int present = 0, absent = 0, unknown = 0, ambiguous = 0, invalid = 0;
        foreach (var outcome in outcomes)
        {
            switch (outcome)
            {
                case ConfigurationPresenceOutcome.Present: present++; break;
                case ConfigurationPresenceOutcome.Absent: absent++; break;
                case ConfigurationPresenceOutcome.Unknown: unknown++; break;
                case ConfigurationPresenceOutcome.Ambiguous: ambiguous++; break;
                default: invalid++; break;
            }
        }
        return new(present, absent, unknown, ambiguous, invalid, false);
    }

    private static ConfigurationPresenceAssessment InvalidAssessment() =>
        new(new(ConfigurationPresenceOutcome.InvalidEvidence, null), []);

    private static ConfigurationPresenceResolution ResolveCoverage(IReadOnlyList<ConfigurationScopeCoverage> scopes)
    {
        foreach (var scope in scopes)
        {
            if (scope.HasContradiction)
                return new(ConfigurationPresenceOutcome.Ambiguous, scope.Priority);
            if (scope.HasUnknown)
                return new(ConfigurationPresenceOutcome.Unknown, scope.Priority);
            if (scope.ObservedPresent)
                return new(ConfigurationPresenceOutcome.Present, scope.Priority);
        }
        return new(scopes.Count == 0 ? ConfigurationPresenceOutcome.Unknown : ConfigurationPresenceOutcome.Absent,
            null);
    }

    [Flags]
    private enum EvidenceFlags { Unknown = 1, Present = 2, Absent = 4 }
}
