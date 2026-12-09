namespace EMI.Application.Analysis;

public enum ConfigurationPresence { Unknown, Present, Absent }
public enum ConfigurationPresenceOutcome { Unknown, Present, Absent, Ambiguous, InvalidEvidence }

public readonly record struct ConfigurationPresenceEvidence(int Priority, ConfigurationPresence Presence);

public readonly record struct ConfigurationPresenceResolution(
    ConfigurationPresenceOutcome Outcome, int? DecisivePriority);

public static class ConfigurationPresencePrecedence
{
    public const int MaxEvidence = 128;

    /// <summary>
    /// Resolves normalized presence for one caller-selected setting across explicitly supplied scopes.
    /// Higher nonnegative numbers take precedence; each number uniquely identifies a logical scope.
    /// A known absence falls through while unavailable evidence stops resolution. Callers must
    /// include unknown records for applicable but unexamined scopes. No effective value is inferred.
    /// </summary>
    public static ConfigurationPresenceResolution Resolve(IEnumerable<ConfigurationPresenceEvidence> evidence)
    {
        ArgumentNullException.ThrowIfNull(evidence);
        var scopes = new SortedDictionary<int, EvidenceFlags>();
        int seen = 0;
        foreach (var item in evidence)
        {
            if (++seen > MaxEvidence || item.Priority < 0 || !Enum.IsDefined(item.Presence))
                return new(ConfigurationPresenceOutcome.InvalidEvidence, null);
            var flag = item.Presence switch
            {
                ConfigurationPresence.Present => EvidenceFlags.Present,
                ConfigurationPresence.Absent => EvidenceFlags.Absent,
                _ => EvidenceFlags.Unknown
            };
            scopes[item.Priority] = scopes.GetValueOrDefault(item.Priority) | flag;
        }

        const EvidenceFlags contradiction = EvidenceFlags.Present | EvidenceFlags.Absent;
        foreach (var (priority, flags) in scopes.Reverse())
        {
            if ((flags & contradiction) == contradiction)
                return new(ConfigurationPresenceOutcome.Ambiguous, priority);
            if ((flags & EvidenceFlags.Unknown) != 0)
                return new(ConfigurationPresenceOutcome.Unknown, priority);
            if ((flags & EvidenceFlags.Present) != 0)
                return new(ConfigurationPresenceOutcome.Present, priority);
        }

        return new(scopes.Count == 0 ? ConfigurationPresenceOutcome.Unknown : ConfigurationPresenceOutcome.Absent,
            null);
    }

    [Flags]
    private enum EvidenceFlags { Unknown = 1, Present = 2, Absent = 4 }
}
