namespace EMI.Application.Analysis;

/// <summary>Counts supplied provider hints, not discovered engines or validated connections.</summary>
public readonly record struct DatabaseProviderCoverageCounts(
    int ExactMatches,
    int DistinctKnownFamilies,
    int UnknownRows,
    int MissingRows,
    int InvalidRows,
    int OversizedRows,
    bool LimitExceeded);

/// <summary>Counts ambiguity across independent groups of supplied hints, not confirmed database engines.</summary>
public readonly record struct DatabaseProviderAmbiguityCounts(
    int ConsistentGroups, int SupportedWithGapsGroups, int ConflictingGroups, int UnresolvedGroups, bool LimitExceeded);

public readonly record struct DatabaseProviderAmbiguityDelta(
    int ConsistentGroups, int SupportedWithGapsGroups, int ConflictingGroups, int UnresolvedGroups);

public sealed record DatabaseProviderAmbiguityComparison(
    DatabaseProviderAmbiguityCounts Baseline, DatabaseProviderAmbiguityCounts Current,
    DatabaseProviderAmbiguityDelta Delta);

/// <summary>Presence of caller-normalized declarations, not detected engines or validated versions.</summary>
public readonly record struct DatabaseMetadataPresence(bool ProviderDeclared, bool VersionDeclared);

/// <summary>Mutually exclusive presence counts; no raw declaration values or connectivity claims.</summary>
public readonly record struct DatabaseMetadataPresenceCounts(
    int BothDeclared, int ProviderOnly, int VersionOnly, int NeitherDeclared, bool LimitExceeded);

public static class DatabaseProviderCoverage
{
    public const int MaximumEvidenceRows = 4096;

    /// <summary>
    /// Summarizes an explicit list of normalized provider hints using the exact ordinal catalog.
    /// Nonblank hints must be ASCII identifier tokens, not connection strings or configuration values.
    /// Null and blank rows are missing. Over-limit input produces no partial counts.
    /// No raw names, family labels, connection, or engine assertions are returned.
    /// </summary>
    public static DatabaseProviderCoverageCounts Summarize(IReadOnlyList<string?> providerHints)
    {
        ArgumentNullException.ThrowIfNull(providerHints);
        if (providerHints.Count > MaximumEvidenceRows)
            return new(0, 0, 0, 0, 0, 0, LimitExceeded: true);

        var families = new HashSet<DatabaseProviderFamily>();
        int exact = 0, unknown = 0, missing = 0, invalid = 0, oversized = 0;
        foreach (string? hint in providerHints)
        {
            if (hint is { Length: > DatabaseProviderCatalog.MaxInvariantLength })
                oversized++;
            else if (string.IsNullOrWhiteSpace(hint))
                missing++;
            else if (!IsIdentifier(hint))
                invalid++;
            else if (DatabaseProviderCatalog.Classify(hint) is { Status: DatabaseProviderStatus.Known, Family: { } family })
            {
                exact++;
                families.Add(family);
            }
            else
                unknown++;
        }

        return new(exact, families.Count, unknown, missing, invalid, oversized, LimitExceeded: false);
    }

    /// <summary>
    /// Compares hints only within each caller-defined group. Different known families across independent
    /// groups are not contradictions. The result never includes names, family labels or group identifiers.
    /// </summary>
    public static DatabaseProviderAmbiguityCounts SummarizeAmbiguity(
        IReadOnlyList<IReadOnlyList<string?>?> groups)
    {
        ArgumentNullException.ThrowIfNull(groups);
        if (groups.Count > MaximumEvidenceRows)
            return new(0, 0, 0, 0, LimitExceeded: true);

        int remaining = MaximumEvidenceRows;
        int consistent = 0, withGaps = 0, conflicting = 0, unresolved = 0;
        foreach (var group in groups)
        {
            if (group is null || group.Count == 0)
            {
                unresolved++;
                continue;
            }

            if (group.Count > remaining)
                return new(0, 0, 0, 0, LimitExceeded: true);
            remaining -= group.Count;
            var summary = Summarize(group);
            if (summary.DistinctKnownFamilies > 1)
                conflicting++;
            else if (summary.DistinctKnownFamilies == 0)
                unresolved++;
            else if (summary.ExactMatches < group.Count)
                withGaps++;
            else
                consistent++;
        }

        return new(consistent, withGaps, conflicting, unresolved, LimitExceeded: false);
    }

    /// <summary>
    /// Compares aggregate coverage summaries, not individual applications or databases.
    /// No identity alignment is inferred; over-budget input on either side produces no output.
    /// </summary>
    public static DatabaseProviderAmbiguityComparison? CompareAmbiguity(
        IReadOnlyList<IReadOnlyList<string?>?> baseline, IReadOnlyList<IReadOnlyList<string?>?> current)
    {
        ArgumentNullException.ThrowIfNull(baseline);
        ArgumentNullException.ThrowIfNull(current);
        var before = SummarizeAmbiguity(baseline);
        if (before.LimitExceeded)
            return null;
        var after = SummarizeAmbiguity(current);
        if (after.LimitExceeded)
            return null;

        return new(before, after, new(
            after.ConsistentGroups - before.ConsistentGroups,
            after.SupportedWithGapsGroups - before.SupportedWithGapsGroups,
            after.ConflictingGroups - before.ConflictingGroups,
            after.UnresolvedGroups - before.UnresolvedGroups));
    }

    /// <summary>
    /// Counts presence flags supplied by a normalized evidence producer. Presence does not imply
    /// a recognized provider, a valid version, installation, compatibility or connectivity.
    /// The contract accepts no raw values and rejects over-budget input atomically.
    /// </summary>
    public static DatabaseMetadataPresenceCounts SummarizeMetadata(
        IReadOnlyList<DatabaseMetadataPresence> rows)
    {
        ArgumentNullException.ThrowIfNull(rows);
        if (rows.Count > MaximumEvidenceRows)
            return new(0, 0, 0, 0, LimitExceeded: true);

        int both = 0, providerOnly = 0, versionOnly = 0, neither = 0;
        foreach (var row in rows)
        {
            if (row.ProviderDeclared && row.VersionDeclared)
                both++;
            else if (row.ProviderDeclared)
                providerOnly++;
            else if (row.VersionDeclared)
                versionOnly++;
            else
                neither++;
        }

        return new(both, providerOnly, versionOnly, neither, LimitExceeded: false);
    }

    private static bool IsIdentifier(string text) =>
        char.IsAsciiLetterOrDigit(text[0]) && char.IsAsciiLetterOrDigit(text[^1]) &&
        text.All(character => char.IsAsciiLetterOrDigit(character) || character is '.' or '_' or '-');
}
