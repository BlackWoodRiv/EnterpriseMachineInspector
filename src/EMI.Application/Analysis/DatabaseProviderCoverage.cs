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

    private static bool IsIdentifier(string text) =>
        char.IsAsciiLetterOrDigit(text[0]) && char.IsAsciiLetterOrDigit(text[^1]) &&
        text.All(character => char.IsAsciiLetterOrDigit(character) || character is '.' or '_' or '-');
}
