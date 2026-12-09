using EMI.Domain;

namespace EMI.Application.Analysis;

public enum ApplicationEvidenceRole { Host, Process, Configuration }

public enum ApplicationEvidenceLinkState { MissingReference, Unresolved, Correlated, Ambiguous }

public sealed record ApplicationEvidenceReferences(
    string ApplicationId, string EvidenceId, string? HostKey, string? ProcessKey, string? ConfigurationKey);

public sealed record ApplicationEvidenceCandidate(
    ApplicationEvidenceRole Role, string Key, string TargetId, string EvidenceId);

public sealed record ApplicationEvidenceMatch(string TargetId, IReadOnlyList<string> EvidenceIds);

public sealed record ApplicationEvidenceLink(
    string ApplicationId, string ApplicationEvidenceId, ApplicationEvidenceRole Role,
    ApplicationEvidenceLinkState State, IReadOnlyList<ApplicationEvidenceMatch> Matches);

/// <summary>
/// Joins normalized references within one caller-selected evidence snapshot. Only opaque IDs
/// are accepted. A match does not assert runtime activity, configuration contents or causation.
/// </summary>
public static class ApplicationEvidenceCorrelation
{
    public const int MaxApplications = 256;
    public const int MaxCandidates = 1024;
    private static readonly ApplicationEvidenceRole[] Roles =
        [ApplicationEvidenceRole.Host, ApplicationEvidenceRole.Process, ApplicationEvidenceRole.Configuration];

    public static IReadOnlyList<ApplicationEvidenceLink> Correlate(
        IEnumerable<ApplicationEvidenceReferences> applications, IEnumerable<ApplicationEvidenceCandidate> candidates)
    {
        ArgumentNullException.ThrowIfNull(applications);
        ArgumentNullException.ThrowIfNull(candidates);

        var apps = new Dictionary<string, ApplicationEvidenceReferences>(StringComparer.Ordinal);
        foreach (var app in applications)
        {
            if (apps.Count >= MaxApplications || app is null || !ValidId(app.ApplicationId) ||
                !ValidId(app.EvidenceId) || !ValidOptionalId(app.HostKey) || !ValidOptionalId(app.ProcessKey) ||
                !ValidOptionalId(app.ConfigurationKey) || !apps.TryAdd(app.ApplicationId, app))
                throw new ArgumentException("Expected bounded unique application evidence with opaque IDs.", nameof(applications));
        }

        var groups = new Dictionary<(ApplicationEvidenceRole Role, string Key),
            Dictionary<string, SortedSet<string>>>();
        int seen = 0;
        foreach (var candidate in candidates)
        {
            if (++seen > MaxCandidates || candidate is null || !Enum.IsDefined(candidate.Role) ||
                !ValidId(candidate.Key) || !ValidId(candidate.TargetId) || !ValidId(candidate.EvidenceId))
                throw new ArgumentException("Expected bounded typed candidate evidence with opaque IDs.", nameof(candidates));
            if (!groups.TryGetValue((candidate.Role, candidate.Key), out var targets))
                groups.Add((candidate.Role, candidate.Key), targets = new(StringComparer.Ordinal));
            if (!targets.TryGetValue(candidate.TargetId, out var ids))
                targets.Add(candidate.TargetId, ids = new(StringComparer.Ordinal));
            ids.Add(candidate.EvidenceId);
        }

        var indexed = groups.ToDictionary(pair => pair.Key,
            pair => (IReadOnlyList<ApplicationEvidenceMatch>)Array.AsReadOnly(pair.Value
                .OrderBy(item => item.Key, StringComparer.Ordinal)
                .Select(item => new ApplicationEvidenceMatch(item.Key, Array.AsReadOnly(item.Value.ToArray())))
                .ToArray()));
        var links = new List<ApplicationEvidenceLink>(apps.Count * Roles.Length);
        foreach (var app in apps.Values.OrderBy(app => app.ApplicationId, StringComparer.Ordinal))
        {
            foreach (var role in Roles)
            {
                string? key = role switch
                {
                    ApplicationEvidenceRole.Host => app.HostKey,
                    ApplicationEvidenceRole.Process => app.ProcessKey,
                    _ => app.ConfigurationKey
                };
                IReadOnlyList<ApplicationEvidenceMatch> matches =
                    key is not null && indexed.TryGetValue((role, key), out var found) ? found : [];
                var state = key is null ? ApplicationEvidenceLinkState.MissingReference : matches.Count switch
                {
                    0 => ApplicationEvidenceLinkState.Unresolved,
                    1 => ApplicationEvidenceLinkState.Correlated,
                    _ => ApplicationEvidenceLinkState.Ambiguous
                };
                links.Add(new(app.ApplicationId, app.EvidenceId, role, state, matches));
            }
        }
        return links.AsReadOnly();
    }

    /// <summary>
    /// Projects joins from one explicitly selected normalized snapshot. An inferred association is not a
    /// verified runtime relationship. Ambiguous candidates are counted but never selected or serialized.
    /// </summary>
    public static Collection Project(IEnumerable<ApplicationEvidenceReferences> applications,
        IEnumerable<ApplicationEvidenceCandidate> candidates, DateTimeOffset snapshotAt)
    {
        if (snapshotAt == default)
            throw new ArgumentOutOfRangeException(nameof(snapshotAt));

        var links = Correlate(applications, candidates);
        const string coverage = "Normalized snapshot correlations only; not validation of live relationships.";
        if (links.Count == 0)
            return new(RunStatus.Skipped, coverage, []);
        const string source = "Scoped application evidence reference join";
        var at = snapshotAt.ToUniversalTime();
        bool complete = true;
        var rows = new List<Observation>(links.Count * 5);
        foreach (var link in links)
        {
            var match = link.State == ApplicationEvidenceLinkState.Correlated ? link.Matches.Single() : null;
            bool selfReference = match?.TargetId == link.ApplicationId;
            if (selfReference)
                match = null;
            string state = selfReference ? "InvalidSelfReference" : link.State.ToString();
            bool limited = match?.EvidenceIds.Count > EvidenceRelationshipSet.MaxEvidenceIds;
            complete &= match is not null && !limited;
            string entity = $"applicationCorrelation/{link.ApplicationId}/{link.Role}";
            Add("correlationState", state, "Present");
            Add("applicationEvidenceId", link.ApplicationEvidenceId, "Present");
            Add("candidateCount", link.Matches.Count, "Present", "count");
            Add("inferredTargetId", match?.TargetId, match is null ? "Unresolved" : "Present");
            // The snapshot schema permits scalar observations. Preserve order without serializing an array.
            Add("targetEvidenceCount", match?.EvidenceIds.Count,
                match is null ? "Unresolved" : limited ? "Truncated" : "Present", "count");
            if (match is not null)
                for (int i = 0; i < Math.Min(match.EvidenceIds.Count, EvidenceRelationshipSet.MaxEvidenceIds); i++)
                    Add("targetEvidenceId." + (i + 1).ToString("D2", System.Globalization.CultureInfo.InvariantCulture),
                        match.EvidenceIds[i], "Present");

            void Add(string field, object? value, string status, string? unit = null) =>
                rows.Add(new(entity, field, value, source, at, unit, status, "Inferred", "Low",
                    DataClassification.Restricted));
        }

        return new(complete ? RunStatus.Success : RunStatus.Partial, coverage, rows.AsReadOnly());
    }

    private static bool ValidOptionalId(string? value) => value is null || ValidId(value);

    private static bool ValidId(string? value) =>
        value is { Length: > 0 and <= EvidenceRelationshipSet.MaxIdLength } &&
        char.IsAsciiLetterOrDigit(value[0]) &&
        value.All(character => char.IsAsciiLetterOrDigit(character) || character is '-' or '_');
}
