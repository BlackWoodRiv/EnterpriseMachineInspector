namespace EMI.Application.Analysis;

public enum UpdateEvidenceCoverage { NotCollected, AccessDenied, ObservedPartial, ObservedComplete }
public enum UpdateHistoryOperation { Install, Remove, Other }
public enum UpdateHistoryOutcome { Succeeded, Failed, Unavailable }
public enum InstalledUpdateObservation { ObservedInstalled, NotInCompleteSample, Unknown }

public sealed record InstalledUpdateSample(Guid ScopeId, UpdateEvidenceCoverage Coverage, IReadOnlyList<uint> KbIdentifiers);
public sealed record UpdateHistoryRow(Guid EventId, uint KbIdentifier, UpdateHistoryOperation Operation, UpdateHistoryOutcome Outcome);
public sealed record UpdateHistorySample(Guid ScopeId, UpdateEvidenceCoverage Coverage, IReadOnlyList<UpdateHistoryRow> Rows);
public sealed record UpdateEvidenceItem(uint KbIdentifier, InstalledUpdateObservation Installed, int HistoryRows,
    int SuccessfulInstallRows, int SuccessfulRemovalRows);
public sealed record UpdateEvidenceSummary(UpdateEvidenceCoverage InstalledCoverage, UpdateEvidenceCoverage HistoryCoverage,
    IReadOnlyList<UpdateEvidenceItem> Items);

/// <summary>Compares already supplied local evidence. History events do not prove current installation.</summary>
public static class InstalledUpdateHistoryEvidence
{
    public const int MaxRowsPerSource = 1024;

    public static UpdateEvidenceSummary Summarize(InstalledUpdateSample installed, UpdateHistorySample history)
    {
        ArgumentNullException.ThrowIfNull(installed);
        ArgumentNullException.ThrowIfNull(history);
        if (installed.ScopeId == Guid.Empty || installed.ScopeId != history.ScopeId)
            throw new ArgumentException("Expected a single explicit evidence scope.", nameof(history));
        ValidateCoverage(installed.Coverage, installed.KbIdentifiers, nameof(installed));
        ValidateCoverage(history.Coverage, history.Rows, nameof(history));

        var installedIds = new HashSet<uint>();
        int seen = 0;
        foreach (var kb in installed.KbIdentifiers)
        {
            if (++seen > MaxRowsPerSource || kb == 0)
                throw new ArgumentException("Invalid bounded KB inventory.", nameof(installed));
            installedIds.Add(kb);
        }
        var events = new Dictionary<Guid, UpdateHistoryRow>();
        seen = 0;
        foreach (var row in history.Rows)
        {
            if (++seen > MaxRowsPerSource || row is null || row.EventId == Guid.Empty || row.KbIdentifier == 0 ||
                !Enum.IsDefined(row.Operation) || !Enum.IsDefined(row.Outcome))
                throw new ArgumentException("Invalid bounded history evidence.", nameof(history));
            if (events.TryGetValue(row.EventId, out var first) && first != row)
                throw new ArgumentException("One history identity has contradictory evidence.", nameof(history));
            events.TryAdd(row.EventId, row);
        }

        var groups = events.Values.ToLookup(row => row.KbIdentifier);
        var items = installedIds.Union(groups.Select(group => group.Key)).Order().Select(kb =>
        {
            var rows = groups[kb].ToArray();
            var state = installedIds.Contains(kb) ? InstalledUpdateObservation.ObservedInstalled :
                installed.Coverage == UpdateEvidenceCoverage.ObservedComplete
                    ? InstalledUpdateObservation.NotInCompleteSample : InstalledUpdateObservation.Unknown;
            return new UpdateEvidenceItem(kb, state, rows.Length,
                rows.Count(row => row is { Operation: UpdateHistoryOperation.Install, Outcome: UpdateHistoryOutcome.Succeeded }),
                rows.Count(row => row is { Operation: UpdateHistoryOperation.Remove, Outcome: UpdateHistoryOutcome.Succeeded }));
        }).ToArray();
        return new(installed.Coverage, history.Coverage, Array.AsReadOnly(items));
    }

    private static void ValidateCoverage<T>(UpdateEvidenceCoverage coverage, IReadOnlyList<T> rows, string parameter)
    {
        if (!Enum.IsDefined(coverage) || rows is null || rows.Count > MaxRowsPerSource ||
            (coverage is UpdateEvidenceCoverage.AccessDenied or UpdateEvidenceCoverage.NotCollected && rows.Count != 0))
            throw new ArgumentException("Expected bounded coverage consistent with the supplied rows.", parameter);
    }
}
