using System.Globalization;
using EMI.Domain;

namespace EMI.Application.Analysis;

public enum UpdateEvidenceCoverage { NotCollected, AccessDenied, ObservedPartial, ObservedComplete }
public enum UpdateHistoryOperation { Install, Remove, Other }
public enum UpdateHistoryOutcome { Succeeded, Failed, Unavailable }
public enum InstalledUpdateObservation { ObservedInstalled, NotInCompleteSample, Unknown }

public sealed record InstalledUpdateSample(Guid ScopeId, UpdateEvidenceCoverage Coverage, IReadOnlyList<uint> KbIdentifiers)
{
    /// <summary>Source sample capture time, required when the approval has an explicit start.</summary>
    public DateTimeOffset? ObservedAt { get; init; }
}
public sealed record UpdateHistoryRow(Guid EventId, uint KbIdentifier, UpdateHistoryOperation Operation, UpdateHistoryOutcome Outcome);
public sealed record UpdateHistorySample(Guid ScopeId, UpdateEvidenceCoverage Coverage, IReadOnlyList<UpdateHistoryRow> Rows)
{
    /// <summary>Source sample capture time, not the occurrence time of any historical event.</summary>
    public DateTimeOffset? ObservedAt { get; init; }
}
public sealed record UpdateEvidenceItem(uint KbIdentifier, InstalledUpdateObservation Installed, int HistoryRows,
    int SuccessfulInstallRows, int SuccessfulRemovalRows);
public sealed record UpdateEvidenceSummary(UpdateEvidenceCoverage InstalledCoverage, UpdateEvidenceCoverage HistoryCoverage,
    IReadOnlyList<UpdateEvidenceItem> Items);

/// <summary>Compares already supplied local evidence. History events do not prove current installation.</summary>
public static class InstalledUpdateHistoryEvidence
{
    public const int MaxRowsPerSource = 1024;

    /// <summary>Projects already authorized samples into report observations with separate source coverage.</summary>
    public static Collection CreateReport(InstalledUpdateSample installed, UpdateHistorySample history,
        DateTimeOffset observedAt) => Render(Summarize(installed, history), observedAt);

    internal static Collection CreateScopedReport(Guid scope, InstalledUpdateSample? installed,
        UpdateHistorySample? history, DateTimeOffset observedAt, DateTimeOffset? startsAt,
        string? installedProviderFailure = null, string? historyProviderFailure = null)
    {
        var inventory = ReadScoped(installed, installed?.ScopeId, installed?.ObservedAt, ReadInventory, new HashSet<uint>());
        var outcomes = ReadScoped(history, history?.ScopeId, history?.ObservedAt, ReadHistory, new Dictionary<Guid, UpdateHistoryRow>());
        var summary = Summarize(inventory.Rows, installed is not null && inventory.Rejection is null
                ? installed.Coverage : UpdateEvidenceCoverage.NotCollected,
            outcomes.Rows, history is not null && outcomes.Rejection is null
                ? history.Coverage : UpdateEvidenceCoverage.NotCollected);
        return Render(summary, observedAt, inventory.Rejection ?? installedProviderFailure,
            outcomes.Rejection ?? historyProviderFailure,
            inventory.Rejection is null ? installed?.ObservedAt : null,
            outcomes.Rejection is null ? history?.ObservedAt : null);

        (TRows Rows, string? Rejection) ReadScoped<TSample, TRows>(TSample? sample, Guid? suppliedScope,
            DateTimeOffset? capturedAt, Func<TSample, TRows> read, TRows empty) where TSample : class
        {
            if (sample is null)
                return (empty, null);
            if (suppliedScope != scope)
                return (empty, "ScopeMismatch");
            if (capturedAt == DateTimeOffset.MinValue || capturedAt > observedAt ||
                (startsAt.HasValue && !capturedAt.HasValue))
                return (empty, "InvalidEvidence");
            if (capturedAt < startsAt)
                return (empty, "OutsideCaptureWindow");
            try { return (read(sample), null); }
            catch (ArgumentException) { return (empty, "InvalidEvidence"); }
        }
    }

    private static Collection Render(UpdateEvidenceSummary summary, DateTimeOffset observedAt,
        string? installedRejection = null, string? historyRejection = null,
        DateTimeOffset? installedAt = null, DateTimeOffset? historyAt = null)
    {
        const string installedSource = "Supplied installed KB inventory";
        const string historySource = "Supplied Windows Update history";
        const string coverageEntity = "windowsUpdate.coverage";
        var installedTime = (installedAt ?? observedAt).ToUniversalTime();
        var historyTime = (historyAt ?? observedAt).ToUniversalTime();
        var rows = new List<Observation>
        {
            new(coverageEntity, "installedCoverage", installedRejection ?? summary.InstalledCoverage.ToString(), installedSource, installedTime),
            new(coverageEntity, "historyCoverage", historyRejection ?? summary.HistoryCoverage.ToString(), historySource, historyTime)
        };
        string historyStatus = historyRejection is null ? ValueStatus(summary.HistoryCoverage) : "Unresolved";
        foreach (var item in summary.Items)
        {
            string entity = "windowsUpdate.kb:" + item.KbIdentifier.ToString(CultureInfo.InvariantCulture);
            bool? present = item.Installed switch
            {
                InstalledUpdateObservation.ObservedInstalled => true,
                InstalledUpdateObservation.NotInCompleteSample => false,
                _ => null
            };
            string installedStatus = installedRejection is not null ? "Unresolved" :
                present.HasValue ? "Present" : ValueStatus(summary.InstalledCoverage, "Unresolved");
            rows.Add(new(entity, "presentInInstalledInventory", present, installedSource, installedTime,
                ValueStatus: installedStatus, Classification: DataClassification.Restricted));
            AddHistoryCount("observedHistoryEvents", item.HistoryRows);
            AddHistoryCount("observedSuccessfulInstalls", item.SuccessfulInstallRows);
            AddHistoryCount("observedSuccessfulRemovals", item.SuccessfulRemovalRows);

            void AddHistoryCount(string field, int count) =>
                rows.Add(new(entity, field, historyStatus == "Present" ? count : null, historySource, historyTime,
                    "count", historyStatus, EvidenceType: "Inferred", Classification: DataClassification.Restricted));
        }

        var status = summary is { InstalledCoverage: UpdateEvidenceCoverage.ObservedComplete,
            HistoryCoverage: UpdateEvidenceCoverage.ObservedComplete } ? RunStatus.Success : RunStatus.Partial;
        string? error = (installedRejection, historyRejection) switch
        {
            ("ScopeMismatch", _) or (_, "ScopeMismatch") => "UpdateEvidenceScopeMismatch",
            ("InvalidEvidence", _) or (_, "InvalidEvidence") => "UpdateEvidenceInvalid",
            ("OutsideCaptureWindow", _) or (_, "OutsideCaptureWindow") => "UpdateEvidenceOutsideCaptureWindow",
            ("ProviderUnavailable", _) or (_, "ProviderUnavailable") => "UpdateEvidenceSourceUnavailable",
            ("ProviderUnsupported", _) or (_, "ProviderUnsupported") => "UpdateEvidenceSourceUnsupported",
            _ => null
        };
        return new(status, "Scoped installed KB inventory and update history evidence.", rows.AsReadOnly(), error);
    }

    private static string ValueStatus(UpdateEvidenceCoverage coverage, string observed = "Present") => coverage switch
    {
        UpdateEvidenceCoverage.AccessDenied => "NotAccessible",
        UpdateEvidenceCoverage.NotCollected => "NotCollected",
        _ => observed
    };

    public static UpdateEvidenceSummary Summarize(InstalledUpdateSample installed, UpdateHistorySample history)
    {
        ArgumentNullException.ThrowIfNull(installed);
        ArgumentNullException.ThrowIfNull(history);
        if (installed.ScopeId == Guid.Empty || installed.ScopeId != history.ScopeId)
            throw new ArgumentException("Expected a single explicit evidence scope.", nameof(history));
        return Summarize(ReadInventory(installed), installed.Coverage, ReadHistory(history), history.Coverage);
    }

    private static HashSet<uint> ReadInventory(InstalledUpdateSample installed)
    {
        ValidateCoverage(installed.Coverage, installed.KbIdentifiers, nameof(installed));
        var installedIds = new HashSet<uint>();
        int seen = 0;
        foreach (var kb in installed.KbIdentifiers)
        {
            if (++seen > MaxRowsPerSource || kb == 0)
                throw new ArgumentException("Invalid bounded KB inventory.", nameof(installed));
            installedIds.Add(kb);
        }
        return installedIds;
    }

    private static Dictionary<Guid, UpdateHistoryRow> ReadHistory(UpdateHistorySample history)
    {
        ValidateCoverage(history.Coverage, history.Rows, nameof(history));
        var events = new Dictionary<Guid, UpdateHistoryRow>();
        int seen = 0;
        foreach (var row in history.Rows)
        {
            if (++seen > MaxRowsPerSource || row is null || row.EventId == Guid.Empty || row.KbIdentifier == 0 ||
                !Enum.IsDefined(row.Operation) || !Enum.IsDefined(row.Outcome))
                throw new ArgumentException("Invalid bounded history evidence.", nameof(history));
            if (events.TryGetValue(row.EventId, out var first) && first != row)
                throw new ArgumentException("One history identity has contradictory evidence.", nameof(history));
            events.TryAdd(row.EventId, row);
        }

        return events;
    }

    private static UpdateEvidenceSummary Summarize(HashSet<uint> installedIds, UpdateEvidenceCoverage installedCoverage,
        Dictionary<Guid, UpdateHistoryRow> events, UpdateEvidenceCoverage historyCoverage)
    {
        var groups = events.Values.ToLookup(row => row.KbIdentifier);
        var items = installedIds.Union(groups.Select(group => group.Key)).Order().Select(kb =>
        {
            var rows = groups[kb].ToArray();
            var state = installedIds.Contains(kb) ? InstalledUpdateObservation.ObservedInstalled :
                installedCoverage == UpdateEvidenceCoverage.ObservedComplete
                    ? InstalledUpdateObservation.NotInCompleteSample : InstalledUpdateObservation.Unknown;
            return new UpdateEvidenceItem(kb, state, rows.Length,
                rows.Count(row => row is { Operation: UpdateHistoryOperation.Install, Outcome: UpdateHistoryOutcome.Succeeded }),
                rows.Count(row => row is { Operation: UpdateHistoryOperation.Remove, Outcome: UpdateHistoryOutcome.Succeeded }));
        }).ToArray();
        return new(installedCoverage, historyCoverage, Array.AsReadOnly(items));
    }

    private static void ValidateCoverage<T>(UpdateEvidenceCoverage coverage, IReadOnlyList<T> rows, string parameter)
    {
        if (!Enum.IsDefined(coverage) || rows is null || rows.Count > MaxRowsPerSource ||
            (coverage is UpdateEvidenceCoverage.AccessDenied or UpdateEvidenceCoverage.NotCollected && rows.Count != 0))
            throw new ArgumentException("Expected bounded coverage consistent with the supplied rows.", parameter);
    }
}
