using System.Globalization;
using EMI.Domain;

namespace EMI.Application.Analysis;

public sealed record BackupProductScheduleEvidence(Guid ProductKey,
    BackupEvidenceAvailability ScheduleAvailability, BackupScheduleDeclaration? Schedule,
    BackupEvidenceAvailability HistoryAvailability, IReadOnlyList<BackupRunObservation> History);

/// <summary>Pairs supplied configured schedules and recent runs for an explicit approved product inventory.</summary>
public static class ApprovedBackupScheduleInventoryReport
{
    public const int MaximumProductClaims = 128;
    public const int MaximumRunRows = 4096;

    public static Collection Project(IReadOnlyList<ApprovedBackupProduct> approved,
        IReadOnlyList<BackupProductScheduleEvidence> inputs, EventUtcInterval requestedHistory, DateTimeOffset asOf)
    {
        ApprovedBackupInventoryReport.ValidateApproved(approved);
        ArgumentNullException.ThrowIfNull(inputs);
        if (requestedHistory.StartUtc == default || requestedHistory.EndUtc <= requestedHistory.StartUtc ||
            requestedHistory.EndUtc > asOf || requestedHistory.EndUtc - requestedHistory.StartUtc > TimeSpan.FromDays(90))
            throw new ArgumentOutOfRangeException(nameof(requestedHistory), "Expected a bounded recent history window.");

        const string main = "backup.scheduleInventory";
        var at = asOf.ToUniversalTime();
        Observation Field(string entity, string field, object? value, string? unit = null) =>
            new(entity, field, value, "Scoped supplied backup evidence", at, unit,
                value is null ? "Unresolved" : "Present", "Inferred", Classification: DataClassification.Restricted);

        if (inputs.Count > MaximumProductClaims)
            return Limited();
        var wanted = approved.Select(row => row.Key).ToHashSet();
        var indexed = new Dictionary<Guid, BackupProductScheduleEvidence>();
        var ambiguous = new HashSet<Guid>();
        int rejected = 0, budget = MaximumRunRows;
        foreach (var claim in inputs)
        {
            if (claim is null || !wanted.Contains(claim.ProductKey) || claim.History is null)
            {
                rejected++;
                continue;
            }

            if (claim.History.Count > budget)
                return Limited();
            budget -= claim.History.Count;
            if (!indexed.TryAdd(claim.ProductKey, claim))
                ambiguous.Add(claim.ProductKey);
        }

        var observations = new List<Observation>
        {
            Field(main, "approvedProductCount", approved.Count, "count"),
            Field(main, "rejectedScopeClaims", rejected, "count"),
            Field(main, "ambiguousProductClaims", ambiguous.Count, "count"),
            Field(main, "inputLimitExceeded", false)
        };
        bool allObserved = rejected == 0 && ambiguous.Count == 0;
        int ordinal = 0;
        foreach (var product in approved.OrderBy(row => row.Label, StringComparer.OrdinalIgnoreCase))
        {
            string entity = main + "." + (++ordinal).ToString("D2", CultureInfo.InvariantCulture);
            observations.Add(Field(entity, "approvedProductLabel", product.Label));
            if (ambiguous.Contains(product.Key))
            {
                observations.Add(Field(entity, "productEvidenceState", "Ambiguous"));
                continue;
            }
            if (!indexed.TryGetValue(product.Key, out var supplied))
            {
                allObserved = false;
                observations.Add(Field(entity, "productEvidenceState", "NotSampled"));
                continue;
            }

            var projected = BackupScheduleReportEvidence.Project(supplied.ScheduleAvailability, supplied.Schedule,
                supplied.HistoryAvailability, supplied.History, requestedHistory, at);
            allObserved &= projected.Status == RunStatus.Success;
            observations.Add(Field(entity, "productEvidenceState", projected.Status == RunStatus.Success ? "Observed" : "Partial"));
            observations.AddRange(projected.Observations.Select(row => row with
            {
                Entity = entity + (row.Entity == "backup.schedule" ? ".schedule" : ".history"),
                Classification = DataClassification.Restricted
            }));
        }
        return new(allObserved ? RunStatus.Success : RunStatus.Partial,
            "Approved backup products only. Configured recurrence and recent observed history are separate; no scheduler was invoked.",
            observations.AsReadOnly());

        Collection Limited() => new(RunStatus.Partial, "The combined supplied schedule/history evidence exceeded its budget.",
            [Field(main, "inputLimitExceeded", true)]);
    }
}
