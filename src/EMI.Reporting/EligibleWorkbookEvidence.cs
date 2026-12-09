using System.Globalization;
using System.Text.Json;
using EMI.Domain;

namespace EMI.Reporting;

public enum WorkbookEvidenceState
{
    Eligible,
    NoEligibleRows,
    InvalidReport,
    HardwareNotPresent,
    DuplicateHardwareRun,
    UnusableHardwareRun,
    LimitExceeded,
}

/// <summary>One fixed label with an exact unsigned byte count; no source text or identifiers.</summary>
public readonly record struct WorkbookEvidenceRow(string Label, ulong Bytes);

public sealed record WorkbookEvidenceProjection(
    WorkbookEvidenceState State,
    IReadOnlyList<WorkbookEvidenceRow> Rows,
    int IneligibleObservationCount,
    int DuplicateFieldCount);

public static class EligibleWorkbookEvidence
{
    public const int MaximumObservations = 4096;

    private static readonly (string Field, string Source, string Label)[] Inventory =
    [
        ("installedPhysical", "GetPhysicallyInstalledSystemMemory", "Installed physical memory"),
        ("usablePhysical", "GlobalMemoryStatusEx", "OS-usable physical memory"),
        ("availablePhysical", "GlobalMemoryStatusEx", "Available physical memory"),
    ];

    /// <summary>
    /// Projects only explicitly allowed, observed Internal module 03 memory rows from a normalized
    /// report. It does not establish report integrity or export authorization. Other collectors,
    /// report metadata, raw labels, sources and field names never enter the returned rows.
    /// </summary>
    public static WorkbookEvidenceProjection Project(ScanReport report)
    {
        ArgumentNullException.ThrowIfNull(report);
        if (report.SchemaVersion != "0.1.0" || report.Status is not (RunStatus.Success or RunStatus.Partial) ||
            report.Runs is not { Count: <= 40 })
            return Empty(WorkbookEvidenceState.InvalidReport);

        CollectorRun? hardware = null;
        foreach (var run in report.Runs)
        {
            if (run?.Collector?.Id != "03")
                continue;
            if (hardware is not null)
                return Empty(WorkbookEvidenceState.DuplicateHardwareRun);
            hardware = run;
        }

        if (hardware is null)
            return Empty(WorkbookEvidenceState.HardwareNotPresent);
        if (hardware.Result is not
            { Status: RunStatus.Success or RunStatus.Partial, ErrorCode: null, Observations: { } observations })
            return Empty(WorkbookEvidenceState.UnusableHardwareRun);
        if (observations.Count > MaximumObservations)
            return Empty(WorkbookEvidenceState.LimitExceeded);

        var rows = new List<WorkbookEvidenceRow>(Inventory.Length);
        int duplicates = 0;
        foreach (var (field, source, label) in Inventory)
        {
            Observation? candidate = null;
            bool duplicate = false;
            foreach (var observation in observations)
            {
                if (observation is not { Entity: "memory" } || observation.Field != field)
                    continue;
                if (candidate is not null)
                {
                    duplicate = true;
                    break;
                }
                candidate = observation;
            }

            // Do not choose a value from ambiguous evidence, even if one row would pass validation.
            if (duplicate)
                duplicates++;
            else if (candidate is { Unit: "bytes", ValueStatus: "Present", EvidenceType: "Observed",
                Confidence: "High", Classification: DataClassification.Internal } &&
                candidate.Source == source && candidate.ObservedAtUtc != default &&
                TryReadBytes(candidate.Value, out ulong value))
                rows.Add(new(label, value));
        }

        return new(rows.Count == 0 ? WorkbookEvidenceState.NoEligibleRows : WorkbookEvidenceState.Eligible,
            Array.AsReadOnly(rows.ToArray()), observations.Count - rows.Count, duplicates);
    }

    private static bool TryReadBytes(object? raw, out ulong value)
    {
        if (raw is ulong count)
        {
            value = count;
            return true;
        }

        value = 0;
        if (raw is not JsonElement element)
            return false;
        try
        {
            return element.ValueKind == JsonValueKind.Number && element.TryGetUInt64(out value) &&
                element.GetRawText() == value.ToString(CultureInfo.InvariantCulture);
        }
        catch (ObjectDisposedException)
        {
            return false;
        }
    }

    private static WorkbookEvidenceProjection Empty(WorkbookEvidenceState state) => new(state, [], 0, 0);
}
