using EMI.Domain;

namespace EMI.Reporting;

/// <summary>Aggregate status of observed runs only, without report metadata or observations.</summary>
public sealed record ReportReviewSummary(
    RunStatus Status, int Total, int Success, int Partial, int Skipped, int NotSupported,
    int AccessDenied, int Failed, int Cancelled)
{
    /// <summary>
    /// Returns null for invalid or empty run lists. Counts do not assert whether omitted modules
    /// should have been selected: the normalized report does not carry an independent scan plan.
    /// </summary>
    public static ReportReviewSummary? TryCreate(ScanReport report)
    {
        if (report?.Runs is not { Count: >= 1 and <= 40 } runs)
            return null;

        var modules = new HashSet<string>(StringComparer.Ordinal);
        var runIds = new HashSet<Guid>();
        int success = 0, partial = 0, skipped = 0, notSupported = 0, accessDenied = 0, failed = 0, cancelled = 0;

        foreach (var run in runs)
        {
            if (run?.Collector?.Id is not string id || !IsCatalogId(id) ||
                !modules.Add(id) || run.RunId == Guid.Empty || !runIds.Add(run.RunId) || run.Result is null)
                return null;

            switch (run.Result.Status)
            {
                case RunStatus.Success: success++; break;
                case RunStatus.Partial: partial++; break;
                case RunStatus.Skipped: skipped++; break;
                case RunStatus.NotSupported: notSupported++; break;
                case RunStatus.AccessDenied: accessDenied++; break;
                case RunStatus.Failed: failed++; break;
                case RunStatus.Cancelled: cancelled++; break;
                default: return null;
            }
        }

        // Scanner can receive cancellation after the last run, so a Cancelled report may
        // legitimately contain only completed runs even with no individual Cancelled run.
        bool consistent = report.Status switch
        {
            RunStatus.Success => success == runs.Count,
            RunStatus.Partial => cancelled == 0 && success < runs.Count,
            RunStatus.Cancelled => true,
            _ => false
        };
        return consistent
            ? new(report.Status, runs.Count, success, partial, skipped, notSupported, accessDenied, failed, cancelled)
            : null;
    }

    // Report schema v0.1.0 uses the fixed catalog IDs 01–40. Keep this boundary explicit
    // without introducing a Reporting-to-Application dependency for catalog display data.
    private static bool IsCatalogId(string id) =>
        id.Length == 2 && char.IsAsciiDigit(id[0]) && char.IsAsciiDigit(id[1]) &&
        string.CompareOrdinal(id, "01") >= 0 && string.CompareOrdinal(id, "40") <= 0;
}
