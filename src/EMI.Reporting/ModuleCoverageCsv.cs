using System.Text;
using EMI.Domain;

namespace EMI.Reporting;

public static class ModuleCoverageCsv
{
    /// <summary>
    /// Renders only fixed catalog IDs and run status, using LF and ordinal module order.
    /// Returns null if any catalog ID is invalid or duplicated, or any status is undefined.
    /// </summary>
    public static string? TryRender(ScanReport report)
    {
        ArgumentNullException.ThrowIfNull(report);
        if (report.Runs.Count > 40)
            return null;

        var rows = new SortedDictionary<string, RunStatus>(StringComparer.Ordinal);
        foreach (var run in report.Runs)
        {
            string id = run.Collector.Id;
            if (!IsCatalogId(id) || !Enum.IsDefined(run.Result.Status) || !rows.TryAdd(id, run.Result.Status))
                return null;
        }

        var csv = new StringBuilder("module_id,status\n");
        foreach (var (id, status) in rows)
            csv.Append(id).Append(',').Append(status.ToString()).Append('\n');
        return csv.ToString();
    }

    private static bool IsCatalogId(string? id) =>
        id is { Length: 2 } &&
        id[0] is >= '0' and <= '9' && id[1] is >= '0' and <= '9' &&
        string.CompareOrdinal(id, "01") >= 0 && string.CompareOrdinal(id, "40") <= 0;
}
