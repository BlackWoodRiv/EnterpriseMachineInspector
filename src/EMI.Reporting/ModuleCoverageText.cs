using System.Text;
using EMI.Domain;

namespace EMI.Reporting;

public static class ModuleCoverageText
{
    /// <summary>
    /// Renders the supplied module statuses as an aligned text table with LF newlines.
    /// No missing catalog entries are inferred. Duplicate or malformed rows return null.
    /// </summary>
    public static string? TryRender(ScanReport report)
    {
        ArgumentNullException.ThrowIfNull(report);
        if (report.Runs is not { Count: <= 40 } runs)
            return null;

        var rows = new SortedDictionary<string, RunStatus>(StringComparer.Ordinal);
        foreach (var run in runs)
        {
            if (run?.Collector?.Id is not { Length: 2 } id ||
                !char.IsAsciiDigit(id[0]) || !char.IsAsciiDigit(id[1]) ||
                string.CompareOrdinal(id, "01") < 0 || string.CompareOrdinal(id, "40") > 0 ||
                run.Result is not { } result || !Enum.IsDefined(result.Status) ||
                !rows.TryAdd(id, result.Status))
                return null;
        }

        // All row labels and status names are allowlisted; no report content is interpolated.
        var output = new StringBuilder("Module  Status\n------  ------\n");
        foreach (var (id, status) in rows)
            output.Append(id).Append("      ").Append(status).Append('\n');
        return output.ToString();
    }
}
