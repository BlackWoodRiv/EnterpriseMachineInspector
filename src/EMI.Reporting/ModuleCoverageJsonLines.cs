using System.Text;
using System.Text.Json;
using EMI.Domain;

namespace EMI.Reporting;

public static class ModuleCoverageJsonLines
{
    /// <summary>
    /// Renders at most 40 supplied execution statuses as LF-terminated compact JSON objects,
    /// ordered by module ID. Empty input yields an empty string. Malformed or duplicate runs
    /// return null. Omitted modules are not inferred, and this projection contains no classification.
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

        // Serialize only projected, allowlisted values, not the source report or its options.
        var output = new StringBuilder();
        foreach (var (id, status) in rows)
            output.Append(JsonSerializer.Serialize(new { moduleId = id, status = status.ToString() })).Append('\n');
        return output.ToString();
    }
}
