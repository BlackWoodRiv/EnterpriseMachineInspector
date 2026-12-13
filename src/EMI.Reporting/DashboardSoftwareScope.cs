using System.Globalization;
using System.Text;
using System.Text.Json;
using EMI.Domain;

namespace EMI.Reporting;

public static partial class ReportWriter
{
    private static void AppendSoftwareScopeGrid(StringBuilder page, IReadOnlyList<Observation> rows, int moduleOrdinal)
    {
        const string machine = "software:machine", currentUser = "software:currentUser";
        const string total = "registryViewCount";
        const string source = "Bounded uninstall registrations across sampled registry views";
        var fields = rows.Where(row => row.Source == source && row.Entity is (machine or currentUser))
            .ToLookup(row => (row.Entity, row.Field));
        if (!fields.Contains((machine, total)) && !fields.Contains((currentUser, total))) return;

        int? Count(string entity, string field)
        {
            var candidates = fields[(entity, field)].Take(2).ToArray();
            if (candidates.Length != 1 || candidates[0].ValueStatus != "Present") return null;
            return candidates[0].Value switch
            {
                int n when n >= 0 => n,
                JsonElement { ValueKind: JsonValueKind.Number } j when j.TryGetInt32(out int n) && n >= 0 => n,
                _ => null
            };
        }

        string Cell(string entity, string field)
        {
            int? maximum = Count(entity, total);
            int? count = field == total ? maximum : Count(entity, field);
            return maximum is int bound && count is int value && value <= bound
                ? value.ToString(CultureInfo.InvariantCulture) : "Not recorded";
        }

        page.Append("<p class=\"eyeline\">These counts describe registry views, not installed applications. The current-user scope does not include other user profiles.</p>");
        OpenGrid(page, FormattableString.Invariant($"software-registry-scope-{moduleOrdinal}"), "Uninstall registry coverage by scope",
            ["View outcome", "Machine", "Current user"]);
        foreach (var (field, label) in new (string, string)[]
        {
            (total, "Registry views evaluated"),
            ("registryCompleteViewCount", "Complete views"),
            ("registryIncompleteViewCount", "Incomplete views with evidence"),
            ("registryDeniedBeforeEvidenceViewCount", "Access denied before evidence"),
            ("registryReadErrorBeforeEvidenceViewCount", "Read error before evidence"),
            ("registryNotOpenedViewCount", "Source key not opened")
        })
            page.Append("<tr><th scope=\"row\">").Append(label).Append("</th><td>")
                .Append(Cell(machine, field)).Append("</td><td>").Append(Cell(currentUser, field)).Append("</td></tr>");
        CloseGrid(page);
    }
}
