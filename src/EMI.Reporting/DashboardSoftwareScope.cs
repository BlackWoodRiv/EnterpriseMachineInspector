using System.Globalization;
using System.Net;
using System.Text;
using System.Text.Json;
using EMI.Domain;

namespace EMI.Reporting;

public static partial class ReportWriter
{
    private static void AppendSoftwareScopeGrid(StringBuilder page, IReadOnlyList<Observation> rows, int moduleOrdinal)
    {
        AppendOptionalSoftwareSourceGrid(page, rows, moduleOrdinal);
        AppendAppxArchitectureGrid(page, rows, moduleOrdinal);
        AppendSoftwareRegistryViewGrid(page, rows, moduleOrdinal);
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
            ("registryDeniedAfterEvidenceViewCount", "Access denied after partial evidence"),
            ("registryReadErrorAfterEvidenceViewCount", "Read error after partial evidence"),
            ("registryDeniedBeforeEvidenceViewCount", "Access denied before evidence"),
            ("registryReadErrorBeforeEvidenceViewCount", "Read error before evidence"),
            ("registryNotOpenedViewCount", "Source key not opened")
        })
            page.Append("<tr><th scope=\"row\">").Append(label).Append("</th><td>")
                .Append(Cell(machine, field)).Append("</td><td>").Append(Cell(currentUser, field)).Append("</td></tr>");
        CloseGrid(page);
    }

    private static void AppendSoftwareRegistryViewGrid(StringBuilder page, IReadOnlyList<Observation> rows, int moduleOrdinal)
    {
        const string prefix = "Registry:";
        const string suffix = @"\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall";
        var views = new (string Root, string Label)[]
        {
            ("HKLM (64-bit view)", "Machine (64-bit view)"),
            ("HKLM (32-bit view)", "Machine (32-bit view)"),
            ("HKCU", "Current user")
        };
        var fields = rows.Where(row => row.Entity == row.Source &&
                row.Field is ("registryViewOutcome" or "registrationSampleCoverage" or "sampledRegistrations"))
            .ToLookup(row => (row.Entity, row.Field));
        if (!views.Any(view => fields.Contains((prefix + view.Root + suffix, "registryViewOutcome")))) return;

        Observation? Find(string entity, string field)
        {
            var candidates = fields[(entity, field)].Take(2).ToArray();
            return candidates.Length == 1 ? candidates[0] : null;
        }

        string? ReadText(string entity, string field) =>
            Find(entity, field) is { ValueStatus: "Present" } row ? row.Value switch
            {
                string value => value,
                JsonElement { ValueKind: JsonValueKind.String } j => j.GetString(),
                _ => null
            } : null;

        OpenGrid(page, FormattableString.Invariant($"software-registry-views-{moduleOrdinal}"), "Uninstall registry evidence by view",
            ["Source view", "Enumeration outcome", "Sample coverage", "Registrations sampled"]);
        foreach (var (root, label) in views)
        {
            string entity = prefix + root + suffix;
            string? observedOutcome = ReadText(entity, "registryViewOutcome");
            string? observedCoverage = ReadText(entity, "registrationSampleCoverage");
            (string outcome, string coverage, string? countStatus) = (observedOutcome, observedCoverage) switch
            {
                ("EnumerationCompleted", "Complete") => ("Enumeration completed", "Complete", "Present"),
                ("EnumerationCompleted", "Partial") => ("Enumeration completed", "Partial: some registrations unavailable", "Partial"),
                ("LimitReached", "Truncated") => ("Sample limit reached", "Partial sample", "Partial"),
                ("AccessDenied", "Partial") => ("Access denied after partial evidence", "Partial sample", "Partial"),
                ("ReadError", "Partial") => ("Read error after partial evidence", "Partial sample", "Partial"),
                ("AccessDenied", "NotAccessible") => ("Access denied", "No usable sample", null),
                ("ReadError", "Unresolved") => ("Read error", "No usable sample", null),
                ("SourceKeyNotOpened", "NotCollected") => ("Source key not opened", "No usable sample", null),
                _ => ("Not recorded", "Not recorded", null)
            };
            int? sampled = countStatus is not null &&
                Find(entity, "sampledRegistrations") is { } count && count.ValueStatus == countStatus
                ? count.Value switch
                {
                    int n when n >= 0 => n,
                    JsonElement { ValueKind: JsonValueKind.Number } j when j.TryGetInt32(out int n) && n >= 0 => n,
                    _ => null
                } : null;
            page.Append("<tr><th scope=\"row\">").Append(label).Append("</th><td>")
                .Append(outcome).Append("</td><td>").Append(coverage).Append("</td><td>")
                .Append(sampled?.ToString(CultureInfo.InvariantCulture) ?? "Not recorded").Append("</td></tr>");
        }
        CloseGrid(page);
        page.Append("<p class=\"eyeline\">These are registrations in the recorded source views, not unique installations or a comparison between standard and elevated access.</p>");
    }

    private static void AppendAppxArchitectureGrid(StringBuilder page, IReadOnlyList<Observation> rows, int moduleOrdinal)
    {
        const string entity = "software.currentUserAppx";
        const string source = "Local Get-AppxPackage, current user, Main/Framework/Resource/Bundle/Optional";
        var fields = rows.Where(row => row.Entity == entity && row.Source == source).ToLookup(row => row.Field);
        object? Present(string field)
        {
            var candidates = fields[field].Take(2).ToArray();
            return candidates is [{ ValueStatus: "Present" } row] ? row.Value : null;
        }

        int? Count(string field) => Present(field) switch
        {
            int n when n is >= 0 and <= 8192 => n,
            JsonElement { ValueKind: JsonValueKind.Number } j when j.TryGetInt32(out int n) &&
                n is >= 0 and <= 8192 => n,
            _ => null
        };

        string? sample = Present("packageCoverage") switch
        {
            string value => value,
            JsonElement { ValueKind: JsonValueKind.String } j => j.GetString(),
            _ => null
        };
        if (sample != "Observed" || Count("registeredPackageCount") is not int total) return;
        var slots = new (string Label, string Field)[]
        {
            ("x86", "registeredX86PackageCount"), ("x64", "registeredX64PackageCount"),
            ("ARM", "registeredArmPackageCount"), ("ARM64", "registeredArm64PackageCount"),
            ("Neutral", "registeredNeutralPackageCount"), ("Other architecture", "registeredOtherArchitecturePackageCount")
        };
        var parts = slots.Select(slot => Count(slot.Field)).ToArray();
        if (parts.Any(part => !part.HasValue) || parts.Sum() != total)
        {
            page.Append("<p class=\"eyeline\">AppX / MSIX architecture split not verified for this total.</p>");
            return;
        }

        OpenGrid(page, FormattableString.Invariant($"software-appx-architecture-{moduleOrdinal}"),
            "AppX / MSIX registrations by architecture (current user)", ["Architecture", "Registrations"]);
        for (int i = 0; i < slots.Length; i++)
            page.Append("<tr><th scope=\"row\">").Append(slots[i].Label).Append("</th><td>")
                .Append(parts[i].GetValueOrDefault().ToString(CultureInfo.InvariantCulture)).Append("</td></tr>");
        CloseGrid(page);
        page.Append("<p class=\"eyeline\">This split describes registrations in the current-user sample, not unique apps or all users.</p>");
    }

    private static void AppendOptionalSoftwareSourceGrid(StringBuilder page, IReadOnlyList<Observation> rows, int moduleOrdinal)
    {
        var sources = new (string Entity, string Source, string Label, string CoverageField, string CountField, string Unit)[]
        {
            ("software.currentUserAppx", "Local Get-AppxPackage, current user, Main/Framework/Resource/Bundle/Optional",
                "AppX / MSIX (current user)", "packageCoverage", "registeredPackageCount", "registrations"),
            ("software.optionalFeatures", "Local Win32_OptionalFeature name and install state",
                "Windows optional features", "featureCoverage", "sampledFeatureCount", "sampled feature records"),
            ("software.approvedPortableMarkers", "Attributes-only check of explicitly approved local executable markers",
                "Approved portable markers", "evidenceCoverage", "sampledMarkerCount", "sampled markers")
        };
        var fields = rows.ToLookup(row => (row.Entity, row.Source, row.Field));
        if (!sources.Any(s => fields.Contains((s.Entity, s.Source, s.CoverageField)))) return;

        Observation? Find(string entity, string source, string field)
        {
            var candidates = fields[(entity, source, field)].Take(2).ToArray();
            return candidates.Length == 1 ? candidates[0] : null;
        }

        OpenGrid(page, FormattableString.Invariant($"software-optional-sources-{moduleOrdinal}"), "Optional software source coverage",
            ["Source", "Coverage", "Count", "Count describes"]);
        foreach (var (entity, source, label, coverageField, countField, unit) in sources)
        {
            string? observedCoverage = Find(entity, source, coverageField) is { ValueStatus: "Present" } state
                ? state.Value switch
                {
                    string value => value,
                    JsonElement { ValueKind: JsonValueKind.String } j => j.GetString(),
                    _ => null
                } : null;
            (string coverage, string? expectedCountStatus) = observedCoverage switch
            {
                "Observed" or "CompleteSourceSample" => ("Observed", "Present"),
                "LimitExceeded" when entity == "software.optionalFeatures" => ("Partial: sample limit reached", "Partial"),
                "LimitExceeded" => ("Sample limit reached", null),
                "InterruptedAccessDenied" => ("Partial: access denied", "Partial"),
                "InterruptedUnavailable" => ("Partial: source unavailable", "Partial"),
                "InterruptedUnsupported" => ("Partial: unsupported source", "Partial"),
                "Partial" when entity == "software.approvedPortableMarkers" => ("Partial: some markers not verified", "Present"),
                "AccessDenied" => ("Access denied", null),
                "Unsupported" => ("Not supported", null),
                "Unavailable" => ("Source unavailable", null),
                "TimedOut" => ("Timed out", null),
                "QueryInterrupted" => ("Provider interrupted before a result", null),
                "OutsideApprovalWindow" or "OutsideCaptureWindow" => ("Outside approval window", null),
                "Ambiguous" or "InvalidEvidence" => ("Invalid or conflicting evidence", null),
                _ => ("Not recorded", null)
            };
            int? count = expectedCountStatus is not null &&
                Find(entity, source, countField) is { } sample && sample.ValueStatus == expectedCountStatus
                ? sample.Value switch
                {
                    int n when n >= 0 => n,
                    JsonElement { ValueKind: JsonValueKind.Number } j when j.TryGetInt32(out int n) && n >= 0 => n,
                    _ => null
                } : null;
            page.Append("<tr><th scope=\"row\">").Append(WebUtility.HtmlEncode(label)).Append("</th><td>")
                .Append(WebUtility.HtmlEncode(coverage)).Append("</td><td>").Append(count?.ToString(CultureInfo.InvariantCulture) ?? "Not recorded")
                .Append("</td><td>").Append(WebUtility.HtmlEncode(unit)).Append("</td></tr>");
        }
        CloseGrid(page);
        page.Append("<p class=\"eyeline\">These counts describe different sources and must not be added together. Markers do not prove installation.</p>");
    }
}
