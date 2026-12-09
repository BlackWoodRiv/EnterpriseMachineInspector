using System.IO.Compression;
using System.Text;
using System.Text.Json;
using System.Xml.Linq;
using EMI.Abstractions;
using EMI.Application;
using EMI.Application.Analysis;
using EMI.Domain;
using EMI.Reporting;

internal static class DiagnosticPayloadBoundaryTests
{
    internal static async Task RunAsync(Action<bool, string> check)
    {
        const string w3cCanary = "EMI_SYNTH_W3C_40F8";
        const string jsonCanary = "EMI_SYNTH_JSON_561B";
        const string invalidCanary = "EMI_SYNTH_BAD_JSON_3D56";
        const string scopeCanary = "EMI_SYNTH_RESOURCE_D9C1";
        const string failureCanary = "EMI_SYNTH_FAILURE_3EB2";
        string[] canaries = [w3cCanary, jsonCanary, invalidCanary, scopeCanary, failureCanary];
        bool HasNoCanary(string text) => canaries.All(value => !text.Contains(value, StringComparison.Ordinal));

        var now = DateTimeOffset.UnixEpoch;
        var scope = new OperationScope(Guid.NewGuid(), "16", ScopedOperation.FileContent, scopeCanary);
        var budget = new OperationBudget(OperationBudgetUnit.Bytes, 512);
        var request = new OperationRequest(scope, budget);
        var approval = new OperationApproval(Guid.NewGuid(), scope, budget, now, now.AddMinutes(1));
        var decisions = new[]
        {
            OperationConsentEvaluator.EvaluateForAudit(request, null, now),
            OperationConsentEvaluator.EvaluateForAudit(request, approval, now),
            OperationConsentEvaluator.EvaluateForAudit(request with { Scope = scope with { ResourceId = scopeCanary + "-other" } }, approval, now)
        };
        check(decisions.Select(decision => decision.Decision).SequenceEqual(
                [OperationConsentResult.RequiresConsent, OperationConsentResult.Approved, OperationConsentResult.ScopeMismatch]) &&
            decisions[1].ConsentId == approval.ConsentId && decisions[2].ConsentId is null,
            "Synthetic diagnostic authorization retains distinct missing, approved and wrong-source decisions");

        // Exercise the current audit DTO, not a production log destination.
        string audit = string.Join('\n', decisions.Select(decision => JsonSerializer.Serialize(decision, ReportWriter.Json)
            .ReplaceLineEndings(string.Empty)));
        check(HasNoCanary(audit) && audit.Split('\n').Length == 3 && audit.Contains("\"Approved\"", StringComparison.Ordinal),
            "Serialized diagnostic audit metadata cannot expose scope values or payloads");

        var input = new LogSegmentInput[]
        {
            new(LogSegmentFormat.W3c, Encoding.UTF8.GetBytes($"#Fields: status value\n200 {w3cCanary}\n")),
            new(LogSegmentFormat.JsonLines, Encoding.UTF8.GetBytes(
                $"{{\"fixturePayload\":\"{jsonCanary}\"}}\n{{\"fixturePayload\":\"{invalidCanary}\"\n"))
        };
        var segmentBudget = new LogSegmentBudget((int)budget.Limit, 8);
        var logs = new DiagnosticFixture(new("16", "Application logs"), () =>
            DiagnosticExclusionReportEvidence.Project(input, segmentBudget, decisions, now));
        using var transit = new StringWriter();
        DiagnosticExclusionReportEvidence.WriteDiagnosticLine(transit, input, segmentBudget, decisions);
        string diagnosticLine = transit.ToString();
        using var line = JsonDocument.Parse(diagnosticLine);
        string[] auditIds = decisions.Where(item => item.ConsentId.HasValue)
            .Select(item => item.ConsentId!.Value.ToString()).ToArray();
        check(HasNoCanary(diagnosticLine) && auditIds.All(id => !diagnosticLine.Contains(id, StringComparison.Ordinal)) &&
            diagnosticLine.TrimEnd().Split('\n').Length == 1 &&
            line.RootElement.GetProperty("classification").GetString() == DataClassification.Restricted &&
            line.RootElement.GetProperty("validRecords").GetInt32() == 2 &&
            line.RootElement.GetProperty("malformedLines").GetInt32() == 1 &&
            line.RootElement.GetProperty("approvedDecisions").GetInt32() == 1,
            "The actual diagnostic line sink writes restricted counts without payload or correlation IDs");
        using var limitedWriter = new StringWriter();
        DiagnosticExclusionReportEvidence.WriteDiagnosticLine(limitedWriter, input, new(1, 1),
            [decisions[0] with { Decision = (OperationConsentResult)99 }]);
        using var limitedLine = JsonDocument.Parse(limitedWriter.ToString());
        check(HasNoCanary(limitedWriter.ToString()) &&
            limitedLine.RootElement.GetProperty("segmentLimit").GetString() == "Bytes" &&
            limitedLine.RootElement.GetProperty("auditCoverage").GetString() == "InvalidOrOverBudget" &&
            limitedLine.RootElement.GetProperty("consentDecisions").ValueKind == JsonValueKind.Null,
            "An unusable source is visible without raw exception text or fabricated consent counts");
        var denied = new DiagnosticFixture(new("18", "Windows event logs"),
            () => throw new UnauthorizedAccessException(failureCanary));
        var scanner = new Scanner(new CollectorRegistry([logs, denied]), TimeProvider.System);
        var report = await scanner.ScanAsync("fixture", "custom", [logs.Descriptor, denied.Descriptor], default);

        var directory = Directory.CreateTempSubdirectory("emi-diagnostic-boundary-");
        try
        {
            ReportWriter.Write(report, directory);
            check(directory.EnumerateFiles().All(file => HasNoCanary(File.ReadAllText(file.FullName))),
                "Generated JSON, HTML, manifest and checksums omit every synthetic diagnostic canary");

            var loaded = ReportValidator.LoadSnapshot(directory);
            var recovered = loaded.Report;
            check(loaded.Validation.Valid && recovered is not null,
                "Synthetic diagnostics report validates through the regular snapshot reader");
            check(recovered?.Runs[0].Result.Observations.Single(item => item.Field == "validRecords").Value is
                    JsonElement valid && valid.GetInt32() == 2 &&
                recovered.Runs[0].Result.Observations.Single(item => item.Field == "malformedLines").Value is
                    JsonElement malformed && malformed.GetInt32() == 1 &&
                recovered.Runs[1].Result is { Status: RunStatus.AccessDenied, ErrorCode: "AccessDenied" },
                "JSON retains legitimate counts and the safe denial code");
            string html = File.ReadAllText(Path.Combine(directory.FullName, "index.html"));
            check(new[] { "validRecords", "malformedLines", "Restricted aggregate diagnostics only", "AccessDenied" }
                    .All(label => html.Contains(label, StringComparison.Ordinal)),
                "HTML retains the diagnostic evidence labels and the distinct denied state");

            byte[] workbook = ModuleCoverageWorkbook.TryRender(recovered!, loaded.Classification!)!;
            using var zip = new ZipArchive(new MemoryStream(workbook), ZipArchiveMode.Read);
            var parts = zip.Entries.ToDictionary(entry => entry.FullName, entry =>
            {
                using var stream = entry.Open();
                return XDocument.Load(stream);
            });
            check(loaded.Classification == DataClassification.Restricted &&
                parts.Values.All(part => HasNoCanary(part.ToString()) && auditIds.All(id =>
                    !part.ToString().Contains(id, StringComparison.Ordinal))),
                "Every decompressed workbook part omits synthetic diagnostic values");
            XNamespace sheet = "http://schemas.openxmlformats.org/spreadsheetml/2006/main";
            var moduleRows = parts["xl/worksheets/sheet2.xml"].Descendants(sheet + "row").Skip(1)
                .Select(row => row.Elements(sheet + "c").Select(cell => cell.Value).ToArray()).ToArray();
            check(moduleRows.Length == 2 && moduleRows[0].SequenceEqual(["16", "Partial"]) &&
                moduleRows[1].SequenceEqual(["18", "AccessDenied"]),
                "Workbook preserves module coverage, not raw diagnostic observations");
        }
        finally
        {
            directory.Delete(recursive: true);
        }
    }

    private sealed class DiagnosticFixture(CollectorDescriptor descriptor, Func<Collection> collect) : ICollector
    {
        public CollectorDescriptor Descriptor => descriptor;
        public Task<Collection> CollectAsync(CancellationToken cancellationToken) => Task.FromResult(collect());
    }
}
