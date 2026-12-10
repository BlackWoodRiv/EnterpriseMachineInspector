using EMI.Abstractions;
using EMI.Application;
using EMI.Application.Analysis;
using System.IO.Compression;
using System.Text.Json;
using System.Xml.Linq;
using EMI.Domain;
using EMI.Reporting;

internal static class ModuleCoverageFormatParityTests
{
    internal static void Run(Action<bool, string> check)
    {
        const string privateMarker = "COV_PARITY_PRIVATE";
        const string classification = DataClassification.Restricted;
        var at = DateTimeOffset.UnixEpoch;

        CollectorRun Run(string id, RunStatus status) => new(Guid.Empty,
            new(id, privateMarker + "_COLLECTOR"), at, at, 0,
            new(status, privateMarker + "_COVERAGE",
                [new(privateMarker, privateMarker, "=" + privateMarker, privateMarker, at, Classification: classification)]));
        ScanReport Report(params CollectorRun[] runs) =>
            new("0.1.0", "test", Guid.Empty, privateMarker + "_MACHINE", privateMarker + "_PROFILE",
                at, at, RunStatus.Partial, runs);

        var expected = new (string Id, string Status)[]
        {
            ("01", "Success"), ("03", "Partial"), ("06", "Skipped"), ("09", "NotSupported"),
            ("12", "AccessDenied"), ("22", "Failed"), ("40", "Cancelled")
        };
        var fixture = Report(expected.Reverse().Select(row => Run(row.Id, Enum.Parse<RunStatus>(row.Status))).ToArray());
        var csv = ModuleCoverageCsv.TryRender(fixture)!;
        var text = ModuleCoverageText.TryRender(fixture)!;
        var ndjson = ModuleCoverageJsonLines.TryRender(fixture)!;
        byte[] workbook = ModuleCoverageWorkbook.TryRender(fixture, classification)!;

        var csvLines = Lines(csv);
        var textLines = Lines(text);
        check(csvLines[0] == "module_id,status" &&
            csvLines.Skip(1).Select(line => Pair(line.Split(','))).SequenceEqual(expected),
            "CSV has the exact sparse ordinal module/status projection and fixed header");
        check(textLines.Take(2).SequenceEqual(["Module  Status", "------  ------"]) &&
            textLines.Skip(2).Select(line => Pair(line.Split(' ', StringSplitOptions.RemoveEmptyEntries)))
                .SequenceEqual(expected), "Text has the same padded IDs and status values with its own header");

        var jsonRows = new List<(string, string)>();
        bool jsonShape = true;
        foreach (var line in Lines(ndjson))
        {
            using var json = JsonDocument.Parse(line);
            jsonShape &= json.RootElement.EnumerateObject().Select(property => property.Name)
                .SequenceEqual(["moduleId", "status"]);
            jsonRows.Add((json.RootElement.GetProperty("moduleId").GetString()!,
                json.RootElement.GetProperty("status").GetString()!));
        }
        check(jsonShape && jsonRows.SequenceEqual(expected),
            "NDJSON independently preserves exact projected fields and their row order");

        using var archive = Open(workbook);
        XNamespace sheet = "http://schemas.openxmlformats.org/spreadsheetml/2006/main";
        var parts = archive.Entries.Select(Load).ToArray();
        var overview = Load(archive.GetEntry("xl/worksheets/sheet1.xml")!);
        var modules = Load(archive.GetEntry("xl/worksheets/sheet2.xml")!);
        var moduleRows = modules.Descendants(sheet + "row").Select(row => Pair(row.Elements(sheet + "c")
            .Select(cell => cell.Value).ToArray())).ToArray();
        check(moduleRows[0] == ("Module", "Status") && moduleRows.Skip(1).SequenceEqual(expected) &&
            modules.Descendants(sheet + "c").All(cell => cell.Attribute("t")?.Value == "inlineStr"),
            "XLSX preserves exact IDs and statuses as inline text after its header");
        var overviewCells = overview.Descendants(sheet + "c").ToDictionary(cell => cell.Attribute("r")!.Value);
        check(overviewCells["A1"].Value == "Classification" && overviewCells["B1"].Value == classification &&
            overviewCells["B2"].Attribute("t")?.Value == "n" && overviewCells["B2"].Value == expected.Length.ToString() &&
            Enumerable.Range(3, expected.Length).All(index => overviewCells[$"B{index}"].Value == "1"),
            "XLSX preserves explicit classification and counts each projected status numerically");
        check(new[] { csv, text, ndjson }.All(content => !content.Contains(classification, StringComparison.Ordinal) &&
                !content.Contains(privateMarker, StringComparison.Ordinal)) &&
            parts.All(part => !part.ToString().Contains(privateMarker, StringComparison.Ordinal) &&
                !part.Descendants(sheet + "f").Any()),
            "Restricted evidence is aggregate-only, with classification metadata only where supported and no formula or payload leakage");

        var empty = Report();
        using var emptyArchive = Open(ModuleCoverageWorkbook.TryRender(empty, classification)!);
        check(ModuleCoverageCsv.TryRender(empty) == "module_id,status\n" &&
            ModuleCoverageText.TryRender(empty) == "Module  Status\n------  ------\n" &&
            ModuleCoverageJsonLines.TryRender(empty) == string.Empty &&
            Load(emptyArchive.GetEntry("xl/worksheets/sheet2.xml")!).Descendants(sheet + "row").Count() == 1,
            "An empty report does not imply any module across formats");
        bool AllReject(ScanReport report) => ModuleCoverageCsv.TryRender(report) is null &&
            ModuleCoverageText.TryRender(report) is null && ModuleCoverageJsonLines.TryRender(report) is null &&
            ModuleCoverageWorkbook.TryRender(report, classification) is null;
        check(AllReject(Report(fixture.Runs[0], fixture.Runs[0])) && AllReject(Report(Run("41", RunStatus.Success))) &&
            AllReject(Report(Run("=1", RunStatus.Success))) && AllReject(Report(Run("01", (RunStatus)99))) &&
            AllReject(Report(Enumerable.Repeat(fixture.Runs[0], 41).ToArray())),
            "Duplicate or out-of-range IDs, formula-like IDs, unknown statuses and oversized sets fail across formats");
    }

    internal static async Task RunScopedAsync(Action<bool, string> check)
    {
        const string privateError = "SYNTHETIC_PROVIDER_ERROR_NOT_EXPORTABLE";
        const string machineLabel = "SYNTHETIC_SCOPED_MACHINE";
        const string profileLabel = "SYNTHETIC_SCOPED_PROFILE";
        var at = new DateTimeOffset(2026, 12, 10, 0, 0, 0, TimeSpan.Zero);
        var clock = new FixedTime(at);
        var scope = Guid.NewGuid();
        var snapshot = Guid.NewGuid();
        var pair = new ApprovedDisplayPair(Guid.NewGuid(), Guid.NewGuid());
        var marker = Guid.NewGuid();
        var hardware = new ScopedHardwareEvidenceCollector(new(scope, snapshot, at.AddMinutes(-1),
            at.AddMinutes(1), [pair], [], []), (_, _) => ValueTask.FromResult(new SuppliedHardwareScanInputs(
                [new(scope, snapshot, pair.Adapter, at, SuppliedGraphicsCoverage.Observed, 0)],
                [new(scope, snapshot, pair, at, SuppliedGraphicsCoverage.Observed, 1920, 1080, 60000)])), clock);
        var storage = new FailingStorage(privateError);
        var windowsUpdate = new ScopedInstalledUpdateCollector(scope, at.AddMinutes(1), (_, _) =>
            ValueTask.FromResult(new SuppliedInstalledUpdateInputs(
                new(scope, UpdateEvidenceCoverage.ObservedComplete, [1234567u]),
                new(scope, UpdateEvidenceCoverage.ObservedComplete,
                    [new(marker, 1234568u, UpdateHistoryOperation.Install, UpdateHistoryOutcome.Succeeded)]))), clock);
        var scanner = new Scanner(new CollectorRegistry([hardware, storage, windowsUpdate]), clock);
        var scan = await scanner.ScanAsync(machineLabel, profileLabel,
            [hardware.Descriptor, storage.Descriptor, windowsUpdate.Descriptor], default);
        check(scan.Status == RunStatus.Partial &&
            scan.Runs.Select(run => run.Result.Status).SequenceEqual([RunStatus.Partial, RunStatus.Failed, RunStatus.Success]) &&
            scan.Runs[1].Result is { ErrorCode: "CollectorFailure", Observations.Count: 0 },
            "A failed provider cannot suppress independent supplied modules or export exception text.");

        var folder = Directory.CreateTempSubdirectory("emi-supplied-module-format-parity-");
        try
        {
            ReportWriter.Write(scan, folder);
            var bundle = ReportValidator.LoadSnapshot(folder);
            string html = File.ReadAllText(Path.Combine(folder.FullName, "index.html"));
            string summaryPath = Path.Combine(folder.FullName, "summary.json");
            string json = File.ReadAllText(summaryPath);
            var privateMarkers = new[] {privateError, scope.ToString(), snapshot.ToString(),
                pair.Adapter.ToString(), pair.Display.ToString(), marker.ToString()};
            check(bundle is { Validation.Valid: true, Classification: DataClassification.Restricted, Report: not null } &&
                html.Contains("dedicatedMemoryBytes", StringComparison.Ordinal) &&
                html.Contains("presentInInstalledInventory", StringComparison.Ordinal) &&
                json.Contains("windowsUpdate.kb:1234567", StringComparison.Ordinal) &&
                privateMarkers.All(token => !html.Contains(token, StringComparison.OrdinalIgnoreCase) &&
                    !json.Contains(token, StringComparison.OrdinalIgnoreCase)),
                "The validated rich bundle has expected scoped evidence but no opaque source identities or exception string.");

            var restored = bundle.Report!;
            byte[] workbook = ModuleCoverageWorkbook.TryRender(restored, bundle.Classification!)!;
            using var archive = Open(workbook);
            XNamespace sheet = "http://schemas.openxmlformats.org/spreadsheetml/2006/main";
            var moduleRows = Load(archive.GetEntry("xl/worksheets/sheet2.xml")!).Descendants(sheet + "row")
                .Select(row => Pair(row.Elements(sheet + "c").Select(cell => cell.Value).ToArray())).ToArray();
            check(moduleRows.SequenceEqual([("Module", "Status"), ("03", "Partial"), ("04", "Failed"), ("23", "Success")]) &&
                ModuleCoverageCsv.TryRender(restored) == "module_id,status\n03,Partial\n04,Failed\n23,Success\n",
                "Workbook and CSV preserve exact statuses from the verified mixed scan rather than implying full coverage.");
            string[] forbidden = [.. privateMarkers, machineLabel, profileLabel, "1234567", "1234568", "dedicatedMemoryBytes"];
            check(archive.GetEntry("xl/worksheets/sheet3.xml") is null &&
                archive.Entries.Select(Load).All(part => !part.Descendants(sheet + "f").Any() &&
                    forbidden.All(token => !part.ToString().Contains(token, StringComparison.OrdinalIgnoreCase))),
                "Default Excel coverage never republishes detailed scoped readings or formula content.");

            File.AppendAllText(summaryPath, " ");
            var tampered = ReportValidator.LoadSnapshot(folder);
            check(!tampered.Validation.Valid && tampered.Report is null,
                "Modified summary cannot be loaded as verified input for the aggregate exports.");
        }
        finally { folder.Delete(recursive: true); }
    }

    private sealed class FixedTime(DateTimeOffset now) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => now;
    }

    private sealed class FailingStorage(string error) : ICollector
    {
        public CollectorDescriptor Descriptor { get; } = new("04", "Storage");
        public Task<Collection> CollectAsync(CancellationToken cancellationToken) =>
            throw new InvalidOperationException(error);
    }

    private static string[] Lines(string output) => output.Split('\n', StringSplitOptions.RemoveEmptyEntries);
    private static (string, string) Pair(string[] cells) => cells is [var first, var second]
        ? (first, second) : throw new InvalidOperationException("Coverage row does not contain two columns.");

    private static ZipArchive Open(byte[] bytes) => new(new MemoryStream(bytes), ZipArchiveMode.Read);

    private static XDocument Load(ZipArchiveEntry entry)
    {
        using var stream = entry.Open();
        return XDocument.Load(stream);
    }
}
