using System.IO.Compression;
using System.Xml.Linq;
using EMI.Domain;
using EMI.Reporting;

internal static class ModuleCoverageWorkbookTests
{
    internal static void Run(Action<bool, string> check)
    {
        static CollectorRun Run(string id, RunStatus status) => new(Guid.Empty,
            new(id, "PRIVATE_COLLECTOR"), DateTimeOffset.UnixEpoch, DateTimeOffset.UnixEpoch, 0,
            new(status, "PRIVATE_COVERAGE", [new("PRIVATE_ENTITY", "PRIVATE_FIELD", "=PRIVATE_FORMULA",
                "PRIVATE_SOURCE", DateTimeOffset.UnixEpoch, Classification: DataClassification.Restricted)]));
        static ScanReport Report(params CollectorRun[] runs) => new("0.1.0", "PRIVATE_TOOL", Guid.Empty, "PRIVATE_MACHINE",
            "PRIVATE_PROFILE", DateTimeOffset.UnixEpoch, DateTimeOffset.UnixEpoch, RunStatus.Partial, runs);

        const string sheet = "http://schemas.openxmlformats.org/spreadsheetml/2006/main";
        const string rel = "http://schemas.openxmlformats.org/package/2006/relationships";
        const string docRel = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";
        const string types = "http://schemas.openxmlformats.org/package/2006/content-types";
        XNamespace s = sheet, p = rel, r = docRel, ct = types;
        var success = Run("01", RunStatus.Success);
        var unsupported = Run("40", RunStatus.NotSupported);
        var denied = Run("02", RunStatus.AccessDenied);
        byte[] bytes = ModuleCoverageWorkbook.TryRender(Report(unsupported, denied, success), DataClassification.Restricted)!;
        using var zip = Open(bytes);
        var names = zip.Entries.Select(entry => entry.FullName).ToArray();
        check(names.SequenceEqual(["[Content_Types].xml", "_rels/.rels", "xl/workbook.xml",
            "xl/_rels/workbook.xml.rels", "xl/worksheets/sheet1.xml", "xl/worksheets/sheet2.xml"]),
            "Workbook has only the required internal OOXML package parts");

        var manifest = Part(zip, "[Content_Types].xml");
        check(manifest.Root?.Name == ct + "Types" &&
            manifest.Descendants(ct + "Override").Select(element => (string?)element.Attribute("PartName"))
                .SequenceEqual(["/xl/workbook.xml", "/xl/worksheets/sheet1.xml", "/xl/worksheets/sheet2.xml"]),
            "Workbook and worksheet parts have declared content types");
        var rootLinks = Part(zip, "_rels/.rels").Descendants(p + "Relationship");
        var sheetLinks = Part(zip, "xl/_rels/workbook.xml.rels").Descendants(p + "Relationship").ToArray();
        var sheets = Part(zip, "xl/workbook.xml").Descendants(s + "sheet").ToArray();
        check(rootLinks.Select(element => (string?)element.Attribute("Target")).SequenceEqual(["xl/workbook.xml"]) &&
            sheetLinks.Select(element => (string?)element.Attribute("Target"))
                .SequenceEqual(["worksheets/sheet1.xml", "worksheets/sheet2.xml"]) &&
            sheets.Select(element => (string?)element.Attribute("name")).SequenceEqual(["Overview", "Modules"]) &&
            sheets.Select(element => (string?)element.Attribute(r + "id"))
                .SequenceEqual(sheetLinks.Select(element => (string?)element.Attribute("Id"))) &&
            rootLinks.Concat(sheetLinks).All(link => link.Attribute("TargetMode") is null),
            "Workbook relationships point only to its two internal named sheets");

        var overview = Part(zip, "xl/worksheets/sheet1.xml");
        var overviewCells = Cells(overview, s);
        check((string?)overviewCells["B1"].Attribute("t") == "inlineStr" && overviewCells["B1"].Value == "Restricted",
            "Overview preserves the explicit allowlisted classification");
        check(Enumerable.Range(2, 8).All(index => overviewCells[$"B{index}"].Attribute("t")?.Value == "n" &&
                overviewCells[$"B{index}"].Element(s + "v") is not null) &&
            overviewCells["B2"].Value == "3" && overviewCells["B3"].Value == "1" &&
            overviewCells["B6"].Value == "1" && overviewCells["B7"].Value == "1",
            "Overview exposes actual numeric total and per-status counts");

        var modules = Part(zip, "xl/worksheets/sheet2.xml");
        var moduleCells = Cells(modules, s);
        check(moduleCells.Values.All(element => element.Attribute("t")?.Value == "inlineStr") &&
            moduleCells["A2"].Value == "01" && moduleCells["A3"].Value == "02" && moduleCells["A4"].Value == "40" &&
            moduleCells["B3"].Value == "AccessDenied", "Module evidence is ordinal with padded IDs as text");
        check(modules.Descendants(s + "pane").Single().Attribute("state")?.Value == "frozen" &&
            modules.Descendants(s + "autoFilter").Single().Attribute("ref")?.Value == "A1:B4",
            "Module header is frozen and all populated rows are filterable");
        check(names.Select(name => Part(zip, name)).All(part =>
            !part.ToString().Contains("PRIVATE_", StringComparison.Ordinal) &&
            !part.Descendants(s + "f").Any() && !part.Descendants(s + "externalLink").Any()),
            "Workbook writes no payload values, formulas, or external links");
        check(bytes.SequenceEqual(ModuleCoverageWorkbook.TryRender(Report(success, unsupported, denied),
            DataClassification.Restricted)!), "Workbook produces the same bytes independent of input row order");

        using var emptyZip = Open(ModuleCoverageWorkbook.TryRender(Report(), DataClassification.Internal)!);
        var emptyOverview = Cells(Part(emptyZip, "xl/worksheets/sheet1.xml"), s);
        var emptyModules = Part(emptyZip, "xl/worksheets/sheet2.xml");
        check(emptyOverview["B1"].Value == "Internal" && emptyOverview["B2"].Value == "0" &&
            emptyModules.Descendants(s + "row").Count() == 1 && !emptyModules.Descendants(s + "autoFilter").Any(),
            "Empty reports do not infer module evidence or add a filter range with no data");
        check(ModuleCoverageWorkbook.TryRender(Report(success, success), DataClassification.Internal) is null &&
            ModuleCoverageWorkbook.TryRender(Report(Run("41", RunStatus.Success)), DataClassification.Internal) is null &&
            ModuleCoverageWorkbook.TryRender(Report(Run("=1", RunStatus.Success)), DataClassification.Internal) is null &&
            ModuleCoverageWorkbook.TryRender(Report(Run("01", (RunStatus)99)), DataClassification.Internal) is null &&
            ModuleCoverageWorkbook.TryRender(Report(success), "=PRIVATE_FORMULA") is null &&
            ModuleCoverageWorkbook.TryRender(Report(Enumerable.Repeat(success, 41).ToArray()),
                DataClassification.Internal) is null, "Malformed input never produces a workbook");
    }

    private static ZipArchive Open(byte[] bytes) => new(new MemoryStream(bytes), ZipArchiveMode.Read);

    private static XDocument Part(ZipArchive zip, string name)
    {
        using var stream = zip.GetEntry(name)!.Open();
        return XDocument.Load(stream);
    }

    private static Dictionary<string, XElement> Cells(XDocument document, XNamespace sheet) =>
        document.Descendants(sheet + "c").ToDictionary(cell => cell.Attribute("r")!.Value);
}
