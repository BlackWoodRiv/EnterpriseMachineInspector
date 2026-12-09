using System.IO.Compression;
using System.Xml.Linq;
using EMI.Domain;
using EMI.Reporting;

internal static class WorkbookHardwareSheetTests
{
    internal static void Run(Action<bool, string> check)
    {
        var time = DateTimeOffset.UnixEpoch;
        var installed = new Observation("memory", "installedPhysical", ulong.MaxValue,
            "GetPhysicallyInstalledSystemMemory", time, "bytes");
        var usable = new Observation("memory", "usablePhysical", 999_999_999_999_999UL,
            "GlobalMemoryStatusEx", time, "bytes");
        var available = usable with { Field = "availablePhysical", Value = 0UL };
        var unrelated = usable with { Entity = "PRIVATE_ENTITY", Field = "PRIVATE_FIELD", Value = "=PRIVATE_FORMULA",
            Source = "PRIVATE_SOURCE" };

        CollectorRun Run(string id, params Observation[] observations) =>
            new(Guid.Empty, new(id, "PRIVATE_COLLECTOR"), time, time, 0,
                new(RunStatus.Partial, "PRIVATE_COVERAGE", observations));

        ScanReport Report(params CollectorRun[] runs) =>
            new("0.1.0", "PRIVATE_TOOL", Guid.Empty, "PRIVATE_MACHINE", "PRIVATE_PROFILE",
                time, time, RunStatus.Partial, runs);

        const string sheet = "http://schemas.openxmlformats.org/spreadsheetml/2006/main";
        const string relations = "http://schemas.openxmlformats.org/package/2006/relationships";
        const string docRel = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";
        const string types = "http://schemas.openxmlformats.org/package/2006/content-types";
        XNamespace s = sheet, p = relations, r = docRel, ct = types;

        var report = Report(Run("03", usable, unrelated, installed, available), Run("04", usable));
        byte[] standard = ModuleCoverageWorkbook.TryRender(report, DataClassification.Restricted)!;
        using var aggregate = Open(standard);
        check(aggregate.GetEntry("xl/worksheets/sheet3.xml") is null &&
            standard.SequenceEqual(ModuleCoverageWorkbook.TryRender(report, DataClassification.Restricted,
                includeHardware: false)!), "Workbook Hardware: opt-out and existing aggregate API remain identical");

        byte[] bytes = ModuleCoverageWorkbook.TryRender(report, DataClassification.Restricted, includeHardware: true)!;
        using var zip = Open(bytes);
        var sheets = Part(zip, "xl/workbook.xml").Descendants(s + "sheet").ToArray();
        check(sheets.Select(element => element.Attribute("name")?.Value).SequenceEqual(["Overview", "Modules", "Hardware"]) &&
            sheets[2].Attribute(r + "id")?.Value == "rId3" &&
            Part(zip, "xl/_rels/workbook.xml.rels").Descendants(p + "Relationship").Last() is { } relationship &&
            relationship.Attribute("Id")?.Value == "rId3" &&
            relationship.Attribute("Target")?.Value == "worksheets/sheet3.xml" &&
            relationship.Attribute("TargetMode") is null &&
            Part(zip, "[Content_Types].xml").Descendants(ct + "Override").Last().Attribute("PartName")?.Value ==
                "/xl/worksheets/sheet3.xml", "Workbook Hardware: third worksheet is internally wired and typed");
        check(XNode.DeepEquals(Part(aggregate, "xl/worksheets/sheet1.xml"), Part(zip, "xl/worksheets/sheet1.xml")) &&
            XNode.DeepEquals(Part(aggregate, "xl/worksheets/sheet2.xml"), Part(zip, "xl/worksheets/sheet2.xml")),
            "Workbook Hardware: adding detail does not change aggregate worksheets or classification");

        var hardware = Part(zip, "xl/worksheets/sheet3.xml");
        var cells = hardware.Descendants(s + "c").ToDictionary(cell => cell.Attribute("r")!.Value);
        check(cells.Count == 8 && cells["A1"].Value == "Measurement" && cells["B1"].Value == "Bytes" &&
            cells["A2"].Value == "Installed physical memory" && cells["A3"].Value == "OS-usable physical memory" &&
            cells["A4"].Value == "Available physical memory", "Workbook Hardware: only fixed labels and expected rows");
        check(cells["B2"].Attribute("t")?.Value == "inlineStr" && cells["B2"].Value == "18446744073709551615" &&
            cells["B2"].Element(s + "v") is null && cells["B3"].Attribute("t")?.Value == "n" &&
            cells["B3"].Element(s + "v")?.Value == "999999999999999" &&
            cells["B4"].Attribute("t")?.Value == "n" && cells["B4"].Element(s + "v")?.Value == "0",
            "Workbook Hardware: integers over 15 digits remain exact text and smaller counts stay numeric");
        check(zip.Entries.Select(entry => Part(zip, entry.FullName)).All(part =>
            !part.ToString().Contains("PRIVATE_", StringComparison.Ordinal) &&
            !part.Descendants(s + "f").Any() && !part.Descendants(s + "externalLink").Any()),
            "Workbook Hardware: no raw identifiers, text, formulas or external links");
        check(bytes.SequenceEqual(ModuleCoverageWorkbook.TryRender(Report(
            Run("04", usable), Run("03", available, installed, unrelated, usable)),
            DataClassification.Restricted, includeHardware: true)!),
            "Workbook Hardware: stable bytes independent of input ordering");

        check(ModuleCoverageWorkbook.TryRender(Report(Run("04", usable)), DataClassification.Internal,
                includeHardware: true) is null &&
            ModuleCoverageWorkbook.TryRender(Report(Run("03", usable, usable)), DataClassification.Internal,
                includeHardware: true) is null &&
            ModuleCoverageWorkbook.TryRender(Report(Run("03", unrelated)), DataClassification.Internal,
                includeHardware: true) is null, "Workbook Hardware: explicit request without eligible evidence fails closed");
    }

    private static ZipArchive Open(byte[] bytes) => new(new MemoryStream(bytes), ZipArchiveMode.Read);

    private static XDocument Part(ZipArchive zip, string name)
    {
        using var stream = zip.GetEntry(name)!.Open();
        return XDocument.Load(stream);
    }
}
