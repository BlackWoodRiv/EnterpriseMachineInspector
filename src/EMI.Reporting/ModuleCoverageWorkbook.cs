using System.Globalization;
using System.IO.Compression;
using System.Text;
using System.Xml;
using EMI.Domain;

namespace EMI.Reporting;

public static class ModuleCoverageWorkbook
{
    private const int MaximumModules = 40;
    private const ulong MaximumExactExcelInteger = 999_999_999_999_999UL;
    private const string SheetNamespace = "http://schemas.openxmlformats.org/spreadsheetml/2006/main";
    private const string DocumentRelationships = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";
    private const string PackageRelationships = "http://schemas.openxmlformats.org/package/2006/relationships";
    private const string ContentTypes = "http://schemas.openxmlformats.org/package/2006/content-types";
    private const string SpreadsheetContentPrefix = "application/vnd.openxmlformats-officedocument.spreadsheetml.";

    /// <summary>
    /// Creates an aggregate-only XLSX package with a caller-provided, already-established classification.
    /// No report identity, profile, observation, path, or collector name is written.
    /// Returns null for invalid classification, duplicate runs, or malformed module/status evidence.
    /// </summary>
    public static byte[]? TryRender(ScanReport report, string classification) =>
        TryRender(report, classification, includeHardware: false);

    /// <summary>
    /// Optionally adds a Hardware sheet for explicitly eligible memory measurements. The caller
    /// must establish classification and authorization before selecting this detail. Returns null
    /// rather than silently exporting a different sheet set if no eligible hardware is available.
    /// </summary>
    public static byte[]? TryRender(ScanReport report, string classification, bool includeHardware)
    {
        ArgumentNullException.ThrowIfNull(report);
        if (classification is not (DataClassification.Internal or DataClassification.Restricted) ||
            report.Runs is not { Count: <= MaximumModules } runs)
            return null;

        var rows = new SortedDictionary<string, RunStatus>(StringComparer.Ordinal);
        foreach (var run in runs)
        {
            if (rows.Count >= MaximumModules || run?.Collector?.Id is not { Length: 2 } id ||
                !char.IsAsciiDigit(id[0]) || !char.IsAsciiDigit(id[1]) ||
                string.CompareOrdinal(id, "01") < 0 || string.CompareOrdinal(id, "40") > 0 ||
                run.Result is not { } result || !Enum.IsDefined(result.Status) || !rows.TryAdd(id, result.Status))
                return null;
        }

        IReadOnlyList<WorkbookEvidenceRow>? hardwareRows = null;
        if (includeHardware)
        {
            var projection = EligibleWorkbookEvidence.Project(report);
            if (projection.State != WorkbookEvidenceState.Eligible || projection.Rows.Count == 0)
                return null;
            hardwareRows = projection.Rows;
        }

        using var buffer = new MemoryStream();
        using (var zip = new ZipArchive(buffer, ZipArchiveMode.Create, leaveOpen: true))
        {
            WritePart(zip, "[Content_Types].xml", xml => WriteContentTypes(xml, includeHardware));
            WritePart(zip, "_rels/.rels", xml =>
            {
                xml.WriteStartElement("Relationships", PackageRelationships);
                Relationship(xml, "rId1", "officeDocument", "xl/workbook.xml");
                xml.WriteEndElement();
            });
            WritePart(zip, "xl/workbook.xml", xml => WriteWorkbook(xml, includeHardware));
            WritePart(zip, "xl/_rels/workbook.xml.rels", xml =>
            {
                xml.WriteStartElement("Relationships", PackageRelationships);
                Relationship(xml, "rId1", "worksheet", "worksheets/sheet1.xml");
                Relationship(xml, "rId2", "worksheet", "worksheets/sheet2.xml");
                if (includeHardware)
                    Relationship(xml, "rId3", "worksheet", "worksheets/sheet3.xml");
                xml.WriteEndElement();
            });
            WritePart(zip, "xl/worksheets/sheet1.xml", xml => WriteOverview(xml, rows, classification));
            WritePart(zip, "xl/worksheets/sheet2.xml", xml => WriteModules(xml, rows));
            if (hardwareRows is not null)
                WritePart(zip, "xl/worksheets/sheet3.xml", xml => WriteHardware(xml, hardwareRows));
        }
        return buffer.ToArray();
    }

    private static void WritePart(ZipArchive zip, string name, Action<XmlWriter> write)
    {
        var entry = zip.CreateEntry(name, CompressionLevel.Optimal);
        entry.LastWriteTime = new DateTimeOffset(1980, 1, 1, 0, 0, 0, TimeSpan.Zero);
        using var stream = entry.Open();
        using var xml = XmlWriter.Create(stream, new XmlWriterSettings { Encoding = new UTF8Encoding(false) });
        xml.WriteStartDocument();
        write(xml);
        xml.WriteEndDocument();
    }

    private static void WriteContentTypes(XmlWriter xml, bool includeHardware)
    {
        xml.WriteStartElement("Types", ContentTypes);
        Type("Default", "Extension", "rels", "application/vnd.openxmlformats-package.relationships+xml");
        Type("Default", "Extension", "xml", "application/xml");
        Type("Override", "PartName", "/xl/workbook.xml", SpreadsheetContentPrefix + "sheet.main+xml");
        Type("Override", "PartName", "/xl/worksheets/sheet1.xml", SpreadsheetContentPrefix + "worksheet+xml");
        Type("Override", "PartName", "/xl/worksheets/sheet2.xml", SpreadsheetContentPrefix + "worksheet+xml");
        if (includeHardware)
            Type("Override", "PartName", "/xl/worksheets/sheet3.xml", SpreadsheetContentPrefix + "worksheet+xml");
        xml.WriteEndElement();

        void Type(string element, string key, string name, string contentType)
        {
            xml.WriteStartElement(element, ContentTypes);
            xml.WriteAttributeString(key, name);
            xml.WriteAttributeString("ContentType", contentType);
            xml.WriteEndElement();
        }
    }

    private static void Relationship(XmlWriter xml, string id, string type, string target)
    {
        xml.WriteStartElement("Relationship", PackageRelationships);
        xml.WriteAttributeString("Id", id);
        xml.WriteAttributeString("Type", DocumentRelationships + "/" + type);
        xml.WriteAttributeString("Target", target);
        xml.WriteEndElement();
    }

    private static void WriteWorkbook(XmlWriter xml, bool includeHardware)
    {
        xml.WriteStartElement("workbook", SheetNamespace);
        xml.WriteAttributeString("xmlns", "r", null, DocumentRelationships);
        xml.WriteStartElement("bookViews", SheetNamespace);
        xml.WriteStartElement("workbookView", SheetNamespace);
        xml.WriteEndElement();
        xml.WriteEndElement();
        xml.WriteStartElement("sheets", SheetNamespace);
        Sheet("Overview", "1", "rId1");
        Sheet("Modules", "2", "rId2");
        if (includeHardware)
            Sheet("Hardware", "3", "rId3");
        xml.WriteEndElement();
        xml.WriteEndElement();

        void Sheet(string name, string id, string relationship)
        {
            xml.WriteStartElement("sheet", SheetNamespace);
            xml.WriteAttributeString("name", name);
            xml.WriteAttributeString("sheetId", id);
            xml.WriteAttributeString("r", "id", DocumentRelationships, relationship);
            xml.WriteEndElement();
        }
    }

    private static void WriteOverview(XmlWriter xml, SortedDictionary<string, RunStatus> rows, string classification)
    {
        xml.WriteStartElement("worksheet", SheetNamespace);
        xml.WriteStartElement("sheetData", SheetNamespace);
        StartRow(xml, 1);
        TextCell(xml, "A1", "Classification");
        TextCell(xml, "B1", classification);
        xml.WriteEndElement();
        NumberRow(2, "Module count", rows.Count);
        int row = 3;
        foreach (var status in Enum.GetValues<RunStatus>())
            NumberRow(row++, status.ToString(), rows.Values.Count(value => value == status));
        xml.WriteEndElement();
        xml.WriteEndElement();

        void NumberRow(int index, string label, int value)
        {
            var number = Index(index);
            StartRow(xml, index);
            TextCell(xml, "A" + number, label);
            xml.WriteStartElement("c", SheetNamespace);
            xml.WriteAttributeString("r", "B" + number);
            xml.WriteAttributeString("t", "n");
            xml.WriteElementString("v", SheetNamespace, Index(value));
            xml.WriteEndElement();
            xml.WriteEndElement();
        }
    }

    private static void WriteModules(XmlWriter xml, SortedDictionary<string, RunStatus> rows)
    {
        xml.WriteStartElement("worksheet", SheetNamespace);
        xml.WriteStartElement("sheetViews", SheetNamespace);
        xml.WriteStartElement("sheetView", SheetNamespace);
        xml.WriteAttributeString("workbookViewId", "0");
        xml.WriteStartElement("pane", SheetNamespace);
        xml.WriteAttributeString("ySplit", "1");
        xml.WriteAttributeString("topLeftCell", "A2");
        xml.WriteAttributeString("activePane", "bottomLeft");
        xml.WriteAttributeString("state", "frozen");
        xml.WriteEndElement();
        xml.WriteEndElement();
        xml.WriteEndElement();
        xml.WriteStartElement("sheetData", SheetNamespace);
        StartRow(xml, 1);
        TextCell(xml, "A1", "Module");
        TextCell(xml, "B1", "Status");
        xml.WriteEndElement();
        int row = 2;
        foreach (var (id, status) in rows)
        {
            var number = Index(row);
            StartRow(xml, row++);
            TextCell(xml, "A" + number, id);
            TextCell(xml, "B" + number, status.ToString());
            xml.WriteEndElement();
        }
        xml.WriteEndElement();
        if (rows.Count > 0)
        {
            xml.WriteStartElement("autoFilter", SheetNamespace);
            xml.WriteAttributeString("ref", "A1:B" + Index(rows.Count + 1));
            xml.WriteEndElement();
        }
        xml.WriteEndElement();
    }

    private static void WriteHardware(XmlWriter xml, IReadOnlyList<WorkbookEvidenceRow> rows)
    {
        xml.WriteStartElement("worksheet", SheetNamespace);
        xml.WriteStartElement("sheetData", SheetNamespace);
        StartRow(xml, 1);
        TextCell(xml, "A1", "Measurement");
        TextCell(xml, "B1", "Bytes");
        xml.WriteEndElement();

        int row = 2;
        foreach (var evidence in rows)
        {
            string index = Index(row);
            string bytes = evidence.Bytes.ToString(CultureInfo.InvariantCulture);
            StartRow(xml, row++);
            TextCell(xml, "A" + index, evidence.Label);
            // Excel numeric cells retain at most 15 significant decimal digits.
            if (evidence.Bytes > MaximumExactExcelInteger)
                TextCell(xml, "B" + index, bytes);
            else
            {
                xml.WriteStartElement("c", SheetNamespace);
                xml.WriteAttributeString("r", "B" + index);
                xml.WriteAttributeString("t", "n");
                xml.WriteElementString("v", SheetNamespace, bytes);
                xml.WriteEndElement();
            }
            xml.WriteEndElement();
        }
        xml.WriteEndElement();
        xml.WriteEndElement();
    }

    private static string Index(int value) => value.ToString(CultureInfo.InvariantCulture);

    private static void StartRow(XmlWriter xml, int index)
    {
        xml.WriteStartElement("row", SheetNamespace);
        xml.WriteAttributeString("r", Index(index));
    }

    private static void TextCell(XmlWriter xml, string reference, string value)
    {
        xml.WriteStartElement("c", SheetNamespace);
        xml.WriteAttributeString("r", reference);
        xml.WriteAttributeString("t", "inlineStr");
        xml.WriteStartElement("is", SheetNamespace);
        xml.WriteElementString("t", SheetNamespace, value);
        xml.WriteEndElement();
        xml.WriteEndElement();
    }
}
