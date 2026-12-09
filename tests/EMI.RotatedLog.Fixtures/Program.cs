using System.IO.Compression;
using System.Text;
using System.Text.Json;
using EMI.Application.Analysis;
using EMI.Domain;
using EMI.Reporting;
using Format = EMI.Application.Analysis.LogSegmentFormat;
using Enc = EMI.Application.Analysis.RotatedLogEncoding;
using Pack = EMI.Application.Analysis.RotatedLogCompression;

int tests = 0;
void Check(bool ok, string description)
{
    if (!ok) throw new InvalidOperationException(description);
    tests++;
}
byte[] Gzip(byte[] bytes)
{
    using var output = new MemoryStream();
    using (var stream = new GZipStream(output, CompressionLevel.SmallestSize, leaveOpen: true))
        stream.Write(bytes);
    return output.ToArray();
}
const string canary = "EMI_SYNTH_ROTATED_PAYLOAD";
var now = new DateTimeOffset(2026, 12, 9, 15, 0, 0, TimeSpan.Zero);
var w3c = new RotatedLogInput(0, Format.W3c, Enc.Utf8, Pack.Plain,
    Encoding.UTF8.GetBytes($"#Fields: status value\n200 {canary}\n"));
var json = new RotatedLogInput(1, Format.JsonLines, Enc.Utf16LittleEndianWithBom, Pack.Gzip,
    Gzip(Encoding.Unicode.GetPreamble().Concat(Encoding.Unicode.GetBytes($"{{\"note\":\"{canary}\"}}\n")).ToArray()));
var ncsa = new RotatedLogInput(2, Format.NcsaCommon, Enc.Utf8, Pack.Plain,
    Encoding.UTF8.GetBytes($"127.0.0.1 - - [09/Dec/2026:15:00:00 +0000] \"GET /{canary} HTTP/1.1\" 200 1\n"));
Collection Make(RotatedLogInput[] input, RotatedLogBudget? budget = null) =>
    RotatedLogSegments.Project(3, input, budget ?? new(2048, 2048, 20), now);
Observation Field(Collection result, int ordinal, string name) =>
    result.Observations.Single(item => item.Entity == $"log.rotation.{ordinal}" && item.Field == name);

var result = Make([ncsa, json, w3c]);
Check(result.Status == RunStatus.Success && new[] {0, 1, 2}.All(i => Field(result, i, "validRecords").Value is 1),
    "W3C, archived UTF-16LE JSONL, and NCSA yield independent record counts.");
Check(Make([w3c, json, ncsa]).Observations.SequenceEqual(result.Observations) &&
    Field(Make([w3c, ncsa]), 1, "segmentCoverage").Value is "Unobserved",
    "Declared rotation order is stable, and missing segments are not empty.");
Check(Field(Make([w3c, json, json, ncsa]), 1, "segmentCoverage").Value is "AmbiguousOrdinal",
    "Duplicate ordinals do not silently select artifact content.");
Check(Field(Make([w3c, json with { Encoding = Enc.Utf8 }, ncsa]), 1, "segmentCoverage").Value is "InvalidEncoding",
    "An explicit encoding mismatch is not guessed or repaired.");
var corruptBytes = json.Bytes.ToArray();
corruptBytes[^8] ^= 0xff;
Check(Field(Make([w3c, json with { Bytes = corruptBytes }, ncsa]), 1, "segmentCoverage").Value is "InvalidArchive" &&
    Field(Make([w3c, json with { Bytes = json.Bytes[..^4] }, ncsa]), 1, "segmentCoverage").Value is "InvalidArchive",
    "Corrupt or truncated archive footers cannot yield accepted counts.");
Check(Field(Make([w3c, json, ncsa], new(2048, 80, 20)), 1, "segmentCoverage").Value is "ExpandedByteLimitExceeded" &&
    Field(Make([w3c, json, ncsa], new(w3c.Bytes.Length, 2048, 20)), 1, "segmentCoverage").Value is "InputByteLimitExceeded",
    "Input and expansion budgets are independent and cumulative.");
Check(Field(Make([w3c, json, ncsa], new(2048, 2048, 1)), 0, "segmentCoverage").Value is "IncompleteLineBudget" &&
    Field(Make([w3c, json, ncsa], new(2048, 2048, 1)), 1, "segmentCoverage").Value is "LineBudgetExceeded",
    "The line cap keeps prior coverage and does not imply a subsequent zero.");
var malformed = ncsa with { Bytes = Encoding.UTF8.GetBytes(canary + "\n") };
Check(Field(Make([w3c, json, malformed]), 2, "malformedLines").Value is 1 &&
    Field(Make([w3c, json, malformed]), 1, "validRecords").Value is 1,
    "Malformed rows stay distinct from prior valid rotation segments.");

var report = new ScanReport("0.1.0", "0.1.0", Guid.NewGuid(), "fixture", "custom", now, now, result.Status,
    [new(Guid.NewGuid(), new("16", "Application logs"), now, now, 0, result)]);
var folder = Directory.CreateTempSubdirectory("emi-rotated-log-");
try
{
    ReportWriter.Write(report, folder);
    var snapshot = ReportValidator.LoadSnapshot(folder);
    string html = File.ReadAllText(Path.Combine(folder.FullName, "index.html"));
    string exported = JsonSerializer.Serialize(snapshot.Report, ReportWriter.Json);
    Check(snapshot is { Validation.Valid: true, Classification: DataClassification.Restricted } &&
        html.Contains("validRecords", StringComparison.Ordinal) &&
        !html.Contains(canary, StringComparison.Ordinal) && !exported.Contains(canary, StringComparison.Ordinal),
        "The standard output retains only coverage and counts from all formats and encodings.");
}
finally { folder.Delete(recursive: true); }
Console.WriteLine($"Rotated log evidence: {tests} checks passed.");
