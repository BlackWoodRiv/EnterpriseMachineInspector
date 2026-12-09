using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using EMI.Domain;
using EMI.Reporting;

internal static class CoverageWorkbookIntegrityTests
{
    internal static void Run(Action<bool, string> check)
    {
        const string filename = "module-coverage.xlsx";
        var at = DateTimeOffset.UnixEpoch;
        var report = new ScanReport("0.1.0", "test", Guid.Empty, "opaque", "quick", at, at, RunStatus.Success, []);
        byte[] workbook = ModuleCoverageWorkbook.TryRender(report, DataClassification.Restricted)!;
        string digest = Convert.ToHexStringLower(SHA256.HashData(workbook));
        byte[] checksums = Utf8($"{digest}  {filename}\n");
        byte[] Manifest(string classification = "Restricted", string path = filename, string version = "1.0",
            string? hash = null, int? size = null) => JsonSerializer.SerializeToUtf8Bytes(new
        {
            FormatVersion = version,
            Classification = classification,
            Artifact = new { Path = path, SizeBytes = size ?? workbook.Length, Sha256 = hash ?? digest }
        }, ReportWriter.Json);

        CoverageWorkbookIntegrityResult Validate(byte[]? manifest = null, byte[]? sidecar = null, byte[]? bytes = null) =>
            CoverageWorkbookIntegrity.Validate(manifest ?? Manifest(), sidecar ?? checksums, bytes ?? workbook);

        check(Validate() is { Valid: true, Code: "Valid", Classification: "Restricted" } &&
            Validate(Manifest(classification: "Internal")) is { Valid: true, Classification: "Internal" },
            "Manifest and checksum generated like the export are accepted with an allowlisted classification");
        check(Validate(Manifest(version: "2.0")) is { Valid: false, Code: "UnsupportedFormatVersion", Classification: null },
            "Unknown sidecar version is rejected without classification");
        check(Validate(Manifest(classification: "PRIVATE")) is
            { Valid: false, Code: "InvalidClassification", Classification: null },
            "Classification is strictly allowlisted and untrusted text is not returned");
        check(Validate(Manifest(path: "private.xlsx")).Code == "InvalidArtifactMetadata" &&
            Validate(Manifest(path: "../" + filename)).Code == "InvalidArtifactMetadata",
            "Manifest path must be the fixed workbook filename");
        check(Validate(Manifest(hash: digest.ToUpperInvariant())).Code == "InvalidArtifactMetadata" &&
            Validate(Manifest(hash: new string('z', 64))).Code == "InvalidArtifactMetadata",
            "Only canonical lowercase digest text is allowed");
        check(Validate(Manifest(size: -1)).Code == "InvalidArtifactMetadata" &&
            Validate(Manifest(size: workbook.Length + 1)).Code == "ArtifactSizeMismatch" &&
            Validate(bytes: workbook[..^1]).Code == "ArtifactSizeMismatch", "Invalid and mismatching sizes fail closed");
        var changedWorkbook = (byte[])workbook.Clone();
        changedWorkbook[^1] ^= 0x01;
        check(Validate(bytes: changedWorkbook) is { Valid: false, Code: "ArtifactHashMismatch", Classification: null },
            "Same-size workbook modification is detected");
        check(Validate(sidecar: Utf8($"{digest}  {filename}\r\n")).Code == "ChecksumListMismatch" &&
            Validate(sidecar: Utf8($"{digest}  {filename}\n{digest}  {filename}\n")).Code == "ChecksumListMismatch" &&
            Validate(sidecar: [.. checksums[..^1], 0xFF]).Code == "ChecksumListMismatch",
            "The sidecar must contain exactly one canonical ASCII line");
        var json = Encoding.UTF8.GetString(Manifest());
        int artifactStart = json.IndexOf('{', json.IndexOf("\"artifact\"", StringComparison.Ordinal)) + 1;
        check(Validate(Utf8(json.Insert(1, "\"formatVersion\":\"1.0\","))).Code == "InvalidManifest" &&
            Validate(Utf8(json.Insert(1, "\"FormatVersion\":\"1.0\","))).Code == "InvalidManifest" &&
            Validate(Utf8(json.Insert(artifactStart, "\"sizeBytes\":0,"))).Code ==
            "InvalidArtifactMetadata",
            "Duplicate, case-variant and unexpected properties are rejected in both objects");
        check(Validate([0x7B, 0xFF, 0x7D]).Code == "InvalidManifest" &&
            Validate(Utf8(json.Replace("Restricted", "\\uD800", StringComparison.Ordinal))).Code == "InvalidManifest" &&
            Validate(Utf8("{\"formatVersion\":1}")).Code == "InvalidManifest", "Invalid UTF-8, surrogate and JSON shape fail closed");
        check(Validate(new byte[CoverageWorkbookIntegrity.MaximumManifestBytes + 1]).Code == "InvalidManifestSize" &&
            Validate(sidecar: new byte[CoverageWorkbookIntegrity.MaximumChecksumsBytes + 1]).Code == "InvalidChecksumSize" &&
            Validate(bytes: new byte[CoverageWorkbookIntegrity.MaximumWorkbookBytes + 1]).Code == "InvalidWorkbookSize" &&
            Validate(bytes: []).Code == "InvalidWorkbookSize", "All input byte budgets are enforced");
    }

    private static byte[] Utf8(string text) => Encoding.UTF8.GetBytes(text);
}
