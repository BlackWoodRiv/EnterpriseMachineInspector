using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using EMI.Domain;

namespace EMI.Reporting;

public sealed record CoverageWorkbookIntegrityResult(bool Valid, string Code, string? Classification = null);

/// <summary>Checks the supplied coverage-workbook export bytes against their v1.0 sidecars.</summary>
public static class CoverageWorkbookIntegrity
{
    public const int MaximumManifestBytes = 4 * 1024;
    public const int MaximumChecksumsBytes = 256;
    public const int MaximumWorkbookBytes = 4 * 1024 * 1024;
    public const string WorkbookFileName = "module-coverage.xlsx";
    private static readonly UTF8Encoding StrictUtf8 = new(false, true);

    /// <summary>
    /// Validates only size, SHA-256, canonical sidecar encoding, and the known metadata contract.
    /// No filesystem paths are returned; this does not authenticate either sidecar or parse the workbook.
    /// </summary>
    public static CoverageWorkbookIntegrityResult Validate(
        ReadOnlyMemory<byte> manifestJson, ReadOnlyMemory<byte> checksumText, ReadOnlyMemory<byte> workbook)
    {
        if (manifestJson.Length is 0 or > MaximumManifestBytes)
            return Invalid("InvalidManifestSize");
        if (checksumText.Length is 0 or > MaximumChecksumsBytes)
            return Invalid("InvalidChecksumSize");
        if (workbook.Length is 0 or > MaximumWorkbookBytes)
            return Invalid("InvalidWorkbookSize");

        try
        {
            _ = StrictUtf8.GetCharCount(manifestJson.Span);
            using var manifest = JsonDocument.Parse(manifestJson, new JsonDocumentOptions { MaxDepth = 4 });
            if (!HasExactMembers(manifest.RootElement, "formatVersion", "classification", "artifact"))
                return Invalid("InvalidManifest");

            var root = manifest.RootElement;
            if (Text(root.GetProperty("formatVersion")) != "1.0")
                return Invalid("UnsupportedFormatVersion");
            string? classification = Text(root.GetProperty("classification"));
            if (classification is not (DataClassification.Internal or DataClassification.Restricted))
                return Invalid("InvalidClassification");

            var artifact = root.GetProperty("artifact");
            if (!HasExactMembers(artifact, "path", "sizeBytes", "sha256") ||
                Text(artifact.GetProperty("path")) != WorkbookFileName)
                return Invalid("InvalidArtifactMetadata");
            var size = artifact.GetProperty("sizeBytes");
            string? hash = Text(artifact.GetProperty("sha256"));
            if (size.ValueKind != JsonValueKind.Number || !size.TryGetInt32(out int length) ||
                length is < 1 or > MaximumWorkbookBytes || !IsLowerHexDigest(hash))
                return Invalid("InvalidArtifactMetadata");
            if (length != workbook.Length)
                return Invalid("ArtifactSizeMismatch");

            string actual = Convert.ToHexStringLower(SHA256.HashData(workbook.Span));
            if (!string.Equals(actual, hash, StringComparison.Ordinal))
                return Invalid("ArtifactHashMismatch");

            byte[] expected = Encoding.ASCII.GetBytes($"{actual}  {WorkbookFileName}\n");
            if (!checksumText.Span.SequenceEqual(expected))
                return Invalid("ChecksumListMismatch");

            return new(true, "Valid", classification);
        }
        catch (Exception exception) when (exception is JsonException or DecoderFallbackException or InvalidOperationException)
        {
            return Invalid("InvalidManifest");
        }
    }

    private static string? Text(JsonElement element) =>
        element.ValueKind == JsonValueKind.String ? element.GetString() : null;

    private static bool IsLowerHexDigest(string? hash) =>
        hash is { Length: 64 } && hash.All(character => character is >= '0' and <= '9' or >= 'a' and <= 'f');

    private static bool HasExactMembers(JsonElement element, string first, string second, string third)
    {
        if (element.ValueKind != JsonValueKind.Object)
            return false;

        int seen = 0;
        foreach (var member in element.EnumerateObject())
        {
            int flag = member.NameEquals(first) ? 1 : member.NameEquals(second) ? 2 : member.NameEquals(third) ? 4 : 0;
            if (flag == 0 || (seen & flag) != 0)
                return false;
            seen |= flag;
        }
        return seen == 7;
    }

    private static CoverageWorkbookIntegrityResult Invalid(string code) => new(false, code);
}
