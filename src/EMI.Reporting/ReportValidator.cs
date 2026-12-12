using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using EMI.Domain;

namespace EMI.Reporting;

public static class ReportValidator
{
    private const int MaxManifestBytes = 16 * 1024 * 1024;
    private const int MaxChecksumsBytes = 1024;
    private const int MaxSnapshotBytes = 16 * 1024 * 1024;
    private const long MaxArtifactBytes = 256L * 1024 * 1024;

    private static readonly JsonSerializerOptions ManifestJson = new(JsonSerializerDefaults.Web)
    {
        MaxDepth = 16,
        AllowDuplicateProperties = false
    };

    private static readonly JsonSerializerOptions ComparisonManifestJson = new(ManifestJson)
    {
        PropertyNameCaseInsensitive = false,
        UnmappedMemberHandling = System.Text.Json.Serialization.JsonUnmappedMemberHandling.Disallow
    };

    // The operator supplies a local report directory under their control.
    // Validation checks integrity against the manifest. It does not authenticate the manifest.
    public static ReportValidation Validate(DirectoryInfo directory) =>
        ValidateBundle(directory, loadSnapshot: false, comparison: false, out _, out _);

    /// <summary>
    /// Loads a summary of up to 16 MiB from a local report bundle under operator control.
    /// Integrity checks cover the bytes used for parsing. Provenance requires separate evidence.
    /// </summary>
    public static SnapshotLoadResult LoadSnapshot(DirectoryInfo directory) => LoadSnapshot(directory, comparison: false);

    internal static SnapshotLoadResult LoadComparisonSnapshot(DirectoryInfo directory) => LoadSnapshot(directory, comparison: true);

    private static SnapshotLoadResult LoadSnapshot(DirectoryInfo directory, bool comparison)
    {
        var validation = ValidateBundle(directory, loadSnapshot: true, comparison, out var report, out var classification);
        return new(validation, report) { Classification = classification };
    }

    private static ReportValidation ValidateBundle(
        DirectoryInfo directory, bool loadSnapshot, bool comparison, out ScanReport? report, out string? classification)
    {
        report = null;
        classification = null;
        try
        {
            for (DirectoryInfo? ancestor = directory; ancestor is not null; ancestor = ancestor.Parent)
            {
                if (!ancestor.Exists || ancestor.Attributes.HasFlag(FileAttributes.ReparsePoint))
                    return new(false, "InvalidReportDirectory");
            }

            var manifest = JsonSerializer.Deserialize<Manifest>(
                ReadSmallFile(directory, "manifest.json", MaxManifestBytes), comparison ? ComparisonManifestJson : ManifestJson);
            if (manifest is null || string.IsNullOrEmpty(manifest.SchemaVersion) || manifest.ScanId == Guid.Empty)
                return new(false, "InvalidManifest");
            if (manifest.SchemaVersion != SnapshotSummary.LegacySchema &&
                !(comparison && manifest.SchemaVersion == SnapshotSummary.ComparisonSchema))
                return new(false, "UnsupportedSchema");
            if (manifest.Artifacts is not { Length: 2 } ||
                !manifest.Artifacts.Any(artifact => artifact?.Path == "summary.json") ||
                !manifest.Artifacts.Any(artifact => artifact?.Path == "index.html"))
                return new(false, "InvalidArtifactList");

            byte[]? summary = null;
            var checksums = new StringBuilder();
            foreach (var artifact in manifest.Artifacts)
            {
                if (artifact is null || artifact.SizeBytes is null or < 0 or > MaxArtifactBytes ||
                    artifact.Sha256 is not { Length: 64 } || !artifact.Sha256.All(Uri.IsHexDigit))
                    return new(false, "InvalidArtifactMetadata");

                // Both paths were matched against literal filenames before opening any artifacts.
                using var stream = OpenReportFile(directory, artifact.Path!);
                if (stream.Length != artifact.SizeBytes)
                    return new(false, "ArtifactSizeMismatch");

                string hash;
                if (loadSnapshot && artifact.Path == "summary.json")
                {
                    if (artifact.SizeBytes > MaxSnapshotBytes)
                        return new(false, "SnapshotTooLarge");
                    summary = ReadExactFile(stream, (int)artifact.SizeBytes.Value);
                    hash = Convert.ToHexStringLower(SHA256.HashData(summary));
                }
                else
                {
                    hash = HashArtifact(stream, artifact.SizeBytes.Value);
                }
                if (!hash.Equals(artifact.Sha256, StringComparison.OrdinalIgnoreCase))
                    return new(false, "ArtifactHashMismatch");
                checksums.Append(hash).Append("  ").Append(artifact.Path).Append('\n');
            }

            var expected = Encoding.UTF8.GetBytes(checksums.ToString());
            var actual = ReadSmallFile(directory, "checksums.sha256", MaxChecksumsBytes);
            if (!actual.AsSpan().SequenceEqual(expected))
                return new(false, "ChecksumListMismatch");

            if (manifest.Supplemental is { } files && !ValidateSupplemental(directory, files))
                return new(false, "SupplementalIntegrityMismatch");

            if (summary is not null)
            {
                var parsed = SnapshotSummary.Read(summary, comparison ? manifest.SchemaVersion : null);
                if (parsed is null)
                    return new(false, "InvalidSnapshotSummary");
                if (parsed.SchemaVersion != manifest.SchemaVersion || parsed.ScanId != manifest.ScanId ||
                    parsed.MachineId != manifest.MachineId || parsed.Profile != manifest.Profile)
                    return new(false, "SnapshotIdentityMismatch");
                report = comparison ? parsed with { SchemaVersion = SnapshotSummary.ComparisonSchema } : parsed;
                classification = manifest.Classification == DataClassification.Internal &&
                    parsed.Runs.All(run => run.Result.Observations.All(
                        observation => observation.Classification == DataClassification.Internal))
                    ? DataClassification.Internal
                    : DataClassification.Restricted;
            }

            return new(true, "Valid");
        }
        catch (JsonException)
        {
            return new(false, "InvalidManifest");
        }
        catch (InvalidDataException)
        {
            return new(false, "InvalidReportFile");
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.SecurityException)
        {
            return new(false, "ReportReadFailed");
        }
    }

    private static string HashArtifact(FileStream stream, long length)
    {
        using var sha256 = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        Span<byte> buffer = stackalloc byte[8192];
        while (length > 0)
        {
            var chunk = buffer[..(int)Math.Min(length, buffer.Length)];
            stream.ReadExactly(chunk);
            sha256.AppendData(chunk);
            length -= chunk.Length;
        }

        if (stream.ReadByte() != -1)
            throw new InvalidDataException("Report artifact grew during validation.");
        return Convert.ToHexStringLower(sha256.GetHashAndReset());
    }

    private static bool ValidateSupplemental(DirectoryInfo parent, Dictionary<string, string> files)
    {
        // Only fixed names and contiguous file numbers can be opened, regardless of manifest content.
        string[] reports = ["RuleCoverage.json", "Findings.json", "Statistics.json", "SkippedFiles.json", "CrossFile.json"];
        int count = files.Count - reports.Length - 1;
        if (count < 0 || count > ExplicitTextSelectionLimits.MaximumProjectReportFiles) return false;
        long remaining = MaxArtifactBytes;
        bool Verify(string subfolder, string name)
        {
            if (!files.TryGetValue(subfolder + "/" + name, out var expected) || expected is not { Length: 64 }) return false;
            var folder = new DirectoryInfo(Path.Combine(parent.FullName, subfolder));
            if (!folder.Exists || folder.Attributes.HasFlag(FileAttributes.ReparsePoint)) return false;
            using var stream = OpenReportFile(folder, name);
            long length = stream.Length;
            if (length > remaining) return false;
            remaining -= length;
            return HashArtifact(stream, length).Equals(expected, StringComparison.OrdinalIgnoreCase);
        }
        if (!Verify("InspectedFiles", "manifest.json") || !reports.All(name => Verify("Analysis", name))) return false;
        for (int i = 1; i <= count; i++)
            if (!Verify("InspectedFiles", FormattableString.Invariant($"file-{i:D3}.json"))) return false;
        return true;
    }

    private static byte[] ReadSmallFile(DirectoryInfo directory, string name, int maximum)
    {
        using var stream = OpenReportFile(directory, name);
        long length = stream.Length;
        if (length > maximum)
            throw new InvalidDataException("Report metadata exceeds the supported size.");
        return ReadExactFile(stream, (int)length);
    }

    private static byte[] ReadExactFile(FileStream stream, int length)
    {
        var bytes = new byte[length];
        stream.ReadExactly(bytes);
        if (stream.ReadByte() != -1)
            throw new InvalidDataException("Report file changed during validation.");
        return bytes;
    }

    private static FileStream OpenReportFile(DirectoryInfo directory, string name)
    {
        var path = Path.Combine(directory.FullName, name);
        if ((File.GetAttributes(path) & (FileAttributes.ReparsePoint | FileAttributes.Directory)) != 0)
            throw new InvalidDataException("Expected a regular report file.");
        return File.Open(path, FileMode.Open, FileAccess.Read, FileShare.Read);
    }

    private sealed record Manifest(
        string? SchemaVersion, Guid ScanId, Artifact?[]? Artifacts, string? MachineId, string? Profile, string? Classification,
        JsonElement ToolVersion, JsonElement Status, JsonElement GeneratedAtUtc, Dictionary<string, string>? Supplemental = null);
    private sealed record Artifact(string? Path, long? SizeBytes, string? Sha256, JsonElement Classification);
}

public sealed record ReportValidation(bool Valid, string Code);

public sealed record SnapshotLoadResult(ReportValidation Validation, ScanReport? Report)
{
    public string? Classification { get; init; }
}
