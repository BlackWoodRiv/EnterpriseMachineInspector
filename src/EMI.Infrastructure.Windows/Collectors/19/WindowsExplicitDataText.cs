using System.Security.Cryptography;
using EMI.Infrastructure.Windows.Security;
using EMI.Domain;

namespace EMI.Infrastructure.Windows.Collectors;

public static class WindowsExplicitDataText
{
    public const int MaximumFiles = ExplicitTextSelectionLimits.MaximumFiles;
    public const int MaximumFolders = ExplicitTextSelectionLimits.MaximumFolders;
    public sealed record Selection(string Root, string Name, InferenceInput Format);

    internal static bool IsDockerfileName(string name) =>
        name.Equals("Dockerfile", StringComparison.OrdinalIgnoreCase) ||
        name.StartsWith("Dockerfile.", StringComparison.OrdinalIgnoreCase) ||
        Path.GetExtension(name).Equals(".dockerfile", StringComparison.OrdinalIgnoreCase);

    public static bool TrySelect(string path, IReadOnlyList<string> roots, out Selection? selected)
    {
        selected = null;
        if (!WindowsDataMetadataInventory.TryNormalizeRoot(path, out var full) || full.Length <= 3)
            return false;
        int split = full.LastIndexOf('\\');
        string root = split == 2 ? full[..3] : full[..split];
        string name = full[(split + 1)..];
        if (root.Length <= 3 || !roots.Contains(root, StringComparer.Ordinal) || name.StartsWith('.'))
            return false; // Exact, immediate child of an explicitly selected folder, never a drive root.
        InferenceInput? format = IsDockerfileName(name) ? InferenceInput.Text : Path.GetExtension(name).ToLowerInvariant() switch
        {
            ".json" or ".jsonc" or ".json5" => InferenceInput.Json,
            ".xml" or ".config" or ".csproj" or ".targets" or ".props" => InferenceInput.Xml,
            ".txt" or ".conf" or ".md" or ".ini" or ".yaml" or ".yml" or ".toml" or ".properties" or ".cnf" => InferenceInput.Text,
            _ => null
        };
        if (format is null) return false;
        selected = new(root, name, format.Value);
        return true;
    }

    public sealed record Metadata(long Length, DateTime Creation, DateTime Modified);

    public static InferenceResult Read(Selection selected, CancellationToken token) => Read(selected, token, out _);

    public static InferenceResult Read(Selection selected, CancellationToken token, out Metadata? metadata, bool projectFile = false)
    {
        metadata = null;
        var path = selected.Root + "\\" + selected.Name;
        if (!TrySelect(path, [selected.Root], out var verified) || verified != selected)
            return Failure("ScopeRejected");
        token.ThrowIfCancellationRequested();
        int limit = projectFile ? ExplicitTextSelectionLimits.MaximumProjectFileBytes : ExplicitTextSelectionLimits.MaximumFileBytes;
        byte[] buffer = [];
        try
        {
            using var boundary = WindowsDirectoryBoundary.OpenApprovedDataRoot(selected.Root);
            if (boundary is null) return Failure("WindowsVolumeExcluded");
            using var handle = boundary.OpenExplicitDataText(selected.Name);
            long length = WindowsDirectoryBoundary.ScopedIisConfigLength(handle);
            metadata = new(length, File.GetCreationTimeUtc(handle), File.GetLastWriteTimeUtc(handle));
            if (length > limit) return Failure("FileSizeLimitExceeded");
            token.ThrowIfCancellationRequested();
            buffer = new byte[checked((int)length + 1)];
            using var input = new FileStream(handle, FileAccess.Read);
            int consumed = 0;
            while (consumed < buffer.Length)
            {
                token.ThrowIfCancellationRequested();
                int read = input.Read(buffer.AsSpan(consumed, Math.Min(64 * 1024, buffer.Length - consumed)));
                if (read == 0) break;
                consumed += read;
            }
            if (consumed > limit) return Failure("FileSizeLimitExceeded");
            if (consumed != length || WindowsDirectoryBoundary.ScopedIisConfigLength(handle) != length)
                return Failure("SourceChanged");
            var bytes = buffer.AsMemory(0, consumed);
            int start = bytes.Span.StartsWith(new byte[] { 0xef, 0xbb, 0xbf }) ? 3 : 0;
            if (bytes.Span[start..].StartsWith("%PDF-"u8)) return Failure("UnsupportedFormat");
            token.ThrowIfCancellationRequested();
            if (IsDockerfileName(selected.Name))
                return ConfigurationInference.CheckDockerfile(bytes, projectFile);
            if (Path.GetExtension(selected.Name).Equals(".json5", StringComparison.OrdinalIgnoreCase))
                return ConfigurationInference.CheckJson5File(bytes, projectFile);
            if (selected.Format == InferenceInput.Text)
                return Path.GetExtension(selected.Name).ToLowerInvariant() switch
                {
                    ".ini" => ConfigurationInference.CheckIniExplicitFile(bytes, projectFile),
                    ".conf" or ".cnf" => ConfigurationInference.CheckConfFile(bytes, projectFile),
                    ".properties" => ConfigurationInference.CheckPropertiesFile(bytes, projectFile),
                    ".toml" => ConfigurationInference.CheckStructuredTextFile(bytes, yaml: false, projectFile: projectFile),
                    ".yaml" or ".yml" => ConfigurationInference.CheckStructuredTextFile(bytes, yaml: true, projectFile: projectFile),
                    _ => ConfigurationInference.CheckExplicitFile(selected.Format, bytes, projectFile)
                };
            return ConfigurationInference.CheckExplicitFile(selected.Format, bytes, projectFile);
        }
        catch (UnauthorizedAccessException) { return Failure("AccessDenied"); }
        catch (IOException) { return Failure("UnavailableOrExcluded"); }
        catch (NotSupportedException) { return Failure("Unsupported"); }
        finally { CryptographicOperations.ZeroMemory(buffer); }

        InferenceResult Failure(string reason) => new(reason, selected.Format, ConfigurationInference.Catalog.Count, []);
    }
}
