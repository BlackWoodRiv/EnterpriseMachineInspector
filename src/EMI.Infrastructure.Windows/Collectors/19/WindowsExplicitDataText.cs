using System.Security.Cryptography;
using EMI.Abstractions;
using EMI.Infrastructure.Windows.Security;
using EMI.Domain;

namespace EMI.Infrastructure.Windows.Collectors;

public static class WindowsExplicitDataText
{
    public const int MaximumFiles = ExplicitTextSelectionLimits.MaximumFiles;
    public const int MaximumFolders = ExplicitTextSelectionLimits.MaximumFolders;
    public const int MaximumReadSeconds = 30;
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

    /// <summary>Bind explicit content consent to an exact normalized file, format and byte allowance.
    /// The extra byte is reserved for detecting a file that grows during reading.</summary>
    public static OperationRequest ContentRequest(Guid scan, Selection selected)
    {
        ArgumentNullException.ThrowIfNull(selected);
        if (scan == Guid.Empty || !TrySelect(selected.Root + "\\" + selected.Name, [selected.Root], out var verified)
            || verified != selected)
            throw new ArgumentException("Expected an exact validated file selection.", nameof(selected));
        return new(new(scan, "19", ScopedOperation.FileContent,
            selected.Root + "\\" + selected.Name + "|format=" + selected.Format +
                "|seconds=" + MaximumReadSeconds.ToString(System.Globalization.CultureInfo.InvariantCulture)),
            new(OperationBudgetUnit.Bytes, ExplicitTextSelectionLimits.MaximumFileBytes + 1L));
    }

    /// <summary>Authorize before opening any selected file. This entry point never accepts
    /// the larger project-discovery read budget or promotes folder metadata consent.</summary>
    public static InferenceResult ReadAuthorized(IScopedOperationAuthorizer authorizer, Guid scan,
        Selection selected, CancellationToken token, out Metadata? metadata) =>
        ReadAuthorizedCore(authorizer, scan, selected, token, out metadata, ReadExplicit);

    private static InferenceResult ReadExplicit(Selection selected, CancellationToken token, out Metadata? metadata) =>
        Read(selected, token, out metadata, projectFile: false);

    internal delegate InferenceResult ExplicitReader(Selection selected, CancellationToken token, out Metadata? metadata);

    internal static InferenceResult ReadAuthorizedCore(IScopedOperationAuthorizer authorizer, Guid scan,
        Selection selected, CancellationToken token, out Metadata? metadata, ExplicitReader reader)
    {
        ArgumentNullException.ThrowIfNull(authorizer);
        ArgumentNullException.ThrowIfNull(reader);
        token.ThrowIfCancellationRequested();
        metadata = null;
        var request = ContentRequest(scan, selected);
        var decision = authorizer.TryCharge(request).Decision;
        if (decision != OperationConsentResult.Approved)
            return new("ContentConsent" + decision, selected.Format, ConfigurationInference.Catalog.Count, []);
        token.ThrowIfCancellationRequested();
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(token);
        deadline.CancelAfter(TimeSpan.FromSeconds(MaximumReadSeconds));
        try
        {
            var result = reader(selected, deadline.Token, out metadata);
            token.ThrowIfCancellationRequested();
            if (!deadline.IsCancellationRequested) return result;
        }
        catch (OperationCanceledException) when (!token.IsCancellationRequested && deadline.IsCancellationRequested)
        {
            // A timed-out read must not return partially evaluated content.
        }
        token.ThrowIfCancellationRequested();
        metadata = null;
        return new("ContentTimeLimitExceeded", selected.Format, ConfigurationInference.Catalog.Count, []);
    }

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
            if (consumed != length || WindowsDirectoryBoundary.ScopedIisConfigLength(handle) != length ||
                File.GetLastWriteTimeUtc(handle) != metadata.Modified || File.GetCreationTimeUtc(handle) != metadata.Creation)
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
