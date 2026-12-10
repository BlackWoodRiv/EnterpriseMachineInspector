using System.Security.Cryptography;
using System.Text;
using EMI.Application.Analysis;
using EMI.Infrastructure.Windows.Collectors;

internal sealed record IisFolderHintSelection(IReadOnlyList<IisMetadataFolder> Folders, int MatchedRoots,
    int RejectedDeclarations, int AmbiguousDeclarations, string? ErrorCode = null, ApplicationRootCounts PlacementCounts = default)
{
    // These invocation-local identities never go into the report or CLI JSON.
    internal IReadOnlyDictionary<string, Guid> ApprovedRootIds { get; init; } = new Dictionary<string, Guid>();
    internal IReadOnlyList<ApplicationRootPlacement> DeclaredPlacements { get; init; } = [];

    internal static async Task<IisFolderHintSelection> ReadAsync(Stream input, IReadOnlyList<IisMetadataFolder> approved,
        CancellationToken token)
    {
        var bytes = new byte[ApprovedIisTopologyFixture.MaximumCharacters + 1];
        try
        {
            int read = 0;
            while (read < bytes.Length)
            {
                int count = await input.ReadAsync(bytes.AsMemory(read), token).ConfigureAwait(false);
                if (count == 0) break;
                read += count;
            }
            if (read == bytes.Length)
                return new([], 0, 0, 0, "DeclarationInputTooLarge");
            int bom = read >= 3 && bytes[0] == 0xEF && bytes[1] == 0xBB && bytes[2] == 0xBF ? 3 : 0;
            var xml = new UTF8Encoding(false, throwOnInvalidBytes: true).GetString(bytes, bom, read - bom);
            return Select(xml, approved);
        }
        catch (DecoderFallbackException) { return new([], 0, 0, 0, "DeclarationInputInvalidEncoding"); }
        catch (IOException) { return new([], 0, 0, 0, "DeclarationInputUnavailable"); }
        catch (OperationCanceledException) when (token.IsCancellationRequested)
        {
            return new([], 0, 0, 0, "DeclarationInputTimeout");
        }
        finally { CryptographicOperations.ZeroMemory(bytes); }
    }

    private static IisFolderHintSelection Select(string xml, IReadOnlyList<IisMetadataFolder> approved)
    {
        var roots = approved.Where(folder => folder.Role == IisMetadataFolderRole.ApplicationRoot)
            .Select(folder => new ApprovedIisConfigurationRoot(Guid.NewGuid(), folder.Path)).ToArray();
        var scope = Guid.NewGuid();
        var result = ApprovedIisTopologyFixture.SelectConfigurationRoots(scope, scope, xml, DateTimeOffset.UtcNow, roots);
        if (result.ErrorCode is { } error)
            return new([], 0, 0, 0, error);
        var placementCounts = ApprovedApplicationRootCoverage.Summarize(
            roots.Select(root => root.Root).ToArray(), result.Placements);
        if (result.SelectedRoots.Count == 0)
            return new([], 0, result.RejectedApplicationRoots, result.AmbiguousApplicationRoots, PlacementCounts: placementCounts);

        var selectedIds = result.SelectedRoots.ToHashSet();
        var selectedPaths = roots.Where(root => selectedIds.Contains(root.Root))
            .Select(root => root.Path).ToHashSet(StringComparer.Ordinal);
        // Keep only paths actually approved at the CLI; an XML declaration cannot supply a scan path.
        var folders = approved.Where(folder => folder.Role switch
        {
            IisMetadataFolderRole.ApplicationRoot => selectedPaths.Contains(folder.Path),
            IisMetadataFolderRole.SeparatelyApprovedNeighbor => true,
            IisMetadataFolderRole.SeparatelyApprovedPeerParent => selectedPaths.Any(path =>
                WindowsIisFolderMetadataReader.IsDirectParent(folder.Path, path)),
            _ => false
        }).ToArray();
        return new(Array.AsReadOnly(folders), selectedPaths.Count,
            result.RejectedApplicationRoots, result.AmbiguousApplicationRoots, PlacementCounts: placementCounts)
        {
            ApprovedRootIds = roots.ToDictionary(root => root.Path, root => root.Root, StringComparer.Ordinal),
            DeclaredPlacements = result.Placements
        };
    }
}
