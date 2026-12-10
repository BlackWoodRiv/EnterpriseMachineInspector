namespace EMI.Application.Analysis;

/// <summary>A root approved separately from IIS configuration. The path is never emitted as report evidence.</summary>
public readonly record struct ApprovedIisConfigurationRoot(Guid Root, string Path);

/// <summary>Lexical candidates only. A trusted metadata provider must still verify directory identity and reparse boundaries.</summary>
public sealed record IisConfigurationRootSelection(IReadOnlyList<Guid> SelectedRoots,
    int RejectedApplicationRoots, int AmbiguousApplicationRoots, string? ErrorCode = null)
{
    public IReadOnlyList<ApplicationRootPlacement> Placements { get; init; } = [];
}

/// <summary>Supplied, inert declaration bytes already decoded by the caller; not a path or request to load IIS configuration.</summary>
public sealed record SuppliedIisConfigurationRootSnapshot(Guid Scope, Guid Snapshot, DateTimeOffset CapturedAt, string? Xml);

internal sealed class IisConfigurationRootMatcher
{
    internal const int MaximumRoots = 32;
    private readonly Dictionary<string, Guid> approved;
    private readonly Dictionary<Guid, string?> candidates = [];
    private readonly HashSet<Guid> ambiguous = [];

    private IisConfigurationRootMatcher(Dictionary<string, Guid> approved) => this.approved = approved;

    internal static IisConfigurationRootMatcher? Create(IReadOnlyList<ApprovedIisConfigurationRoot> roots)
    {
        if (roots.Count is 0 or > MaximumRoots)
            return null;
        var entries = roots.Take(MaximumRoots + 1).ToArray();
        if (entries.Length != roots.Count)
            return null;
        var lookup = new Dictionary<string, Guid>(StringComparer.OrdinalIgnoreCase);
        var ids = new HashSet<Guid>();
        foreach (var root in entries)
        {
            if (root.Root == Guid.Empty || !ids.Add(root.Root) || Normalize(root.Path) is not { } path ||
                !lookup.TryAdd(path, root.Root))
                return null;
        }
        return new(lookup);
    }

    internal void Observe(Guid application, string? supplied)
    {
        string? path = Normalize(supplied);
        if (!candidates.TryAdd(application, path) &&
            !string.Equals(candidates[application], path, StringComparison.OrdinalIgnoreCase))
            ambiguous.Add(application);
    }

    internal IisConfigurationRootSelection Complete()
    {
        var roots = new HashSet<Guid>();
        var placements = new List<ApplicationRootPlacement>();
        int rejected = 0;
        foreach (var (application, candidate) in candidates)
        {
            if (ambiguous.Contains(application))
                continue;
            if (candidate is null || !approved.TryGetValue(candidate, out Guid root))
                rejected++;
            else
            {
                roots.Add(root);
                placements.Add(new(root, application));
            }
        }
        return new(Array.AsReadOnly(roots.Order().ToArray()), rejected, ambiguous.Count)
        { Placements = placements.AsReadOnly() };
    }

    // Only canonical-looking DOS directory names. No shell expansion, filesystem access or reparse resolution.
    private static string? Normalize(string? raw)
    {
        if (raw is not { Length: >= 4 and <= 512 } || !char.IsAsciiLetter(raw[0]) ||
            raw[1] != ':' || raw[2] != '\\')
            return null;

        var value = raw.EndsWith('\\') ? raw[..^1] : raw;
        if (value.Length <= 3)
            return null;
        foreach (var part in value[3..].Split('\\'))
        {
            if (part.Length == 0 || part.StartsWith(' ') || part.EndsWith(' ') || part.EndsWith('.') ||
                part.Any(character => char.IsControl(character) || character is '/' or ':' or '%' or '*' or '?' or
                    '<' or '>' or '|' or '"'))
                return null;
            var stem = part.Split('.', 2)[0].ToUpperInvariant();
            if (stem is "CON" or "PRN" or "AUX" or "NUL" or "CONIN$" or "CONOUT$" ||
                stem.Length == 4 && (stem.StartsWith("COM", StringComparison.Ordinal) ||
                    stem.StartsWith("LPT", StringComparison.Ordinal)) &&
                    (char.IsAsciiDigit(stem[3]) || stem[3] is '¹' or '²' or '³'))
                return null;
        }
        return value;
    }
}
