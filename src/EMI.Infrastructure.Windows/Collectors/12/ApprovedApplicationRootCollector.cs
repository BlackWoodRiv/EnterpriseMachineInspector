using EMI.Abstractions;
using EMI.Domain;
using EMI.Infrastructure.Windows.Security;

namespace EMI.Infrastructure.Windows.Collectors;

/// <summary>Metadata-only discovery in exact approved local roots. Distinct paired .NET
/// deployment marker stems are candidates, not verified installations or running applications.</summary>
public sealed class ApprovedApplicationRootCollector : ICollector
{
    public const int MaximumRoots = 8;
    public const int MaximumEntries = 128;
    private readonly string[] roots;
    private readonly int duplicates;
    private readonly Guid operation;
    private readonly IScopedOperationAuthorizer authorizer;
    private readonly TimeProvider clock;
    private readonly Func<bool> supported;
    private readonly Func<string, CancellationToken, WindowsDirectoryListing> read;

    public ApprovedApplicationRootCollector(Guid operation, IReadOnlyList<string> approvedRoots,
        IScopedOperationAuthorizer authorizer, TimeProvider clock)
        : this(operation, approvedRoots, authorizer, clock, OperatingSystem.IsWindows, ReadLocal) { }

    internal ApprovedApplicationRootCollector(Guid operation, IReadOnlyList<string> approvedRoots,
        IScopedOperationAuthorizer authorizer, TimeProvider clock, Func<bool> supported,
        Func<string, CancellationToken, WindowsDirectoryListing> read)
    {
        ArgumentNullException.ThrowIfNull(approvedRoots);
        ArgumentNullException.ThrowIfNull(authorizer);
        ArgumentNullException.ThrowIfNull(clock);
        if (operation == Guid.Empty || approvedRoots.Count is < 1 or > MaximumRoots)
            throw new ArgumentException("Expected a bounded approved root list.");
        var selected = approvedRoots.Take(MaximumRoots + 1).Select(Normalize).ToArray();
        if (selected.Length != approvedRoots.Count || selected.Length > MaximumRoots)
            throw new ArgumentException("Invalid approved root list.");
        // Preserve component case because Windows directories can be case-sensitive.
        roots = selected.Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal).ToArray();
        duplicates = selected.Length - roots.Length;
        this.operation = operation;
        this.authorizer = authorizer;
        this.clock = clock;
        this.supported = supported;
        this.read = read;
    }

    public CollectorDescriptor Descriptor { get; } = new("12", "Application discovery");

    public static OperationRequest Request(Guid operation, string root)
    {
        if (operation == Guid.Empty)
            throw new ArgumentException("Expected an operation identity.");
        return new(new(operation, "12", ScopedOperation.FileMetadata,
            Normalize(root) + "|application-root-markers"), new(OperationBudgetUnit.Items, MaximumEntries));
    }

    private static string Normalize(string root)
    {
        if (root is null || !WindowsIisFolderMetadataReader.TryNormalize(root, out var normalized))
            throw new ArgumentException("Expected an exact local non-volume-root directory.");
        return normalized;
    }

    public Task<Collection> CollectAsync(CancellationToken cancellationToken)
    {
        const string guidance = "Approved immediate directory metadata only. Paired .NET marker stems are deployment candidates, not proof of installation or runtime. No file contents, execution or recursive traversal.";
        cancellationToken.ThrowIfCancellationRequested();
        if (!supported())
            return Task.FromResult(new Collection(RunStatus.NotSupported, guidance, []));
        int observed = 0, partial = 0, denied = 0, unavailable = 0, unauthorized = 0;
        int candidateCount = 0, multiple = 0, unpaired = 0, reparse = 0, collisions = 0;
        var rows = new List<Observation>();
        for (int i = 0; i < roots.Length; i++)
        {
            cancellationToken.ThrowIfCancellationRequested();
            string entity = FormattableString.Invariant($"applicationDiscovery.approvedRoot:{i + 1}");
            if (authorizer.TryCharge(Request(operation, roots[i])).Decision != OperationConsentResult.Approved)
            {
                unauthorized++;
                Add(entity, "rootCoverage", "NotAuthorized");
                continue;
            }

            try
            {
                cancellationToken.ThrowIfCancellationRequested();
                var sample = Summarize(read(roots[i], cancellationToken), cancellationToken);
                observed++;
                if (sample.Partial) partial++;
                candidateCount += sample.Paired;
                if (sample.Paired > 1) multiple++;
                unpaired += sample.Unpaired;
                reparse += sample.ReparseSkipped;
                collisions += sample.AmbiguousStems;
                Add(entity, "rootCoverage", sample.Partial ? "Partial" : "Observed");
                Add(entity, "pairedDeploymentCandidateCount", sample.Paired, "count");
                Add(entity, "unpairedMarkerStemCount", sample.Unpaired, "count");
                Add(entity, "ambiguousMarkerStemCount", sample.AmbiguousStems, "count");
                Add(entity, "skippedReparseEntryCount", sample.ReparseSkipped, "count");
            }
            catch (UnauthorizedAccessException)
            {
                denied++;
                Add(entity, "rootCoverage", "AccessDenied");
            }
            catch (Exception ex) when (ex is IOException or NotSupportedException)
            {
                unavailable++;
                Add(entity, "rootCoverage", "UnavailableOrUnsafePath");
            }
        }
        cancellationToken.ThrowIfCancellationRequested();
        const string coverage = "applicationDiscovery.approvedRootCoverage";
        Add(coverage, "approvedRootCount", roots.Length, "count");
        Add(coverage, "duplicateApprovedRootCount", duplicates, "count");
        Add(coverage, "observedRootCount", observed, "count");
        Add(coverage, "partialRootCount", partial, "count");
        Add(coverage, "accessDeniedRootCount", denied, "count");
        Add(coverage, "unavailableRootCount", unavailable, "count");
        Add(coverage, "unauthorizedRootCount", unauthorized, "count");
        Add(coverage, "pairedDeploymentCandidateCount", candidateCount, "count");
        Add(coverage, "rootsWithMultipleDeploymentCandidates", multiple, "count");
        Add(coverage, "unpairedMarkerStemCount", unpaired, "count");
        Add(coverage, "ambiguousMarkerStemCount", collisions, "count");
        Add(coverage, "skippedReparseEntryCount", reparse, "count");
        return Task.FromResult(new Collection(partial + denied + unavailable + unauthorized == 0
            ? RunStatus.Success : RunStatus.Partial, guidance, rows.AsReadOnly()));

        void Add(string entity, string field, object value, string? unit = null) =>
            rows.Add(new(entity, field, value, "Scoped immediate directory metadata; .NET deployment marker pairing",
                clock.GetUtcNow().ToUniversalTime(), Unit: unit, EvidenceType: "Inferred",
                Classification: DataClassification.Restricted));
    }

    internal static MarkerSummary Summarize(WindowsDirectoryListing listing, CancellationToken token)
    {
        var stems = new Dictionary<string, (int Runtime, int Deps)>(StringComparer.Ordinal);
        // Case variants must not merge two applications on a case-sensitive directory.
        var entries = listing.Entries.Take(MaximumEntries + 1).ToArray();
        int reparse = 0, unsafeNames = 0;
        foreach (var entry in entries.Take(MaximumEntries))
        {
            token.ThrowIfCancellationRequested();
            if ((entry.Attributes & FileAttributes.ReparsePoint) != 0) { reparse++; continue; }
            if ((entry.Attributes & FileAttributes.Directory) != 0) continue;
            if (!WindowsFileScope.IsSafeComponent(entry.Name)) { unsafeNames++; continue; }
            const string runtimeSuffix = ".runtimeconfig.json", depsSuffix = ".deps.json";
            bool runtime = entry.Name.EndsWith(runtimeSuffix, StringComparison.OrdinalIgnoreCase);
            bool deps = entry.Name.EndsWith(depsSuffix, StringComparison.OrdinalIgnoreCase);
            if (!runtime && !deps) continue;
            string stem = entry.Name[..^(runtime ? runtimeSuffix.Length : depsSuffix.Length)];
            if (!WindowsFileScope.IsSafeComponent(stem)) { unsafeNames++; continue; }
            var count = stems.GetValueOrDefault(stem);
            stems[stem] = runtime ? (count.Runtime + 1, count.Deps) : (count.Runtime, count.Deps + 1);
        }
        int paired = stems.Values.Count(c => c is (1, 1));
        int ambiguous = stems.Values.Count(c => c.Runtime > 1 || c.Deps > 1);
        int unpaired = stems.Count - paired - ambiguous;
        return new(paired, unpaired, ambiguous, reparse,
            listing.EntryLimitReached || entries.Length >= MaximumEntries || reparse > 0 || unsafeNames > 0 || ambiguous > 0);
    }

    private static WindowsDirectoryListing ReadLocal(string root, CancellationToken token)
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException();
        using var boundary = WindowsDirectoryBoundary.OpenApprovedRoot(root);
        return boundary.ReadEntries(MaximumEntries, token);
    }

    internal sealed record MarkerSummary(int Paired, int Unpaired, int AmbiguousStems, int ReparseSkipped, bool Partial);
}
