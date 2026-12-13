using System.Globalization;
using EMI.Abstractions;
using EMI.Domain;
using EMI.Infrastructure.Windows.Security;

namespace EMI.Infrastructure.Windows.Collectors;

/// <summary>Discovers lexical log-file candidates from immediate metadata in one approved local directory.
/// Neither file contents nor child directories are opened. Categories are declarations, not runtime proof.</summary>
public sealed class WindowsLogDirectoryCollector : ICollector
{
    public const int MaximumEntries = 256;
    private const string Summary = "Approved local directory metadata and lexical log candidates only; no file content, recursion or active framework verification.";
    private readonly OperationRequest request;
    private readonly ApplicationLogSourceKind kind;
    private readonly DateTimeOffset expires;
    private readonly IScopedOperationAuthorizer authorizer;
    private readonly TimeProvider clock;
    private readonly Func<string, CancellationToken, WindowsDirectoryListing> list;
    private readonly Func<bool> supported;
    private readonly Func<string, IReadOnlyList<string>, Collection, CancellationToken, Task<Collection>>? compare;

    public WindowsLogDirectoryCollector(Guid scope, string root, ApplicationLogSourceKind kind,
        DateTimeOffset expires, IScopedOperationAuthorizer authorizer, TimeProvider clock,
        Func<string, IReadOnlyList<string>, Collection, CancellationToken, Task<Collection>>? compare = null)
        : this(scope, root, kind, expires, authorizer, clock, Read, OperatingSystem.IsWindows, compare) { }

    internal WindowsLogDirectoryCollector(Guid scope, string root, ApplicationLogSourceKind kind,
        DateTimeOffset expires, IScopedOperationAuthorizer authorizer, TimeProvider clock,
        Func<string, CancellationToken, WindowsDirectoryListing> list, Func<bool> supported,
        Func<string, IReadOnlyList<string>, Collection, CancellationToken, Task<Collection>>? compare = null)
    {
        if (!Enum.IsDefined(kind)) throw new ArgumentException("Expected a recognized declared category.", nameof(kind));
        request = CreateRequest(scope, root);
        this.kind = kind;
        this.expires = expires;
        this.authorizer = authorizer ?? throw new ArgumentNullException(nameof(authorizer));
        this.clock = clock ?? throw new ArgumentNullException(nameof(clock));
        this.list = list ?? throw new ArgumentNullException(nameof(list));
        this.supported = supported ?? throw new ArgumentNullException(nameof(supported));
        this.compare = compare;
    }

    public CollectorDescriptor Descriptor { get; } = new("16", "Application logs");

    public static OperationRequest CreateRequest(Guid scope, string root)
    {
        if (scope == Guid.Empty || string.IsNullOrWhiteSpace(root) ||
            !WindowsFileScope.TryNormalizeRoot(root, out var path) || path.Length <= 3)
            throw new ArgumentException("Expected a specific local application log directory.");
        return new(new(scope, "16", ScopedOperation.FileMetadata, path), new(OperationBudgetUnit.Items, MaximumEntries));
    }

    public async Task<Collection> CollectAsync(CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        var started = clock.GetUtcNow();
        if (started >= expires || authorizer.TryCharge(request).Decision != OperationConsentResult.Approved)
            return new Collection(RunStatus.Skipped, Summary, [], "LogDirectoryNotApproved");
        token.ThrowIfCancellationRequested();
        if (!supported())
            return new Collection(RunStatus.NotSupported, Summary, [], "LogDirectoryUnsupported");
        var before = clock.GetUtcNow();
        if (before < started || before >= expires)
            return new Collection(RunStatus.Partial, Summary, [], "LogDirectoryApprovalExpired");

        WindowsDirectoryListing listing;
        try { listing = list(request.Scope.ResourceId, token); }
        catch (UnauthorizedAccessException)
        { return new Collection(RunStatus.Partial, Summary, [], "LogDirectoryAccessDenied"); }
        catch (IOException)
        { return new Collection(RunStatus.Partial, Summary, [], "LogDirectoryUnavailable"); }

        token.ThrowIfCancellationRequested();
        var completed = clock.GetUtcNow();
        if (completed < before || completed >= expires)
            return new Collection(RunStatus.Partial, Summary, [], "LogDirectoryApprovalExpired");
        if (listing.Entries.Count > MaximumEntries)
            return new Collection(RunStatus.Partial, Summary, [], "LogDirectoryBudgetExceeded");

        int observed = 0, configured = 0, framework = 0, rolled = 0, excluded = 0;
        int dated = 0, numbered = 0, compressed = 0;
        int baseNameInRolledDirectory = 0;
        var seen = new HashSet<string>(StringComparer.Ordinal);
        bool invalid = false;
        List<string>? eligible = compare is null ? null : [];
        foreach (var item in listing.Entries)
        {
            token.ThrowIfCancellationRequested();
            if (++observed > MaximumEntries)
                return new Collection(RunStatus.Partial, Summary, [], "LogDirectoryBudgetExceeded");
            if (!WindowsFileScope.IsSafeComponent(item.Name) || !seen.Add(item.Name))
            { excluded++; invalid = true; continue; }
            if ((item.Attributes & (FileAttributes.Directory | FileAttributes.ReparsePoint | FileAttributes.Device)) != 0)
            { excluded++; continue; }

            eligible?.Add(item.Name);
            var (pattern, compression) = ClassifyRolledName(item.Name);
            if (pattern != RollPattern.None)
            {
                rolled++;
                if (pattern == RollPattern.Date) dated++;
                if (pattern == RollPattern.Number) numbered++;
                if (compression) compressed++;
            }
            else if (item.Name.EndsWith(".log", StringComparison.OrdinalIgnoreCase))
            {
                if (kind == ApplicationLogSourceKind.Configured) configured++;
                else if (kind == ApplicationLogSourceKind.Framework) framework++;
                else baseNameInRolledDirectory++;
            }
        }
        if (observed != listing.Entries.Count)
            return new Collection(RunStatus.Partial, Summary, [], "LogDirectoryInvalidEvidence");
        var finished = clock.GetUtcNow();
        if (finished < completed || finished >= expires)
            return new Collection(RunStatus.Partial, Summary, [], "LogDirectoryApprovalExpired");

        bool bounded = listing.EntryLimitReached || observed == MaximumEntries;
        bool partial = bounded || invalid;
        var rows = new List<Observation>();
        Add("declaredDirectoryCategory", kind.ToString(), "Configured");
        Add("directoryCoverage", bounded ? "EntryLimitReached" : invalid ? "Partial" : "Complete", "Observed");
        Add("observedEntryCount", observed);
        Add("excludedEntryCount", excluded);
        Add("configuredCandidateCount", configured);
        Add("frameworkCandidateCount", framework);
        Add("rolledCandidateCount", rolled);
        if (kind == ApplicationLogSourceKind.Rolled)
            Add("baseLogNameInRolledDirectoryCount", baseNameInRolledDirectory);
        Add("datedRolloverNameCount", dated);
        Add("numberedRolloverNameCount", numbered);
        Add("compressedRolloverNameCount", compressed);
        var result = new Collection(partial ? RunStatus.Partial : RunStatus.Success, Summary, rows.AsReadOnly());
        if (compare is null || eligible is null) return result;
        var compared = await compare(request.Scope.ResourceId, eligible.AsReadOnly(), result, token).ConfigureAwait(false);
        token.ThrowIfCancellationRequested();
        var comparedAt = clock.GetUtcNow();
        if (comparedAt < finished)
            return new Collection(RunStatus.Partial, Summary, [], "LogDirectoryClockRegressed");
        if (comparedAt >= expires)
        {
            // The aggregate directory sample was accepted inside the original window.
            // Discard the late correlation, including any inferred match or absence.
            var expiry = new Observation("logs.approvedDirectoryConfiguration", "directoryConfigurationCoverage",
                "ComparisonApprovalExpired", "Approved directory metadata and lexical naming rules",
                finished.ToUniversalTime(), EvidenceType: "Inferred", Classification: DataClassification.Restricted);
            return result with
            {
                Status = RunStatus.Partial,
                Coverage = Summary + " The optional configuration comparison exceeded its approval window.",
                Observations = [.. result.Observations, expiry],
                ErrorCode = "LogDirectoryApprovalExpired"
            };
        }
        return compared;

        void Add(string field, object value, string evidence = "Inferred") =>
            rows.Add(new("logs.approvedDirectory", field, value, "Approved directory metadata and lexical naming rules",
                finished.ToUniversalTime(), Unit: value is int ? "count" : null, EvidenceType: evidence,
                Classification: DataClassification.Restricted));
    }

    private enum RollPattern { None, Date, Number, CompressionOnly }

    private static (RollPattern Pattern, bool Compressed) ClassifyRolledName(string name)
    {
        int marker = name.LastIndexOf(".log", StringComparison.OrdinalIgnoreCase);
        if (marker <= 0) return default;
        ReadOnlySpan<char> tail = name.AsSpan(marker + 4);
        bool gzip = tail.EndsWith(".gz", StringComparison.OrdinalIgnoreCase);
        bool compressed = gzip || tail.EndsWith(".zip", StringComparison.OrdinalIgnoreCase);
        if (tail.IsEmpty || (compressed && tail.Length == (gzip ? 3 : 4)))
        {
            // Require a separator and an actual calendar date before .log or .log.{gz,zip}.
            var stem = name.AsSpan(0, marker);
            if (HasDatedStem(stem, 8) || HasDatedStem(stem, 10))
                return (RollPattern.Date, compressed);
            if (HasNumberedStem(stem))
                return (RollPattern.Number, compressed);
            return compressed ? (RollPattern.CompressionOnly, true) : default;
        }
        if (compressed) tail = tail[..^(gzip ? 3 : 4)];
        bool separated = !tail.IsEmpty && tail[0] == '.';
        if (separated) tail = tail[1..];
        if (IsRolloverDate(tail))
            return (RollPattern.Date, compressed);
        if (separated && tail.Length is > 0 and <= 16)
        {
            foreach (char digit in tail)
                if (!char.IsAsciiDigit(digit)) return default;
            return (RollPattern.Number, compressed);
        }
        return default;
    }

    private static bool HasDatedStem(ReadOnlySpan<char> stem, int dateLength)
    {
        int start = stem.Length - dateLength;
        return start > 1 && stem[start - 1] is ('-' or '_' or '.') && IsRolloverDate(stem[start..]);
    }

    private static bool HasNumberedStem(ReadOnlySpan<char> stem)
    {
        // Serilog's documented size rolling suffix is of the form _001. This is a lexical hint, not a framework assignment.
        // https://github.com/serilog-archive/serilog-sinks-file#rolling-policies
        int separator = stem.LastIndexOf('_');
        if (separator <= 0) return false;
        var sequence = stem[(separator + 1)..];
        if (sequence.Length is < 3 or > 6) return false;
        bool positive = false;
        foreach (char digit in sequence)
        {
            if (!char.IsAsciiDigit(digit)) return false;
            positive |= digit != '0';
        }
        return positive;
    }

    private static bool IsRolloverDate(ReadOnlySpan<char> value) =>
        value.Length is 8 or 10 && DateOnly.TryParseExact(value,
            value.Length == 8 ? "yyyyMMdd" : "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.None, out _);

    private static WindowsDirectoryListing Read(string path, CancellationToken token)
    {
        using var root = WindowsDirectoryBoundary.OpenApprovedRoot(path);
        return root.ReadEntries(MaximumEntries, token);
    }
}
