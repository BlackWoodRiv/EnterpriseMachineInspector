using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using EMI.Abstractions;
using EMI.Domain;

namespace EMI.Infrastructure.Windows.Collectors;

/// <summary>Read-only task-folder coverage for an exact, previously approved local folder tree.
/// Does not read task names, definitions, principals, actions or invoke tasks.</summary>
public sealed class ApprovedTaskFolderCollector : ICollector
{
    internal const int MaximumFolders = 128;
    internal const int MaximumDepth = 16;
    private const int MaximumTaskCount = 100_000;
    private readonly string root;
    private readonly string[] paths;
    private readonly int maximumDepth;
    private readonly DateTimeOffset startsAt;
    private readonly DateTimeOffset expiresAt;
    private readonly TimeProvider clock;
    private readonly Func<bool> supported;
    private readonly Func<string, CancellationToken, FolderEvidence> probe;

    /// <summary>The caller must establish trusted approval for each exact local folder before
    /// constructing the collector. No additional children are discovered or opened.</summary>
    public ApprovedTaskFolderCollector(string approvedRoot, IReadOnlyCollection<string> approvedFolders,
        int maximumDepth, DateTimeOffset approvedAt, DateTimeOffset expiresAt)
        : this(approvedRoot, approvedFolders, maximumDepth, approvedAt, expiresAt,
            TimeProvider.System, OperatingSystem.IsWindows, ReadLocal) { }

    internal ApprovedTaskFolderCollector(string approvedRoot, IReadOnlyCollection<string> approvedFolders,
        int maximumDepth, DateTimeOffset approvedAt, DateTimeOffset expiresAt, TimeProvider clock,
        Func<bool> supported, Func<string, CancellationToken, FolderEvidence> probe)
    {
        ArgumentNullException.ThrowIfNull(approvedFolders);
        if (!ValidPath(approvedRoot) || approvedFolders.Count is < 1 or > MaximumFolders ||
            maximumDepth is < 0 or > MaximumDepth || approvedAt == default || expiresAt <= approvedAt)
            throw new ArgumentException("Invalid approved task folder scope.");
        var selected = approvedFolders.Take(MaximumFolders + 1).ToArray();
        if (selected.Length != approvedFolders.Count || selected.Any(path => !ValidPath(path)) ||
            selected.Distinct(StringComparer.OrdinalIgnoreCase).Count() != selected.Length)
            throw new ArgumentException("Invalid approved task folder selection.");
        var set = selected.ToHashSet(StringComparer.OrdinalIgnoreCase);
        if (!set.Contains(approvedRoot) || selected.Any(path =>
            !path.Equals(approvedRoot, StringComparison.OrdinalIgnoreCase) &&
            (!path.StartsWith(approvedRoot + "\\", StringComparison.OrdinalIgnoreCase) ||
                !set.Contains(Parent(path)))))
            throw new ArgumentException("Approved folders must form a connected exact tree.");
        root = approvedRoot;
        paths = selected.OrderBy(path => path.Count(c => c == '\\'))
            .ThenBy(path => path, StringComparer.OrdinalIgnoreCase).ToArray();
        this.maximumDepth = maximumDepth;
        startsAt = approvedAt;
        this.expiresAt = expiresAt;
        this.clock = clock;
        this.supported = supported;
        this.probe = probe;
    }

    public CollectorDescriptor Descriptor { get; } = new("20", "Scheduled tasks");

    public Task<Collection> CollectAsync(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        const string guidance = "Approved local folder metadata only. Hidden count is the difference of two separate scheduler counts, not an atomic snapshot. No tasks executed.";
        if (!supported())
            return Task.FromResult(new Collection(RunStatus.NotSupported, guidance, []));
        var last = clock.GetUtcNow();
        if (last < startsAt || last >= expiresAt)
            return Task.FromResult(new Collection(RunStatus.Skipped, guidance, [], "TaskFolderScopeNotApproved"));

        var traversed = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        int visible = 0, denied = 0, unavailable = 0, cut = 0, blocked = 0, hiddenUnknown = 0;
        long visibleTasks = 0, hiddenDifference = 0;
        foreach (var path in paths)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var before = clock.GetUtcNow();
            if (before < last || before >= expiresAt)
                return Expired();
            int depth = path.Count(c => c == '\\') - root.Count(c => c == '\\');
            if (depth > maximumDepth) { cut++; continue; }
            if (depth > 0 && !traversed.Contains(Parent(path))) { blocked++; continue; }

            FolderEvidence evidence;
            try { evidence = probe(path, cancellationToken); }
            catch (UnauthorizedAccessException) { evidence = new("AccessDenied"); }
            catch (IOException) { evidence = new("Unavailable"); }
            catch (NotSupportedException) { evidence = new("Unavailable"); }
            cancellationToken.ThrowIfCancellationRequested();
            var after = clock.GetUtcNow();
            if (after < before || after >= expiresAt)
                return Expired();
            last = after;

            if (evidence.Status == "AccessDenied") { denied++; continue; }
            if (evidence.Status != "Visible") { unavailable++; continue; }
            visible++;
            traversed.Add(path);
            if (evidence.VisibleCount is not (>= 0 and <= MaximumTaskCount) ||
                evidence.IncludingHiddenCount is not (>= 0 and <= MaximumTaskCount) ||
                evidence.IncludingHiddenCount < evidence.VisibleCount)
            {
                hiddenUnknown++;
                continue;
            }
            visibleTasks += evidence.VisibleCount.Value;
            hiddenDifference += evidence.IncludingHiddenCount.Value - evidence.VisibleCount.Value;
        }

        cancellationToken.ThrowIfCancellationRequested();
        var finished = clock.GetUtcNow();
        if (finished < last || finished >= expiresAt) return Expired();
        bool complete = denied + unavailable + cut + blocked + hiddenUnknown == 0;
        var rows = new List<Observation>();
        Add("approvedFolderCount", paths.Length);
        Add("visibleFolderCount", visible);
        Add("accessDeniedFolderCount", denied);
        Add("unavailableFolderCount", unavailable);
        Add("depthLimitedFolderCount", cut);
        Add("blockedDescendantCount", blocked);
        Add("hiddenCountUnavailableFolderCount", hiddenUnknown);
        Add("foldersWithComparableTaskCounts", visible - hiddenUnknown);
        Add("sampleVisibleTaskCount", visible > hiddenUnknown ? visibleTasks : null);
        Add("sampleHiddenTaskCountDifference", visible > hiddenUnknown ? hiddenDifference : null);
        return Task.FromResult(new Collection(complete ? RunStatus.Success : RunStatus.Partial, guidance, rows.AsReadOnly()));

        Task<Collection> Expired() => Task.FromResult(new Collection(RunStatus.Partial, guidance, [], "TaskFolderScopeExpired"));
        void Add(string field, object? value) => rows.Add(new("task.approvedFolderCoverage", field, value,
            "Approved local Task Scheduler folder metadata", finished.ToUniversalTime(), "count",
            ValueStatus: value is null ? "Unresolved" : "Present", EvidenceType: "Inferred",
            Classification: DataClassification.Restricted));
    }

    private static bool ValidPath(string? path) => path is { Length: > 1 and <= 512 } && path[0] == '\\' &&
        path[1..].Split('\\').All(segment => segment.Length > 0 && segment.Trim() == segment &&
            segment is not "." and not ".." && !segment.Any(c => char.IsControl(c) || c is '/' or ':' or '*' or '?' or '"' or '<' or '>' or '|'));

    private static string Parent(string path) => path[..path.LastIndexOf('\\')];

    private static FolderEvidence ReadLocal(string path, CancellationToken token)
    {
        if (!OperatingSystem.IsWindows()) return new("Unavailable");
        return ReadWindows(path, token);
    }

    [SupportedOSPlatform("windows")]
    private static FolderEvidence ReadWindows(string path, CancellationToken token)
    {
        object? service = null, folder = null, visible = null, all = null;
        try
        {
            token.ThrowIfCancellationRequested();
            var type = Type.GetTypeFromProgID("Schedule.Service");
            if (type is null) return new("Unavailable");
            service = Activator.CreateInstance(type);
            if (service is null) return new("Unavailable");
            ((dynamic)service).Connect();
            token.ThrowIfCancellationRequested();
            folder = ((dynamic)service).GetFolder(path);
            if (!string.Equals((string)((dynamic)folder!).Path, path, StringComparison.OrdinalIgnoreCase))
                return new("Unavailable");
            try
            {
                token.ThrowIfCancellationRequested();
                visible = ((dynamic)folder).GetTasks(0);
                int normal = ((dynamic)visible!).Count;
                token.ThrowIfCancellationRequested();
                all = ((dynamic)folder).GetTasks(1);
                int includingHidden = ((dynamic)all!).Count;
                return new("Visible", normal, includingHidden);
            }
            catch (COMException) { return new("Visible"); }
            catch (UnauthorizedAccessException) { return new("Visible"); }
        }
        catch (UnauthorizedAccessException) { return new("AccessDenied"); }
        catch (COMException ex)
        {
            return new(unchecked((uint)ex.ErrorCode) == 0x80070005 ? "AccessDenied" : "Unavailable");
        }
        catch (Microsoft.CSharp.RuntimeBinder.RuntimeBinderException) { return new("Unavailable"); }
        finally
        {
            Release(all); Release(visible); Release(folder); Release(service);
        }

        static void Release(object? value)
        {
            if (value is not null && Marshal.IsComObject(value)) Marshal.ReleaseComObject(value);
        }
    }

    internal sealed record FolderEvidence(string Status, int? VisibleCount = null, int? IncludingHiddenCount = null);
}
