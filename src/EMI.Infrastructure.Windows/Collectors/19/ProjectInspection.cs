using EMI.Infrastructure.Windows.Security;
using EMI.Abstractions;
using EMI.Domain;

namespace EMI.Infrastructure.Windows.Collectors;

public static class ProjectInspection
{
    [Flags]
    public enum DiscoveryLimit
    {
        None = 0, EntryBudget = 1, DirectoryCandidateLimit = 2, Depth = 4,
        Time = 8, ChildAccessDenied = 16, ChildUnavailable = 32, ScopeExcluded = 64
    }

    public sealed record Batch(string Coverage, IReadOnlyList<WindowsExplicitDataText.Selection> Files)
    {
        public DiscoveryLimit Limits { get; init; }
    }

    public static bool InScope(string folder, IEnumerable<string> roots) =>
        WindowsDataMetadataInventory.TryNormalizeRoot(folder, out var normalized) &&
        normalized == folder && folder.Length > 3 && roots.Any(root =>
            folder.Equals(root, StringComparison.Ordinal) ||
            folder.StartsWith(root.TrimEnd('\\') + "\\", StringComparison.Ordinal));

    public sealed record FolderList(string[] Paths, bool Limited = false, bool Unavailable = false);

    public static FolderList ListFolders(string parent)
    {
        if (!WindowsDataMetadataInventory.TryNormalizeRoot(parent, out var root) || root != parent)
            return new([], Unavailable: true);
        try
        {
            using var boundary = WindowsDirectoryBoundary.OpenApprovedDataRoot(root);
            if (boundary is null) return new([], Unavailable: true);
            return VisibleFolders(root, boundary.ReadEntries(WindowsDataMetadataInventory.DirectoryCandidateBudget));
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException or NotSupportedException or System.Security.SecurityException)
        {
            return new([], Unavailable: true);
        }
    }

    public static FolderList VisibleFolders(string parent, WindowsDirectoryListing listing)
    {
        var folders = listing.Entries.Where(item => item.Attributes.HasFlag(FileAttributes.Directory) &&
                (item.Attributes & (FileAttributes.Hidden | FileAttributes.System | FileAttributes.ReparsePoint)) == 0 &&
                WindowsFileScope.IsSafeComponent(item.Name) && !item.Name.StartsWith('.') &&
                !item.Name.Any(c => char.GetUnicodeCategory(c) == System.Globalization.UnicodeCategory.Format))
            .Select(item => parent.TrimEnd('\\') + "\\" + item.Name)
            .Where(path => InScope(path, [parent]))
            .Order(StringComparer.OrdinalIgnoreCase).ThenBy(path => path, StringComparer.Ordinal).ToArray();
        return new(folders, listing.EntryLimitReached);
    }

    public static Batch Combine(IReadOnlyList<Batch> batches)
    {
        if (batches.Count == 0) return new("CompletedWithinScope", []);
        if (batches.Count == 1) return batches[0];
        var files = new List<WindowsExplicitDataText.Selection>();
        int longest = batches.Max(b => b.Files.Count);
        for (int i = 0; i < longest; i++)
        {
            int before = files.Count;
            foreach (var batch in batches)
            {
                if (i >= batch.Files.Count) continue;
                files.Add(batch.Files[i]);
            }
            if (files.Count == before) break;
        }
        bool complete = batches.All(b => b.Coverage == "CompletedWithinScope");
        return new(complete ? "CompletedWithinScope" : "PartialCoverage", files)
        {
            Limits = batches.Aggregate(DiscoveryLimit.None, (all, batch) => all | batch.Limits)
        };
    }

    public static OperationRequest Request(Guid operation, string folder, IReadOnlyList<string> approvedRoots,
        DataMetadataBudget budget)
    {
        ArgumentNullException.ThrowIfNull(approvedRoots);
        if (operation == Guid.Empty || !budget.IsValid || !InScope(folder, approvedRoots))
            throw new ArgumentException("Expected an explicitly approved project folder and bounded metadata limits.");
        return new(new(operation, "19", ScopedOperation.FileMetadata,
            FormattableString.Invariant($"{folder}|project-discovery|depth={budget.Depth}|seconds={budget.Seconds}|type=metadata")),
            new(OperationBudgetUnit.Items, budget.Entries));
    }

    /// <summary>Metadata-only discovery, authorized independently from the data root inventory and file content.</summary>
    public static Batch DiscoverAuthorized(IScopedOperationAuthorizer authorizer, Guid operation, string folder,
        IReadOnlyList<string> approvedRoots, DataMetadataBudget budget, CancellationToken token) =>
        DiscoverAuthorizedCore(authorizer, operation, folder, approvedRoots, budget, token, Discover);

    internal static Batch DiscoverAuthorizedCore(IScopedOperationAuthorizer authorizer, Guid operation, string folder,
        IReadOnlyList<string> approvedRoots, DataMetadataBudget budget, CancellationToken token,
        Func<string, DataMetadataBudget, CancellationToken, Batch> discover)
    {
        ArgumentNullException.ThrowIfNull(authorizer);
        ArgumentNullException.ThrowIfNull(discover);
        token.ThrowIfCancellationRequested();
        if (!InScope(folder, approvedRoots) || !budget.IsValid || operation == Guid.Empty)
            return new("ScopeRejected", []);
        var audit = authorizer.TryCharge(Request(operation, folder, approvedRoots, budget));
        if (audit.Decision != OperationConsentResult.Approved)
            return new("MetadataConsent" + audit.Decision, []);
        token.ThrowIfCancellationRequested();
        return discover(folder, budget, token);
    }

    private static Batch Discover(string folder, DataMetadataBudget budget, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        if (!InScope(folder, [folder])) return new("ScopeRejected", []);
        var clock = TimeProvider.System;
        long started = clock.GetTimestamp();
        try
        {
            using var boundary = WindowsDirectoryBoundary.OpenApprovedDataRoot(folder);
            if (boundary is null) return new("WindowsVolumeExcluded", []);
            return Select(folder, boundary.ReadEntriesBelow, token, budget, clock, started);
        }
        catch (UnauthorizedAccessException) { return new("AccessDenied", []); }
        catch (IOException) { return new("Unavailable", []); }
        catch (NotSupportedException) { return new("Unsupported", []); }
    }

    public static Batch Select(string folder, Func<string, int, CancellationToken, WindowsDirectoryListing> list,
        CancellationToken token, DataMetadataBudget? budget = null, TimeProvider? timeProvider = null,
        long? startedTimestamp = null)
    {
        token.ThrowIfCancellationRequested();
        var limits = budget ?? DataMetadataBudget.Default;
        if (!InScope(folder, [folder]) || !limits.IsValid) return new("ScopeRejected", []);
        var clock = timeProvider ?? TimeProvider.System;
        long started = startedTimestamp ?? clock.GetTimestamp();
        bool Expired() => clock.GetElapsedTime(started) >= TimeSpan.FromSeconds(limits.Seconds);
        var files = new List<WindowsExplicitDataText.Selection>();
        var pending = new Queue<(string Relative, int Depth)>();
        pending.Enqueue(("", 0));
        DiscoveryLimit limitations = DiscoveryLimit.None;
        Batch Partial(DiscoveryLimit reason) =>
            new("PartialCoverage", files) { Limits = limitations | reason };
        int remaining = limits.Entries;
        while (pending.TryDequeue(out var current))
        {
            token.ThrowIfCancellationRequested();
            if (remaining <= 0) return Partial(DiscoveryLimit.EntryBudget);
            if (Expired()) return Partial(DiscoveryLimit.Time);
            int entryLimit = Math.Min(remaining, WindowsDataMetadataInventory.DirectoryCandidateBudget);
            WindowsDirectoryListing listing;
            try { listing = list(current.Relative, entryLimit, token); }
            catch (Exception ex) when (ex is UnauthorizedAccessException or IOException)
            {
                if (current.Depth == 0) return new(ex is IOException ? "Unavailable" : "AccessDenied", []);
                limitations |= ex is UnauthorizedAccessException
                    ? DiscoveryLimit.ChildAccessDenied : DiscoveryLimit.ChildUnavailable;
                continue;
            }
            if (listing.EntryLimitReached || listing.Entries.Count >= entryLimit)
                limitations |= entryLimit == remaining ? DiscoveryLimit.EntryBudget : DiscoveryLimit.DirectoryCandidateLimit;
            if (Expired()) return Partial(DiscoveryLimit.Time);
            string parent = current.Depth == 0 ? folder : folder + "\\" + current.Relative;
            foreach (var item in listing.Entries.Take(entryLimit).OrderBy(e => e.Name, StringComparer.OrdinalIgnoreCase))
            {
                token.ThrowIfCancellationRequested();
                if (Expired()) return Partial(DiscoveryLimit.Time);
                remaining--;
                if ((item.Attributes & (FileAttributes.Hidden | FileAttributes.System | FileAttributes.ReparsePoint)) != 0 ||
                    !WindowsFileScope.IsSafeComponent(item.Name) || item.Name.StartsWith('.')) continue;
                string path = parent + "\\" + item.Name;
                if (item.Attributes.HasFlag(FileAttributes.Directory))
                {
                    if (item.Name.ToLowerInvariant() is "bin" or "obj" or "node_modules" or "inspectedfiles") continue;
                    if (current.Depth + 1 >= limits.Depth)
                        limitations |= DiscoveryLimit.Depth;
                    else if (!InScope(path, [folder]))
                        limitations |= DiscoveryLimit.ScopeExcluded;
                    else pending.Enqueue((path[(folder.Length + 1)..], current.Depth + 1));
                    continue;
                }
                if (!WindowsExplicitDataText.IsDockerfileName(item.Name) && Path.GetExtension(item.Name).ToLowerInvariant() is not
                    (".json" or ".config" or ".xml" or ".ini" or ".yaml" or ".yml" or ".txt" or ".jsonc" or ".json5" or ".csproj" or ".targets" or ".props" or ".conf" or ".toml" or ".cnf" or ".properties")) continue;
                if (!WindowsExplicitDataText.TrySelect(path, [parent], out var selection) || selection is null)
                {
                    limitations |= DiscoveryLimit.ScopeExcluded;
                    continue;
                }
                files.Add(selection);
            }
        }
        if (Expired()) limitations |= DiscoveryLimit.Time;
        if (remaining == 0) limitations |= DiscoveryLimit.EntryBudget;
        return limitations == DiscoveryLimit.None ? new("CompletedWithinScope", files) : Partial(DiscoveryLimit.None);
    }
}
