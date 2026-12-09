using CultureInfo = System.Globalization.CultureInfo;
using EMI.Abstractions;
using EMI.Domain;
using EMI.Infrastructure.Windows.Security;

namespace EMI.Infrastructure.Windows.Collectors;

public enum StartupFolderScope { CurrentUser, Machine }

public sealed record StartupFolderSummary(StartupFolderScope Scope, int EntriesObserved, int ShortcutFiles,
    int InternetShortcutFiles, int OtherFiles, int Directories, int ReparseEntries, bool EntryLimitReached);

public sealed record AuthorizedStartupFolderSummary(OperationConsentAudit Audit, StartupFolderSummary? Summary);

/// <summary>Reads aggregate, immediate metadata only within one exactly approved local Startup fixture scope.</summary>
public static class WindowsStartupMetadataReader
{
    public const int MaximumEntries = 256;

    public static OperationRequest CreateRequest(Guid scanId, StartupFolderScope scope, string root, int limit) =>
        BuildRequest(scanId, scope, root, limit).Request;

    public static AuthorizedStartupFolderSummary Read(IScopedOperationAuthorizer authorizer, Guid scanId,
        StartupFolderScope scope, string root, int limit, CancellationToken token)
    {
        ArgumentNullException.ThrowIfNull(authorizer);
        token.ThrowIfCancellationRequested();
        var (canonicalRoot, request) = BuildRequest(scanId, scope, root, limit);
        var audit = authorizer.TryCharge(request);
        if (audit.Decision != OperationConsentResult.Approved)
            return new(audit, null);

        token.ThrowIfCancellationRequested();
        using var directory = WindowsDirectoryBoundary.OpenApprovedRoot(canonicalRoot);
        var sample = directory.ReadEntries(limit, token);
        int shortcut = 0, url = 0, other = 0, folders = 0, reparse = 0;
        foreach (var entry in sample.Entries)
        {
            token.ThrowIfCancellationRequested();
            if ((entry.Attributes & FileAttributes.ReparsePoint) != 0)
                reparse++;
            else if ((entry.Attributes & FileAttributes.Directory) != 0)
                folders++;
            else
            {
                string extension = Path.GetExtension(entry.Name);
                if (string.Equals(extension, ".lnk", StringComparison.OrdinalIgnoreCase))
                    shortcut++;
                else if (string.Equals(extension, ".url", StringComparison.OrdinalIgnoreCase))
                    url++;
                else
                    other++;
            }
        }
        // The labels refer only to observed extensions. File names, actions and contents are not read into the result.
        return new(audit, new(scope, sample.Entries.Count, shortcut, url, other, folders, reparse, sample.EntryLimitReached));
    }

    private static (string Root, OperationRequest Request) BuildRequest(Guid scanId, StartupFolderScope scope,
        string root, int limit)
    {
        if (scanId == Guid.Empty || !Enum.IsDefined(scope) || limit is < 1 or > MaximumEntries)
            throw new ArgumentException("Expected a recognized Startup scope, scan and bounded entry count.");
        if (!WindowsFileScope.TryNormalizeRoot(root, out var canonicalRoot))
            throw new ArgumentException("Expected an explicit local Windows root.", nameof(root));

        // "|" is prohibited in Windows paths, so the declared user/machine scope is unambiguous.
        var resource = string.Create(CultureInfo.InvariantCulture, $"{canonicalRoot}|startup={scope}");
        return (canonicalRoot, new(new(scanId, "21", ScopedOperation.FileMetadata, resource),
            new(OperationBudgetUnit.Items, limit)));
    }
}
