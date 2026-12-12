namespace EMI.Domain;

/// <summary>Limits for a single explicitly confirmed batch of project-folder text files.</summary>
public static class ExplicitTextSelectionLimits
{
    public const int MaximumFolders = 64;
    public const int MaximumFiles = 64;
    // Automatic project discovery is bounded by the existing root and traversal budgets, not the explicit batch size.
    public const int MaximumProjectFolders = 4;
    public const int MaximumProjectEntriesPerFolder = 20_000;
    public const int MaximumProjectReportFiles = MaximumProjectFolders * MaximumProjectEntriesPerFolder;
    public const int MaximumFileBytes = 100 * 1024;
    public const int MaximumProjectFileBytes = 100 * 1024 * 1024;
}
