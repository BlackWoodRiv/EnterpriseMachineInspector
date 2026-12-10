namespace EMI.Domain;

/// <summary>Limits for a single explicitly confirmed batch of project-folder text files.</summary>
public static class ExplicitTextSelectionLimits
{
    public const int MaximumFolders = 64;
    public const int MaximumFiles = 64;
    public const int MaximumFileBytes = 100 * 1024;
}
