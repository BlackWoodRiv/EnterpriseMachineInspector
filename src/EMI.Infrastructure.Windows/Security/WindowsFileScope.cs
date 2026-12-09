using System.Diagnostics.CodeAnalysis;

namespace EMI.Infrastructure.Windows.Security;

public static class WindowsFileScope
{
    /// <summary>
    /// Builds a lexical resource identifier from an approved drive path and a relative
    /// descendant. Components retain case because Windows directories may be case-sensitive.
    /// The I/O adapter still needs to verify the resolved volume and prevent reparse traversal.
    /// </summary>
    public static bool TryCreateResourceId(string approvedRoot, string relativePath,
        [NotNullWhen(true)] out string? resourceId)
    {
        resourceId = null;
        string child = relativePath.Replace('/', '\\');
        if (!TryNormalizeRoot(approvedRoot, out var root) || !HasOnlySafeComponents(child))
            return false;

        resourceId = root.EndsWith('\\') ? root + child : $@"{root}\{child}";
        return true;
    }

    internal static bool TryNormalizeRoot(string approvedRoot, [NotNullWhen(true)] out string? normalizedRoot)
    {
        normalizedRoot = null;
        string root = approvedRoot.Replace('/', '\\');
        if (root.Length < 3 || !char.IsAsciiLetter(root[0]) || root[1] != ':' || root[2] != '\\' ||
            root.Contains(@"\\", StringComparison.Ordinal))
            return false;

        string rootComponents = root[3..].TrimEnd('\\');
        if (rootComponents.Length > 0 && !HasOnlySafeComponents(rootComponents))
            return false;

        normalizedRoot = char.ToUpperInvariant(root[0]) + root[1..3] + rootComponents;
        return true;
    }

    private static bool HasOnlySafeComponents(string path) =>
        path.Split('\\').All(IsSafeComponent);

    internal static bool IsSafeComponent(string component)
    {
        if (component.Length == 0 || char.IsWhiteSpace(component[0]) ||
            component[^1] is '.' or ' ' || component.Any(char.IsControl) ||
            component.IndexOfAny(['<', '>', ':', '"', '|', '?', '*', '/', '\\']) >= 0)
            return false;

        int dot = component.IndexOf('.');
        string stem = (dot < 0 ? component : component[..dot]).TrimEnd(' ').ToUpperInvariant();
        if (stem is "CON" or "PRN" or "AUX" or "NUL" or "CONIN$" or "CONOUT$" or "CLOCK$")
            return false;

        // Win32 also recognizes superscript 1, 2 and 3 in COM and LPT device aliases.
        return !(stem.Length == 4 && stem[..3] is ("COM" or "LPT") &&
            stem[3] is >= '0' and <= '9' or '¹' or '²' or '³');
    }
}
