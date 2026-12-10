using System.Globalization;
using System.Runtime.CompilerServices;
using System.Security;
using EMI.Infrastructure.Windows.Collectors;

[assembly: InternalsVisibleTo("EMI.Tests")]

internal static class DataDrivePicker
{
    internal static string[] ReadCandidates()
    {
        if (!OperatingSystem.IsWindows()) return [];
        try
        {
            string windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
            string? systemRoot = Path.GetPathRoot(windows);
            // List root letters and drive type only. No readiness, size, label, directory or file reads.
            return SelectCandidates(DriveInfo.GetDrives().Select(drive => (drive.Name, drive.DriveType)), systemRoot);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or SecurityException or ArgumentException)
        {
            return []; // The operator can still enter an explicit path.
        }
    }

    internal static string[] SelectCandidates(IEnumerable<(string Name, DriveType Type)> drives, string? systemRoot)
    {
        if (systemRoot is not [var letter, ':', '\\'] || !char.IsAsciiLetter(letter))
            return [];
        return drives.Where(drive => drive.Type == DriveType.Fixed &&
                drive.Name is [var first, ':', '\\'] && char.IsAsciiLetter(first) &&
                !drive.Name.Equals(systemRoot, StringComparison.OrdinalIgnoreCase))
            .Select(drive => drive.Name.ToUpperInvariant()).Distinct(StringComparer.Ordinal)
            .Order(StringComparer.Ordinal).ToArray();
    }

    internal static bool TryAdd(string input, IReadOnlyList<string> candidates, List<string> selected)
    {
        if (input.Length is 0 or > 512) return false;
        string[] paths;
        if (char.IsAsciiDigit(input[0]))
        {
            var choices = input.Split(',', StringSplitOptions.TrimEntries);
            paths = new string[choices.Length];
            if (choices.Length > WindowsDataMetadataInventory.MaximumRoots) return false;
            for (int i = 0; i < choices.Length; i++)
            {
                if (!int.TryParse(choices[i], NumberStyles.None, CultureInfo.InvariantCulture, out int index) ||
                    index < 1 || index > candidates.Count) return false;
                paths[i] = candidates[index - 1];
            }
        }
        else paths = [input];

        if (selected.Count + paths.Length > WindowsDataMetadataInventory.MaximumRoots) return false;
        var proposed = new List<string>(selected);
        foreach (string path in paths)
        {
            if (!WindowsDataMetadataInventory.TryNormalizeRoot(path, out var root) ||
                proposed.Any(existing => SameOrBelow(existing, root) || SameOrBelow(root, existing)))
                return false;
            proposed.Add(root);
        }
        selected.AddRange(proposed.Skip(selected.Count));
        return true;
    }

    private static bool SameOrBelow(string path, string root) =>
        path.Equals(root, StringComparison.OrdinalIgnoreCase) ||
        path.StartsWith(root.EndsWith('\\') ? root : root + "\\", StringComparison.OrdinalIgnoreCase);
}
