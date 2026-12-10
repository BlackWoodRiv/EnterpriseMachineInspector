using Microsoft.Win32.SafeHandles;

namespace EMI.Infrastructure.Windows.Security;

public sealed partial class WindowsDirectoryBoundary
{
    internal static WindowsDirectoryBoundary? OpenApprovedDataRoot(string root)
    {
        if (!OperatingSystem.IsWindows())
            throw new PlatformNotSupportedException("Windows metadata handles are required.");
        string windowsPath = Environment.GetFolderPath(Environment.SpecialFolder.Windows,
            Environment.SpecialFolderOption.DoNotVerify);
        if (!WindowsFileScope.TryNormalizeRoot(windowsPath, out var windowsRoot) || windowsRoot.Length <= 3 ||
            !WindowsFileScope.TryNormalizeRoot(root, out var selected))
            throw new IOException("Cannot verify the Windows volume.");
        if (selected.AsSpan(0, 2).Equals(windowsRoot.AsSpan(0, 2), StringComparison.OrdinalIgnoreCase))
            return null;

        string windowsVolume = GetDirectVolumeDevice(windowsRoot[..2]);
        string selectedVolume = GetDirectVolumeDevice(selected[..2]);
        if (IsSameInventoryVolume(windowsVolume, selectedVolume)) return null;
        if (new DriveInfo(selected[..3]).DriveType != DriveType.Fixed)
            throw new IOException("The selected directory must belong to a fixed local data volume.");

        // Bind the walk to the exact device already compared; do not resolve the drive letter again.
        string[] components = selected.Length > 3 ? selected[3..].Split('\\') : [];
        var opened = new List<SafeFileHandle>(components.Length + 1);
        try
        {
            opened.Add(OpenDirectory(selectedVolume + '\\', 0, allowEnumeration: components.Length == 0));
            for (int i = 0; i < components.Length; i++)
                opened.Add(OpenDirectory(components[i], opened[^1].DangerousGetHandle(), i == components.Length - 1));
            return new WindowsDirectoryBoundary(opened);
        }
        catch
        {
            DisposeHandles(opened);
            throw;
        }
    }

    /// <summary>Compares pinned Win32 device identities, not presentation drive letters.</summary>
    public static bool IsSameInventoryVolume(string? windowsVolume, string? selectedVolume) =>
        string.IsNullOrEmpty(windowsVolume) || string.IsNullOrEmpty(selectedVolume) ||
        string.Equals(windowsVolume, selectedVolume, StringComparison.OrdinalIgnoreCase);
}
