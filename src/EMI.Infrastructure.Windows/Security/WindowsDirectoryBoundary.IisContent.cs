using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace EMI.Infrastructure.Windows.Security;

public sealed partial class WindowsDirectoryBoundary
{
    internal SafeFileHandle OpenScopedIisConfig(string file)
    {
        if (file is not ("web.config" or "appsettings.json"))
            throw new ArgumentException("Only a recognized IIS configuration name is allowed.");
        lock (gate)
        {
            ObjectDisposedException.ThrowIf(Handle.IsClosed, this);
            const uint readData = 0x0001;
            return OpenComponent(file, Handle.DangerousGetHandle(), readData | ReadAttributes, NonDirectoryFile);
        }
    }

    internal static long ScopedIisConfigLength(SafeFileHandle file)
    {
        const int fileStandardInfo = 1;
        if (!GetStandardFileInfo(file, fileStandardInfo, out var info, (uint)Marshal.SizeOf<StandardFileInfo>()) ||
            info.Links != 1 || info.DeletePending != 0 || info.Directory != 0 || info.Length < 0)
            throw new IOException("The local configuration file identity could not be verified.");
        return info.Length;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct StandardFileInfo
    {
        internal long Allocated;
        internal long Length;
        internal uint Links;
        internal byte DeletePending;
        internal byte Directory;
    }

    [LibraryImport("kernel32.dll", EntryPoint = "GetFileInformationByHandleEx")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetStandardFileInfo(SafeFileHandle file, int informationClass,
        out StandardFileInfo information, uint size);
}
