using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace EMI.Infrastructure.Windows.Security;

public sealed partial class WindowsDirectoryBoundary
{
    internal SafeFileHandle OpenExplicitDataText(string name)
    {
        if (!WindowsFileScope.IsSafeComponent(name) || name.StartsWith('.'))
            throw new ArgumentException("Expected a visible, single file name.", nameof(name));
        lock (gate)
        {
            ObjectDisposedException.ThrowIf(Handle.IsClosed, this);
            var file = OpenComponent(name, Handle.DangerousGetHandle(), 0x0001 | ReadAttributes, NonDirectoryFile);
            if (GetFileInformationByHandleEx(file, FileAttributeTagInfo, out var info, (uint)Marshal.SizeOf<AttributeTag>()) &&
                ((FileAttributes)info.Attributes & (FileAttributes.Hidden | FileAttributes.System | FileAttributes.ReparsePoint)) == 0)
                return file;
            file.Dispose();
            throw new IOException("The file is unavailable or excluded by scope.");
        }
    }
}
