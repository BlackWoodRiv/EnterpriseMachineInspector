using Microsoft.Win32.SafeHandles;
using System.Runtime.InteropServices;

namespace EMI.Infrastructure.Windows.Security;

public sealed partial class WindowsDirectoryBoundary
{
    // Metadata only: neither handle requests FILE_READ_DATA. Keep the parent pinned
    // and refuse reparse, hidden/system objects and multi-link aliases.
    internal SafeFileHandle OpenIdentityMetadataFile(string name, bool includeAcl)
    {
        if (!WindowsFileScope.IsSafeComponent(name) || name.StartsWith('.'))
            throw new ArgumentException("Expected a visible single file name.", nameof(name));
        lock (gate)
        {
            ObjectDisposedException.ThrowIf(Handle.IsClosed, this);
            var file = OpenComponent(name, Handle.DangerousGetHandle(),
                ReadAttributes | (includeAcl ? ReadControl : 0), NonDirectoryFile);
            try
            {
                if (!GetFileInformationByHandleEx(file, FileAttributeTagInfo, out var info,
                    (uint)Marshal.SizeOf<AttributeTag>()) ||
                    ((FileAttributes)info.Attributes & (FileAttributes.Hidden | FileAttributes.System | FileAttributes.ReparsePoint)) != 0)
                    throw new IOException("File metadata is unavailable or excluded.");
                _ = ScopedIisConfigLength(file);
                return file;
            }
            catch
            {
                file.Dispose();
                throw;
            }
        }
    }
}
