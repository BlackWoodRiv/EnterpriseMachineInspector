using Microsoft.Win32.SafeHandles;

namespace EMI.Infrastructure.Windows.Security;

public sealed partial class WindowsDirectoryBoundary
{
    // Do not request FILE_READ_DATA or READ_CONTROL for backup metadata.
    internal SafeFileHandle OpenBackupAttributesFile(string name) => OpenAttributesOnlyFile(name);

    internal SafeFileHandle OpenAttributesOnlyFile(string name, bool reportMissing = false)
    {
        if (!WindowsFileScope.IsSafeComponent(name))
            throw new ArgumentException("Expected one safe file name.", nameof(name));
        lock (gate)
        {
            ObjectDisposedException.ThrowIf(Handle.IsClosed, this);
            return OpenComponent(name, Handle.DangerousGetHandle(), ReadAttributes, NonDirectoryFile, reportMissing);
        }
    }
}
