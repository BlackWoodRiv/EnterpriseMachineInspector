using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace EMI.Infrastructure.Windows.Security;

/// <summary>
/// Owns read-only handles for an approved directory and all of its ancestors on a
/// directly mapped fixed volume. The directory handle remains valid until disposal.
/// </summary>
public sealed partial class WindowsDirectoryBoundary : IDisposable
{
    private const uint ListDirectory = 0x0001;
    private const uint Traverse = 0x0020;
    private const uint ReadAttributes = 0x0080;
    private const uint ReadControl = 0x00020000;
    private const uint Synchronize = 0x00100000;
    private const uint ShareReadWrite = 0x00000003;
    private const uint DirectoryFile = 0x00000001;
    private const uint NonDirectoryFile = 0x00000040;
    private const uint SynchronousIoNonAlert = 0x00000020;
    private const uint OpenReparsePoint = 0x00200000;
    private const uint DontReparse = 0x00001000;
    private const int FileAttributeTagInfo = 9;
    private const string LocalVolumePrefix = @"\Device\HarddiskVolume";

    private readonly List<SafeFileHandle> handles;
    private readonly object gate = new();

    private WindowsDirectoryBoundary(List<SafeFileHandle> handles) => this.handles = handles;

    internal SafeFileHandle Handle => handles[^1];

    /// <summary>
    /// Opens an operator-approved path one component at a time. This establishes
    /// containment within the approved directory object. The caller must enforce consent.
    /// </summary>
    public static WindowsDirectoryBoundary OpenApprovedRoot(string approvedRoot)
    {
        if (!OperatingSystem.IsWindows())
            throw new PlatformNotSupportedException("Windows directory handles are required.");
        if (!WindowsFileScope.TryNormalizeRoot(approvedRoot, out var root))
            throw new ArgumentException("Expected an approved Windows drive path.", nameof(approvedRoot));

        string drive = root[..2];
        if (new DriveInfo(root[..3]).DriveType != DriveType.Fixed)
            throw new IOException("Approved directories require a fixed local drive.");

        string volume = GetDirectVolumeDevice(drive);
        string[] components = root.Length > 3 ? root[3..].Split('\\') : [];
        var opened = new List<SafeFileHandle>(components.Length + 1);
        try
        {
            opened.Add(OpenDirectory(volume + '\\', 0, allowEnumeration: components.Length == 0));
            for (int i = 0; i < components.Length; i++)
            {
                opened.Add(OpenDirectory(components[i], opened[^1].DangerousGetHandle(),
                    allowEnumeration: i == components.Length - 1));
            }

            return new WindowsDirectoryBoundary(opened);
        }
        catch
        {
            DisposeHandles(opened);
            throw;
        }
    }

    public void Dispose()
    {
        lock (gate)
            DisposeHandles(handles);
    }

    private static void DisposeHandles(List<SafeFileHandle> opened)
    {
        for (int i = opened.Count - 1; i >= 0; i--)
            opened[i].Dispose();
    }

    // QueryDosDevice can also return mappings for SUBST drives and redirectors.
    // Bind to the captured device name only when it names a direct disk volume.
    private static unsafe string GetDirectVolumeDevice(string drive)
    {
        const int Capacity = 4096;
        char* buffer = stackalloc char[Capacity];
        uint chars = QueryDosDevice(drive, buffer, Capacity);
        if (chars == 0 || chars > Capacity)
            throw new IOException("The local volume mapping could not be verified.");

        var mapping = new ReadOnlySpan<char>(buffer, (int)chars);
        int terminator = mapping.IndexOf('\0');
        if (terminator <= LocalVolumePrefix.Length ||
            !mapping[..terminator].StartsWith(LocalVolumePrefix, StringComparison.Ordinal) ||
            mapping[LocalVolumePrefix.Length..terminator].ContainsAnyExceptInRange('0', '9'))
            throw new IOException("The selected drive does not map directly to a supported local volume.");

        return mapping[..terminator].ToString();
    }

    // NtOpenFile's RootDirectory binds a single name to the already-open parent.
    // Omit delete sharing on all components and refuse every reparse point.
    private static SafeFileHandle OpenDirectory(string path, nint parent, bool allowEnumeration) =>
        OpenComponent(path, parent, Traverse | ReadAttributes | (allowEnumeration ? ListDirectory : 0), DirectoryFile);

    internal SafeFileHandle OpenOwnershipFile(string name)
    {
        if (!WindowsFileScope.IsSafeComponent(name))
            throw new ArgumentException("Expected a single file name.", nameof(name));
        lock (gate)
        {
            ObjectDisposedException.ThrowIf(Handle.IsClosed, this);
            return OpenComponent(name, Handle.DangerousGetHandle(), ReadControl | ReadAttributes, NonDirectoryFile);
        }
    }

    private static unsafe SafeFileHandle OpenComponent(string path, nint parent, uint access, uint objectType, bool reportMissing = false)
    {
        if (path.Length > ushort.MaxValue / sizeof(char) - 1)
            throw new IOException("A directory component exceeds the Windows path limit.");

        fixed (char* nameBuffer = path)
        {
            var name = new UnicodeString
            {
                Length = (ushort)(path.Length * sizeof(char)),
                MaximumLength = (ushort)((path.Length + 1) * sizeof(char)),
                Buffer = nameBuffer
            };
            var attributes = new ObjectAttributes
            {
                Length = (uint)sizeof(ObjectAttributes),
                RootDirectory = parent,
                ObjectName = &name,
                Attributes = DontReparse
            };
            int status = NtOpenFile(out nint raw, access | Synchronize, &attributes, out _,
                ShareReadWrite, objectType | SynchronousIoNonAlert | OpenReparsePoint);
            if (objectType == NonDirectoryFile && status == unchecked((int)0xC0000022))
                throw new UnauthorizedAccessException("Access to file ownership metadata was denied.");
            if (reportMissing && (status == unchecked((int)0xC0000034) || status == unchecked((int)0xC000000F)))
                throw new FileNotFoundException("The approved file is missing.");
            if (status < 0)
                throw new IOException($"Scoped open failed without following reparse points (NTSTATUS 0x{status:X8}).");

            var handle = new SafeFileHandle(raw, ownsHandle: true);
            FileAttributes expectedType = objectType == DirectoryFile ? FileAttributes.Directory : 0;
            if (GetFileInformationByHandleEx(handle, FileAttributeTagInfo, out var info, (uint)sizeof(AttributeTag)) &&
                ((FileAttributes)info.Attributes & (FileAttributes.Directory | FileAttributes.ReparsePoint)) == expectedType)
                return handle;

            handle.Dispose();
            throw new IOException("The opened object has an unverified type or is a reparse point.");
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private unsafe struct UnicodeString
    {
        internal ushort Length;
        internal ushort MaximumLength;
        internal char* Buffer;
    }

    [StructLayout(LayoutKind.Sequential)]
    private unsafe struct ObjectAttributes
    {
        internal uint Length;
        internal nint RootDirectory;
        internal UnicodeString* ObjectName;
        internal uint Attributes;
        internal nint SecurityDescriptor;
        internal nint SecurityQualityOfService;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct IoStatusBlock
    {
        internal nint Status;
        internal nuint Information;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct AttributeTag
    {
        internal uint Attributes;
        internal uint Tag;
    }

    [LibraryImport("kernel32.dll", EntryPoint = "QueryDosDeviceW", StringMarshalling = StringMarshalling.Utf16)]
    private static unsafe partial uint QueryDosDevice(string deviceName, char* targetPath, uint capacity);

    [LibraryImport("ntdll.dll")]
    private static unsafe partial int NtOpenFile(out nint handle, uint access, ObjectAttributes* attributes,
        out IoStatusBlock status, uint shareAccess, uint openOptions);

    [LibraryImport("kernel32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetFileInformationByHandleEx(SafeFileHandle handle, int informationClass,
        out AttributeTag information, uint size);
}
