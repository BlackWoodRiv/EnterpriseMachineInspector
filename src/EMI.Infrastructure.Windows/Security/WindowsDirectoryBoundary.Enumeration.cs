using System.Buffers.Binary;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace EMI.Infrastructure.Windows.Security;

public sealed record WindowsDirectoryEntry(string Name, FileAttributes Attributes);
public sealed record WindowsDirectoryListing(IReadOnlyList<WindowsDirectoryEntry> Entries, bool EntryLimitReached);

public sealed partial class WindowsDirectoryBoundary
{
    private const int DirectoryInformation = 1;
    private const int DirectoryBufferSize = 16 * 1024;
    private const int NoMoreFiles = unchecked((int)0x80000006);
    private const int NoSuchFile = unchecked((int)0xC000000F);

    /// <summary>
    /// Reads immediate child metadata through the approved directory handle without
    /// opening child entries. Reaching the limit leaves completeness uncertain.
    /// </summary>
    public WindowsDirectoryListing ReadEntries(int maximumEntries, CancellationToken cancellationToken = default) =>
        ReadEntriesBelow(string.Empty, maximumEntries, cancellationToken);

    internal WindowsDirectoryListing ReadEntriesBelow(string relativeDirectory, int maximumEntries,
        CancellationToken cancellationToken)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maximumEntries);
        string[] components = relativeDirectory.Length == 0 ? [] : relativeDirectory.Split('\\');
        if (!components.All(WindowsFileScope.IsSafeComponent))
            throw new ArgumentException("Expected a safe relative directory.", nameof(relativeDirectory));

        lock (gate)
        {
            cancellationToken.ThrowIfCancellationRequested();
            ObjectDisposedException.ThrowIf(Handle.IsClosed, this);
            var opened = new List<SafeFileHandle>(components.Length);
            try
            {
                var directory = Handle;
                for (int i = 0; i < components.Length; i++)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    directory = OpenDirectory(components[i], directory.DangerousGetHandle(),
                        allowEnumeration: i == components.Length - 1);
                    opened.Add(directory);
                }

                return ReadDirectory(directory, maximumEntries, cancellationToken);
            }
            finally
            {
                DisposeHandles(opened);
            }
        }
    }

    private static WindowsDirectoryListing ReadDirectory(SafeFileHandle directory, int maximumEntries,
        CancellationToken cancellationToken)
    {
        var entries = new List<WindowsDirectoryEntry>();
        // FILE_DIRECTORY_INFORMATION records are aligned to an eight-byte boundary.
        Span<long> alignedBuffer = stackalloc long[DirectoryBufferSize / sizeof(long)];
        Span<byte> buffer = MemoryMarshal.AsBytes(alignedBuffer);
        bool restartScan = true;
        while (entries.Count < maximumEntries)
        {
            cancellationToken.ThrowIfCancellationRequested();
            int length = QueryBatch(directory, buffer, restartScan);
            if (length == 0)
                break;

            ReadBatch(buffer[..length], entries, maximumEntries, cancellationToken);
            restartScan = false;
        }

        return new(entries, entries.Count == maximumEntries);
    }

    private static unsafe int QueryBatch(SafeFileHandle directory, Span<byte> buffer, bool restartScan)
    {
        fixed (byte* data = buffer)
        {
            int status = NtQueryDirectoryFile(directory, 0, 0, 0, out var result, data,
                (uint)buffer.Length, DirectoryInformation, 0, 0, restartScan ? (byte)1 : (byte)0);
            if (status == NoMoreFiles || (restartScan && status == NoSuchFile))
                return 0;
            if (status != 0)
                throw new IOException($"Directory metadata query failed (NTSTATUS 0x{status:X8}).");
            if (result.Information == 0 || result.Information > (nuint)buffer.Length)
                throw new IOException("Windows returned an invalid directory metadata length.");

            return (int)result.Information;
        }
    }

    // FILE_DIRECTORY_INFORMATION has FileAttributes and FileNameLength at byte
    // offsets 56 and 60, followed by the UTF-16 name at offset 64.
    private static void ReadBatch(ReadOnlySpan<byte> batch, List<WindowsDirectoryEntry> entries,
        int maximumEntries, CancellationToken cancellationToken)
    {
        const int headerSize = 64;
        while (entries.Count < maximumEntries)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (batch.Length < headerSize)
                throw new IOException("Windows returned an incomplete directory entry.");

            uint nextOffset = BinaryPrimitives.ReadUInt32LittleEndian(batch);
            uint nameLength = BinaryPrimitives.ReadUInt32LittleEndian(batch[60..]);
            if (nextOffset != 0 && (nextOffset < headerSize || nextOffset % 8 != 0 ||
                nextOffset > batch.Length - headerSize))
                throw new IOException("Windows returned an invalid directory entry offset.");

            int recordLength = nextOffset == 0 ? batch.Length : (int)nextOffset;
            if (nameLength == 0 || nameLength % sizeof(char) != 0 || nameLength > recordLength - headerSize)
                throw new IOException("Windows returned an invalid directory entry name length.");

            string name = new(MemoryMarshal.Cast<byte, char>(batch.Slice(headerSize, (int)nameLength)));
            if (name is not ("." or ".."))
            {
                var attributes = (FileAttributes)BinaryPrimitives.ReadUInt32LittleEndian(batch[56..]);
                entries.Add(new(name, attributes));
            }

            if (nextOffset == 0)
                return;
            batch = batch[(int)nextOffset..];
        }
    }

    [LibraryImport("ntdll.dll")]
    private static unsafe partial int NtQueryDirectoryFile(SafeFileHandle fileHandle, nint eventHandle,
        nint apcRoutine, nint apcContext, out IoStatusBlock status, byte* information, uint length,
        int informationClass, byte returnSingleEntry, nint fileName, byte restartScan);
}
