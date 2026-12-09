using System.Buffers.Binary;
using System.Runtime.InteropServices;

namespace EMI.Infrastructure.Windows.Collectors;

internal static partial class WindowsProcessorTopology
{
    internal const int MaximumBufferBytes = 1024 * 1024;
    private const int ErrorInsufficientBuffer = 122;
    internal const uint ProcessorPackageRelation = 3;

    internal readonly record struct PackageAssessment(int? Count, string Coverage);

    internal static unsafe PackageAssessment ReadPackages(CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        if (!OperatingSystem.IsWindows())
            return new(null, "NotSupported");

        uint size = 0;
        if (GetLogicalProcessorInformationEx(ProcessorPackageRelation, null, ref size) ||
            Marshal.GetLastPInvokeError() != ErrorInsufficientBuffer || size == 0)
            return new(null, "Unresolved");
        if (size > MaximumBufferBytes)
            return new(null, "Truncated");

        token.ThrowIfCancellationRequested();
        byte[] buffer = new byte[size];
        fixed (byte* destination = buffer)
        {
            if (!GetLogicalProcessorInformationEx(ProcessorPackageRelation, destination, ref size))
                return new(null, size > MaximumBufferBytes ? "Truncated" : "Unresolved");
        }
        token.ThrowIfCancellationRequested();
        return size <= buffer.Length ? CountPackages(buffer.AsSpan(0, (int)size), IntPtr.Size) : new(null, "Unresolved");
    }

    // Only relationship and record-size headers and the group count are consumed; no processor mask is kept.
    internal static PackageAssessment CountPackages(ReadOnlySpan<byte> buffer, int pointerSize)
    {
        if (pointerSize is not (4 or 8) || buffer.IsEmpty)
            return new(null, "Unresolved");
        if (buffer.Length > MaximumBufferBytes)
            return new(null, "Truncated");

        const int baseBytes = 32; // 8-byte record header and 24 bytes before GroupMask.
        const int groupCountOffset = 30;
        int affinityBytes = pointerSize + 8;
        int count = 0;
        while (!buffer.IsEmpty)
        {
            if (buffer.Length < baseBytes + affinityBytes ||
                BinaryPrimitives.ReadUInt32LittleEndian(buffer) != ProcessorPackageRelation)
                return new(null, "Unresolved");

            uint recordLength = BinaryPrimitives.ReadUInt32LittleEndian(buffer[4..]);
            int groups = BinaryPrimitives.ReadUInt16LittleEndian(buffer[groupCountOffset..]);
            if (groups == 0 || recordLength < baseBytes + groups * affinityBytes || recordLength > buffer.Length)
                return new(null, "Unresolved");
            count++;
            buffer = buffer[(int)recordLength..];
        }
        return new(count, "Present");
    }

    // https://learn.microsoft.com/windows/win32/api/sysinfoapi/nf-sysinfoapi-getlogicalprocessorinformationex
    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static unsafe partial bool GetLogicalProcessorInformationEx(uint relationship, byte* buffer, ref uint returnedLength);
}
