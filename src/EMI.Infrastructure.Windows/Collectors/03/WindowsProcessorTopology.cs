using System.Buffers.Binary;
using System.Runtime.InteropServices;
using System.Numerics;

namespace EMI.Infrastructure.Windows.Collectors;

internal static partial class WindowsProcessorTopology
{
    internal const int MaximumBufferBytes = 1024 * 1024;
    private const int ErrorInsufficientBuffer = 122;
    internal const uint ProcessorPackageRelation = 3;
    internal const uint ProcessorCoreRelation = 0;
    internal const uint ProcessorCacheRelation = 2;
    private const int BaseProcessorBytes = 32;
    private const int GroupCountOffset = 30;

    internal readonly record struct PackageAssessment(int? Count, string Coverage);

    internal readonly record struct CoreAssessment(int? Cores, int? LogicalProcessors, string CoreCoverage, string LogicalCoverage);
    private readonly record struct TopologyBuffer(byte[]? Bytes, int Length, string Coverage);
    internal readonly record struct CacheLevelAssessment(int Level, int Records, ulong? ObservedBytes, int OmittedSizes)
    {
        public ushort? MinLineBytes { get; init; }
        public ushort? MaxLineBytes { get; init; }
        public int OmittedLineSizes { get; init; }
        public int KnownTypes { get; init; }
        public int OmittedTypes { get; init; }
    }

    private readonly record struct CacheAccumulator(int Count, ulong Bytes, int UnknownSize,
        ushort MinLine, ushort MaxLine, int UnknownLine, uint TypeMask, int UnknownType)
    {
        internal CacheAccumulator Add(uint bytes, ushort line, uint type) => new(Count + 1, Bytes + bytes,
            UnknownSize + (bytes == 0 ? 1 : 0), line != 0 && (MinLine == 0 || line < MinLine) ? line : MinLine,
            line > MaxLine ? line : MaxLine, UnknownLine + (line == 0 ? 1 : 0),
            type <= 3 ? TypeMask | (1u << (int)type) : TypeMask, UnknownType + (type > 3 ? 1 : 0));

        internal CacheLevelAssessment Assess(int level) => new(level, Count, UnknownSize == Count ? null : Bytes, UnknownSize)
        {
            MinLineBytes = MinLine == 0 ? null : MinLine,
            MaxLineBytes = MaxLine == 0 ? null : MaxLine,
            OmittedLineSizes = UnknownLine,
            KnownTypes = BitOperations.PopCount(TypeMask),
            OmittedTypes = UnknownType
        };
    }
    internal sealed record CacheAssessment(string Coverage, IReadOnlyList<CacheLevelAssessment> Levels, int UnknownLevels);


    internal static PackageAssessment ReadPackages(CancellationToken token)
    {
        var result = ReadRelationship(ProcessorPackageRelation, token);
        return result.Bytes is { } bytes
            ? CountPackages(bytes.AsSpan(0, result.Length), IntPtr.Size) : new(null, result.Coverage);
    }

    internal static CoreAssessment ReadCores(CancellationToken token)
    {
        var result = ReadRelationship(ProcessorCoreRelation, token);
        // WOW64 can fold processor affinity masks. The record count is still a usable core count.
        return result.Bytes is { } bytes
            ? CountCores(bytes.AsSpan(0, result.Length), IntPtr.Size,
                Environment.Is64BitProcess || !Environment.Is64BitOperatingSystem)
            : new(null, null, result.Coverage, result.Coverage);
    }

    internal static CacheAssessment ReadCaches(CancellationToken token)
    {
        var result = ReadRelationship(ProcessorCacheRelation, token);
        return result.Bytes is { } bytes
            ? SummarizeCaches(bytes.AsSpan(0, result.Length), IntPtr.Size) : new(result.Coverage, [], 0);
    }

    private static unsafe TopologyBuffer ReadRelationship(uint relationship, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        if (!OperatingSystem.IsWindows())
            return new(null, 0, "NotSupported");

        uint size = 0;
        if (GetLogicalProcessorInformationEx(relationship, null, ref size) ||
            Marshal.GetLastPInvokeError() != ErrorInsufficientBuffer || size == 0)
            return new(null, 0, "Unresolved");
        if (size > MaximumBufferBytes)
            return new(null, 0, "Truncated");
        token.ThrowIfCancellationRequested();

        byte[] buffer = new byte[size];
        fixed (byte* destination = buffer)
        {
            if (!GetLogicalProcessorInformationEx(relationship, destination, ref size))
                return new(null, 0, size > MaximumBufferBytes ? "Truncated" : "Unresolved");
        }
        token.ThrowIfCancellationRequested();
        return size <= buffer.Length ? new(buffer, (int)size, "Present") : new(null, 0, "Unresolved");
    }

    // Only relationship and record-size headers and the group count are consumed; no processor mask is kept.
    internal static PackageAssessment CountPackages(ReadOnlySpan<byte> buffer, int pointerSize)
    {
        if (pointerSize is not (4 or 8) || buffer.IsEmpty)
            return new(null, "Unresolved");
        if (buffer.Length > MaximumBufferBytes)
            return new(null, "Truncated");

        int count = 0;
        while (!buffer.IsEmpty)
        {
            if (!TryReadProcessorRecord(buffer, ProcessorPackageRelation, pointerSize, out int length, out _))
                return new(null, "Unresolved");
            count++;
            buffer = buffer[length..];
        }
        return new(count, "Present");
    }

    internal static CoreAssessment CountCores(ReadOnlySpan<byte> buffer, int pointerSize, bool trustMask)
    {
        if (pointerSize is not (4 or 8) || buffer.IsEmpty)
            return new(null, null, "Unresolved", "Unresolved");
        if (buffer.Length > MaximumBufferBytes)
            return new(null, null, "Truncated", "Truncated");

        var masks = new Dictionary<ushort, ulong>();
        bool logicalValid = trustMask;
        int cores = 0, logical = 0;
        while (!buffer.IsEmpty)
        {
            if (!TryReadProcessorRecord(buffer, ProcessorCoreRelation, pointerSize, out int length, out int groups))
                return new(null, null, "Unresolved", "Unresolved");
            cores++;
            if (logicalValid)
            {
                for (int i = 0; i < groups; i++)
                {
                    var affinity = buffer[(BaseProcessorBytes + i * (pointerSize + 8))..];
                    ulong mask = pointerSize == 8 ? BinaryPrimitives.ReadUInt64LittleEndian(affinity)
                        : BinaryPrimitives.ReadUInt32LittleEndian(affinity);
                    ushort group = BinaryPrimitives.ReadUInt16LittleEndian(affinity[pointerSize..]);
                    ulong seen = masks.GetValueOrDefault(group);
                    if (mask == 0 || (seen & mask) != 0)
                    {
                        logicalValid = false;
                        break;
                    }
                    masks[group] = seen | mask;
                    logical += BitOperations.PopCount(mask);
                }
            }
            buffer = buffer[length..];
        }
        return new(cores, logicalValid ? logical : null, "Present",
            logicalValid ? "Present" : trustMask ? "Unresolved" : "NotSupported");
    }

    // CacheSize is in bytes. No group-affinity values or addresses are read from cache records.
    // https://learn.microsoft.com/windows/win32/api/winnt/ns-winnt-cache_relationship
    internal static CacheAssessment SummarizeCaches(ReadOnlySpan<byte> buffer, int pointerSize)
    {
        if (pointerSize is not (4 or 8) || buffer.IsEmpty)
            return new("Unresolved", [], 0);
        if (buffer.Length > MaximumBufferBytes)
            return new("Truncated", [], 0);

        int minimumLength = 40 + pointerSize + 8;
        var perLevel = new SortedDictionary<int, CacheAccumulator>();
        int unknownLevels = 0;
        while (!buffer.IsEmpty)
        {
            if (buffer.Length < minimumLength ||
                BinaryPrimitives.ReadUInt32LittleEndian(buffer) != ProcessorCacheRelation)
                return new("Unresolved", [], 0);
            uint recordLength = BinaryPrimitives.ReadUInt32LittleEndian(buffer[4..]);
            if (recordLength < minimumLength || recordLength > buffer.Length)
                return new("Unresolved", [], 0);

            int level = buffer[8];
            uint bytes = BinaryPrimitives.ReadUInt32LittleEndian(buffer[12..]);
            if (level is < 1 or > 3)
                unknownLevels++;
            else
            {
                ushort lineBytes = BinaryPrimitives.ReadUInt16LittleEndian(buffer[10..]);
                // CacheUnified, CacheInstruction, CacheData and CacheTrace are the known concrete types.
                // https://learn.microsoft.com/windows/win32/api/winnt/ne-winnt-processor_cache_type
                uint cacheType = BinaryPrimitives.ReadUInt32LittleEndian(buffer[16..]);
                perLevel[level] = perLevel.GetValueOrDefault(level).Add(bytes, lineBytes, cacheType);
            }
            buffer = buffer[(int)recordLength..];
        }

        var levels = perLevel.Select(pair => pair.Value.Assess(pair.Key)).ToArray();
        return new(unknownLevels != 0 || levels.Any(level =>
            level.OmittedSizes != 0 || level.OmittedLineSizes != 0 || level.OmittedTypes != 0) ? "Partial" : "Present",
            Array.AsReadOnly(levels), unknownLevels);
    }

    private static bool TryReadProcessorRecord(ReadOnlySpan<byte> buffer, uint relationship, int pointerSize,
        out int length, out int groups)
    {
        length = 0;
        groups = 0;
        int affinityBytes = pointerSize + 8;
        if (buffer.Length < BaseProcessorBytes + affinityBytes ||
            BinaryPrimitives.ReadUInt32LittleEndian(buffer) != relationship)
            return false;

        uint recordLength = BinaryPrimitives.ReadUInt32LittleEndian(buffer[4..]);
        groups = BinaryPrimitives.ReadUInt16LittleEndian(buffer[GroupCountOffset..]);
        if (groups == 0 || recordLength < BaseProcessorBytes + groups * affinityBytes || recordLength > buffer.Length)
            return false;
        length = (int)recordLength;
        return true;
    }

    // https://learn.microsoft.com/windows/win32/api/sysinfoapi/nf-sysinfoapi-getlogicalprocessorinformationex
    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static unsafe partial bool GetLogicalProcessorInformationEx(uint relationship, byte* buffer, ref uint returnedLength);
}
