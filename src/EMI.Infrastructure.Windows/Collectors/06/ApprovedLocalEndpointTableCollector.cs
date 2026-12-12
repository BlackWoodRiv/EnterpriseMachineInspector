using System.Buffers.Binary;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using EMI.Abstractions;
using EMI.Domain;

namespace EMI.Infrastructure.Windows.Collectors;

/// <summary>Aggregates snapshots of the local Windows IP Helper owner tables. Does not open sockets or resolve/process owner identities.</summary>
public sealed partial class ApprovedLocalEndpointTableCollector : ICollector
{
    public const int MaximumBytesPerTable = 1024 * 1024;
    public const int MaximumRowsPerTable = 8192;
    private const uint InsufficientBuffer = 122;
    private readonly ICollector baseline;
    private readonly DateTimeOffset approval;
    private readonly TimeProvider clock;
    private readonly Func<Table, CancellationToken, Sample> read;

    public ApprovedLocalEndpointTableCollector(ICollector baseline, DateTimeOffset approvedAt)
        : this(baseline, approvedAt, TimeProvider.System, ReadLocal) { }

    internal ApprovedLocalEndpointTableCollector(ICollector baseline, DateTimeOffset approvedAt, TimeProvider clock,
        Func<Table, CancellationToken, Sample> read)
    {
        if (approvedAt == default) throw new ArgumentOutOfRangeException(nameof(approvedAt));
        this.baseline = baseline;
        approval = approvedAt;
        this.clock = clock;
        this.read = read;
    }

    public CollectorDescriptor Descriptor => baseline.Descriptor;

    public async Task<Collection> CollectAsync(CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        var result = await baseline.CollectAsync(token).ConfigureAwait(false);
        if (result.Status is not (RunStatus.Success or RunStatus.Partial)) return result;

        var rows = new List<Observation>(result.Observations);
        foreach (var table in Enum.GetValues<Table>())
        {
            token.ThrowIfCancellationRequested();
            var before = clock.GetUtcNow();
            var sample = Active(before) ? read(table, token) : new Sample("NotCollected");
            token.ThrowIfCancellationRequested();
            var at = clock.GetUtcNow();
            if (at < before || !Active(at)) sample = new("NotCollected");
            var entity = "network.localOwnerTable." + table;
            string source = IsTcp(table) ? "Local IP Helper GetExtendedTcpTable" : "Local IP Helper GetExtendedUdpTable";
            Add("tableCoverage", sample.Coverage);
            if (sample.Coverage is not ("Observed" or "BoundedSample")) continue;
            Add("observedRowCount", sample.Rows, "count");
            Add("wildcardLocalBindingCount", sample.Wildcard, "count");
            Add("loopbackLocalBindingCount", sample.Loopback, "count");
            Add("specificLocalBindingCount", sample.Rows - sample.Wildcard - sample.Loopback, "count");
            Add("ownerPidPresentCount", sample.OwnerPresent, "count");
            Add("ownerPidAbsentCount", sample.Rows - sample.OwnerPresent, "count");
            Add("distinctObservedOwnerCount", sample.DistinctOwners, "count");
            Add("wildcardBindingOwnerCount", sample.WildcardOwners, "count");
            Add("loopbackBindingOwnerCount", sample.LoopbackOwners, "count");
            Add("specificLocalBindingOwnerCount", sample.SpecificOwners, "count");
            if (IsTcp(table))
            {
                Add("loopbackPeerRowCount", sample.LoopbackPeer, "count");
                Add("nonLoopbackPeerRowCount", sample.NonLoopbackPeer, "count");
                Add("noPeerAddressRowCount", sample.Rows - sample.LoopbackPeer - sample.NonLoopbackPeer, "count");
                Add("loopbackPeerOwnerCount", sample.LoopbackPeerOwners, "count");
                Add("nonLoopbackPeerOwnerCount", sample.NonLoopbackPeerOwners, "count");
            }

            void Add(string field, object value, string? unit = null) =>
                rows.Add(new(entity, field, value, source, at.ToUniversalTime(), Unit: unit,
                    EvidenceType: "Inferred", Classification: DataClassification.Restricted));
        }
        return result with { Status = RunStatus.Partial, Observations = rows.AsReadOnly(),
            Coverage = result.Coverage + " Approved local TCP/UDP owner-table aggregates; no PID values, endpoint details or active checks." };

        bool Active(DateTimeOffset at) => at >= approval && at - approval < TimeSpan.FromMinutes(2);
    }

    internal enum Table { Tcp4, Tcp6, Udp4, Udp6 }
    internal readonly record struct Sample(string Coverage, int Rows = 0, int Wildcard = 0, int Loopback = 0,
        int OwnerPresent = 0, int LoopbackPeer = 0, int NonLoopbackPeer = 0,
        int DistinctOwners = 0, int WildcardOwners = 0, int LoopbackOwners = 0, int SpecificOwners = 0,
        int LoopbackPeerOwners = 0, int NonLoopbackPeerOwners = 0);

    [Flags]
    private enum OwnerCategory : byte { Wildcard = 1, Loopback = 2, Specific = 4, LoopbackPeer = 8, NonLoopbackPeer = 16 }

    // All four SDK row types are DWORD-aligned with an initial DWORD row count.
    // Addresses are byte sequences; ports are not examined and PID values do not leave this method.
    internal static Sample Parse(Table table, ReadOnlySpan<byte> buffer, CancellationToken token)
    {
        if (buffer.Length > MaximumBytesPerTable) return new("LimitExceeded");
        int size = table switch { Table.Tcp4 => 24, Table.Tcp6 => 56, Table.Udp4 => 12, Table.Udp6 => 28, _ => 0 };
        if (size == 0 || buffer.Length < 4) return new("InvalidTable");
        uint declared = BinaryPrimitives.ReadUInt32LittleEndian(buffer);
        if (declared > (uint)((buffer.Length - 4) / size)) return new("InvalidTable");
        int count = Math.Min((int)declared, MaximumRowsPerTable);
        int width = IsV6(table) ? 16 : 4;
        int localOffset = table == Table.Tcp4 ? 4 : 0;
        int peerOffset = table == Table.Tcp4 ? 12 : 24;
        int stateOffset = table == Table.Tcp4 ? 0 : 48;
        int any = 0, loopback = 0, owner = 0, loopbackPeer = 0, nonLoopbackPeer = 0;
        var owners = new Dictionary<uint, OwnerCategory>();
        try
        {
            for (int i = 0; i < count; i++)
            {
                token.ThrowIfCancellationRequested();
                var row = buffer.Slice(4 + i * size, size);
                var local = row.Slice(localOffset, width);
                OwnerCategory category;
                if (IsAny(local)) { any++; category = OwnerCategory.Wildcard; }
                else if (IsLoopback(local)) { loopback++; category = OwnerCategory.Loopback; }
                else category = OwnerCategory.Specific;
                if (IsTcp(table) && BinaryPrimitives.ReadUInt32LittleEndian(row[stateOffset..]) != 2u)
                {
                    var peer = row.Slice(peerOffset, width);
                    if (IsLoopback(peer)) { loopbackPeer++; category |= OwnerCategory.LoopbackPeer; }
                    else if (!IsAny(peer)) { nonLoopbackPeer++; category |= OwnerCategory.NonLoopbackPeer; }
                }
                uint ownerPid = BinaryPrimitives.ReadUInt32LittleEndian(row[(size - 4)..]);
                if (ownerPid != 0)
                {
                    owner++;
                    owners[ownerPid] = owners.GetValueOrDefault(ownerPid) | category;
                }
            }

            return new(declared > (uint)count ? "BoundedSample" : "Observed", count, any, loopback, owner,
                loopbackPeer, nonLoopbackPeer, owners.Count, Count(OwnerCategory.Wildcard), Count(OwnerCategory.Loopback),
                Count(OwnerCategory.Specific), Count(OwnerCategory.LoopbackPeer), Count(OwnerCategory.NonLoopbackPeer));
        }
        finally { owners.Clear(); }

        int Count(OwnerCategory flag) => owners.Values.Count(categories => (categories & flag) != 0);
        static bool IsAny(ReadOnlySpan<byte> address) => address.IndexOfAnyExcept((byte)0) < 0;
        static bool IsLoopback(ReadOnlySpan<byte> address) => address.Length == 4 ? address[0] == 127 :
            IsAny(address[..15]) && address[15] == 1 ||
            IsAny(address[..10]) && address[10] == 255 && address[11] == 255 && address[12] == 127;
    }

    private static bool IsTcp(Table table) => table is Table.Tcp4 or Table.Tcp6;
    private static bool IsV6(Table table) => table is Table.Tcp6 or Table.Udp6;

    private static unsafe Sample ReadLocal(Table table, CancellationToken token)
    {
        if (!OperatingSystem.IsWindows()) return new("Unsupported");
        uint length = 0;
        uint code = Read(table, null, ref length);
        if (code != InsufficientBuffer) return Failure(code);
        for (int attempt = 0; attempt < 2; attempt++)
        {
            token.ThrowIfCancellationRequested();
            if (length > MaximumBytesPerTable) return new("LimitExceeded");
            if (length < sizeof(uint)) return new("InvalidTable");
            var buffer = new byte[(int)length];
            try
            {
                fixed (byte* pointer = buffer)
                    code = Read(table, pointer, ref length);
                if (code == 0)
                    return length > buffer.Length ? new("InvalidTable") : Parse(table, buffer.AsSpan(0, (int)length), token);
                if (code != InsufficientBuffer) return Failure(code);
            }
            finally { CryptographicOperations.ZeroMemory(buffer); }
        }
        return new("ChangedDuringRead");

        static uint Read(Table table, byte* buffer, ref uint length) => IsTcp(table)
            ? ReadTcp(buffer, ref length, 0, IsV6(table) ? 23u : 2u, 5, 0)
            : ReadUdp(buffer, ref length, 0, IsV6(table) ? 23u : 2u, 1, 0);
        static Sample Failure(uint error) => new(error switch
        { 5 => "AccessDenied", 50 => "Unsupported", _ => "Unavailable" });
    }

    [LibraryImport("iphlpapi.dll", EntryPoint = "GetExtendedTcpTable")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static unsafe partial uint ReadTcp(byte* buffer, ref uint length, int order, uint family, int tableClass, uint reserved);

    [LibraryImport("iphlpapi.dll", EntryPoint = "GetExtendedUdpTable")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static unsafe partial uint ReadUdp(byte* buffer, ref uint length, int order, uint family, int tableClass, uint reserved);
}
