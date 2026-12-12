using System.Runtime.InteropServices;
using EMI.Abstractions;
using EMI.Domain;

namespace EMI.Infrastructure.Windows.Collectors;

/// <summary>Reads one typed declaration, never URLs, proxy routes or network reachability.</summary>
public sealed partial class ApprovedCurrentUserProxyCollector : ICollector
{
    private const string Source = @"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings\ProxyEnable (REG_DWORD only)";
    private readonly ICollector baseline;
    private readonly DateTimeOffset approval;
    private readonly TimeProvider clock;
    private readonly Func<Reading> read;

    public ApprovedCurrentUserProxyCollector(DateTimeOffset approvedAt)
        : this(new WindowsNetworkCollector(), approvedAt, TimeProvider.System, ReadLocal) { }

    internal ApprovedCurrentUserProxyCollector(ICollector baseline, DateTimeOffset approvedAt,
        TimeProvider clock, Func<Reading> read)
    {
        if (approvedAt == default) throw new ArgumentOutOfRangeException(nameof(approvedAt));
        this.baseline = baseline;
        approval = approvedAt;
        this.clock = clock;
        this.read = read;
    }

    public CollectorDescriptor Descriptor => baseline.Descriptor;

    public async Task<Collection> CollectAsync(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var result = await baseline.CollectAsync(cancellationToken).ConfigureAwait(false);
        if (result.Status is not (RunStatus.Success or RunStatus.Partial)) return result;
        var started = clock.GetUtcNow();
        var record = InWindow(started) ? read() : new Reading("NotCollected");
        cancellationToken.ThrowIfCancellationRequested();
        var ended = clock.GetUtcNow();
        if (ended < started || !InWindow(ended))
            record = new("NotCollected");

        const string entity = "network.currentUserWinInetProxy";
        var rows = result.Observations.Concat(
        [
            new Observation(entity, "manualProxyDeclarationCoverage", record.Status, Source, ended.ToUniversalTime(),
                EvidenceType: "Inferred", Classification: DataClassification.Restricted),
            new Observation(entity, "manualProxyDeclaredEnabled", record.Enabled, Source, ended.ToUniversalTime(),
                ValueStatus: record.Status, EvidenceType: "Configured", Classification: DataClassification.Restricted)
        ]).ToArray();
        return result with { Status = RunStatus.Partial, Observations = rows,
            Coverage = result.Coverage + " Approved current-user manual WinINet proxy declaration only; effective routing is not assessed." };

        bool InWindow(DateTimeOffset at) => at >= approval && at - approval < TimeSpan.FromMinutes(2);
    }

    internal readonly record struct Reading(string Status, bool? Enabled = null);

    internal static Reading Interpret(int status, uint length, uint data) => status switch
    {
        0 when length == sizeof(uint) => new("Present", data != 0),
        2 => new("Missing"),
        5 => new("NotAccessible"),
        _ => new("Unresolved")
    };

    private static Reading ReadLocal()
    {
        if (!OperatingSystem.IsWindows()) return new("NotSupported");
        var raw = ReadTypedDword(false, @"Software\Microsoft\Windows\CurrentVersion\Internet Settings", "ProxyEnable");
        return Interpret(raw.Status, raw.Length, raw.Data);
    }

    internal static (int Status, uint Length, uint Data) ReadTypedDword(bool machine, string subKey, string value)
    {
        // REG_DWORD only. Do not copy or expand any strings.
        const uint flags = 0x00000010 | 0x10000000 | 0x20000000;
        uint length = sizeof(uint);
        var key = (nint)(machine ? unchecked((int)0x80000002) : unchecked((int)0x80000001));
        int status = ReadDword(key, subKey, value, flags, 0, out uint data, ref length);
        return (status, length, data);
    }

    [LibraryImport("advapi32.dll", EntryPoint = "RegGetValueW", StringMarshalling = StringMarshalling.Utf16)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int ReadDword(nint key, string subKey, string value, uint flags, nint type,
        out uint data, ref uint length);
}
