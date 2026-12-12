using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using EMI.Domain;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;

namespace EMI.Infrastructure.Windows.Collectors;

public sealed partial class WindowsDriverCollector
{
    private readonly bool presentOnly;
    private const string DeviceSource = "SetupAPI present device software key";

    /// <summary>Limits package reads to software keys attached to currently present devices.</summary>
    public WindowsDriverCollector(DateTimeOffset approvedAtUtc, bool presentDevicesOnly)
        : this(approvedAtUtc) => presentOnly = presentDevicesOnly;

    [StructLayout(LayoutKind.Sequential)]
    private struct DeviceInfo
    {
        public uint Size;
        public Guid ClassGuid;
        public uint Instance;
        public nuint Reserved;
    }

    [LibraryImport("setupapi.dll", EntryPoint = "SetupDiGetClassDevsW", SetLastError = true)]
    private static partial nint GetDevices(nint classId, nint enumerator, nint window, uint flags);

    [LibraryImport("setupapi.dll", EntryPoint = "SetupDiEnumDeviceInfo", SetLastError = true)]
    private static partial int NextDevice(nint set, uint index, ref DeviceInfo info);

    [LibraryImport("setupapi.dll", EntryPoint = "SetupDiOpenDevRegKey", SetLastError = true)]
    private static partial nint OpenSoftware(nint set, ref DeviceInfo info, uint scope, uint profile,
        uint kind, uint access);

    [LibraryImport("setupapi.dll", EntryPoint = "SetupDiDestroyDeviceInfoList")]
    private static partial int ReleaseDevices(nint set);

    internal static Observation[] DeviceFields(int ordinal, Guid category, string? provider, string? version,
        string? date, DateTimeOffset at, string? failure = null)
    {
        string entity = $"presentDriver:{ordinal}";
        var fields = PackageFields(ordinal, failure is null ? provider : null,
            failure is null ? version : null, failure is null ? date : null, at);
        string coverage = failure ?? (fields.All(x => x.Value is not null) ? "Observed" :
            fields.Any(x => x.Value is not null) ? "Partial" : "NoMetadata");
        return [
            new(entity, "deviceClassGuid", category == Guid.Empty ? null : category.ToString("D"),
                DeviceSource, at, ValueStatus: category == Guid.Empty ? "Unresolved" : "Present",
                Classification: DataClassification.Restricted),
            new(entity, "devicePackageCoverage", coverage, DeviceSource, at),
            .. fields.Select(x => new Observation(entity, x.Field, x.Value, DeviceSource, at,
                ValueStatus: x.ValueStatus, Classification: DataClassification.Restricted))
        ];
    }

    [SupportedOSPlatform("windows")]
    private static string ReadPresent(List<Observation> rows, DateTimeOffset approved, CancellationToken token,
        ref int count)
    {
        bool Active()
        {
            token.ThrowIfCancellationRequested();
            var elapsed = DateTimeOffset.UtcNow - approved;
            return elapsed >= TimeSpan.Zero && elapsed < TimeSpan.FromMinutes(2);
        }
        if (!Active()) return "ApprovalExpired";
        // DIGCF_PRESENT | DIGCF_ALLCLASSES. No remote machine or device interface handles.
        nint set = GetDevices(0, 0, 0, 0x02 | 0x04);
        if (set == -1) return Marshal.GetLastPInvokeError() == 5 ? "NotAccessible" : "ReadFailed";
        try
        {
            bool incomplete = false;
            while (Active())
            {
                var info = new DeviceInfo { Size = (uint)Marshal.SizeOf<DeviceInfo>() };
                if (NextDevice(set, (uint)count, ref info) == 0)
                {
                    if (Marshal.GetLastPInvokeError() != 259) return "ReadFailed";
                    return incomplete ? "Partial" : count == 0 ? "NoRecords" : "Observed";
                }
                if (count >= InstalledRowLimit) return "LimitExceeded";
                if (!Active()) return "ApprovalExpired";
                string? provider = null, version = null, date = null, failure = null;
                // SetupDiOpenDevRegKey: DICS_FLAG_GLOBAL, DIREG_DRV, KEY_QUERY_VALUE.
                // https://learn.microsoft.com/windows/win32/api/setupapi/nf-setupapi-setupdiopendevregkey
                nint raw = OpenSoftware(set, ref info, 1, 0, 2, 1);
                if (raw == -1)
                    failure = Marshal.GetLastPInvokeError() switch
                    {
                        5 => "NotAccessible", 2 or 3 => "MissingKey", _ => "ReadFailed"
                    };
                else
                {
                    using var handle = new SafeRegistryHandle(raw, ownsHandle: true);
                    try
                    {
                        using var key = RegistryKey.FromHandle(handle);
                        provider = key.GetValue("ProviderName", null, RegistryValueOptions.DoNotExpandEnvironmentNames) as string;
                        version = key.GetValue("DriverVersion", null, RegistryValueOptions.DoNotExpandEnvironmentNames) as string;
                        date = key.GetValue("DriverDate", null, RegistryValueOptions.DoNotExpandEnvironmentNames) as string;
                    }
                    catch (Exception ex) when (ex is UnauthorizedAccessException or System.Security.SecurityException)
                    {
                        failure = "NotAccessible";
                    }
                    catch (IOException) { failure = "ReadFailed"; }
                }
                var record = DeviceFields(count, info.ClassGuid, provider, version, date, DateTimeOffset.UtcNow, failure);
                incomplete |= record[1].Value is not "Observed" || info.ClassGuid == Guid.Empty;
                rows.AddRange(record);
                count++;
            }
            return "ApprovalExpired";
        }
        finally { ReleaseDevices(set); }
    }
}
