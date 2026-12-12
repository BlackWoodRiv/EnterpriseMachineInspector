using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using EMI.Domain;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;

namespace EMI.Infrastructure.Windows.Collectors;

public sealed partial class WindowsDriverCollector
{
    private readonly bool presentOnly;
    private readonly bool includeDeviceIdentifiers;
    internal const int MaximumDeviceIdentityCharacters = 255;
    private const string DeviceSource = "SetupAPI present device software key";

    /// <summary>Limits package reads to software keys attached to currently present devices.</summary>
    public WindowsDriverCollector(DateTimeOffset approvedAtUtc, bool presentDevicesOnly,
        bool includeDeviceIdentifiers = false, bool includeDriverSigners = false) : this(approvedAtUtc)
    {
        if (includeDeviceIdentifiers && !presentDevicesOnly)
            throw new ArgumentException("Device identifiers require the present-device scope.", nameof(includeDeviceIdentifiers));
        presentOnly = presentDevicesOnly;
        this.includeDeviceIdentifiers = includeDeviceIdentifiers;
        this.includeDriverSigners = includeDriverSigners;
    }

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

    // https://learn.microsoft.com/windows/win32/api/setupapi/nf-setupapi-setupdigetdeviceinstanceidw
    [LibraryImport("setupapi.dll", EntryPoint = "SetupDiGetDeviceInstanceIdW", SetLastError = true)]
    private static unsafe partial int ReadInstanceId(nint set, ref DeviceInfo info, char* buffer,
        uint capacity, out uint required);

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

    internal static Observation DeviceIdentityField(int ordinal, string? identifier, int nativeError, DateTimeOffset at)
    {
        string status = nativeError switch
        {
            0 when identifier is { Length: > 0 and <= MaximumDeviceIdentityCharacters } &&
                identifier == identifier.Trim() && !identifier.Any(char.IsControl) &&
                identifier.Split('\\') is [var bus, var device, var instance] &&
                bus.Length > 0 && device.Length > 0 && instance.Length > 0 => "Present",
            5 => "NotAccessible",
            2 or 3 => "Missing",
            122 => "LimitExceeded",
            _ => "Unresolved"
        };
        return new($"presentDriver:{ordinal}", "deviceInstanceId", status == "Present" ? identifier : null,
            "SetupAPI local device instance identifier", at, ValueStatus: status,
            EvidenceType: status == "Present" ? "Observed" : "NotChecked", Classification: DataClassification.Restricted);
    }

    [SupportedOSPlatform("windows")]
    private static unsafe Observation ReadIdentity(nint set, ref DeviceInfo info, int ordinal, DateTimeOffset at)
    {
        Span<char> buffer = stackalloc char[MaximumDeviceIdentityCharacters + 1];
        buffer.Clear();
        int result, error;
        uint required;
        fixed (char* pointer = buffer)
        {
            result = ReadInstanceId(set, ref info, pointer, (uint)buffer.Length, out required);
            error = result == 0 ? Marshal.GetLastPInvokeError() : 0;
        }
        try
        {
            int end = buffer.IndexOf('\0');
            if (result == 0)
                return DeviceIdentityField(ordinal, null, error == 0 ? -1 : error, at);
            if (required > buffer.Length || end < 0)
                return DeviceIdentityField(ordinal, null, 122, at);
            return DeviceIdentityField(ordinal, new string(buffer[..end]), 0, at);
        }
        finally { buffer.Clear(); }
    }

    [SupportedOSPlatform("windows")]
    private string ReadPresent(List<Observation> rows, DateTimeOffset approved, CancellationToken token,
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
                if (!Active()) return "ApprovalExpired";
                var at = DateTimeOffset.UtcNow;
                var record = DeviceFields(count, info.ClassGuid, provider, version, date, at, failure);
                Observation? identity = includeDeviceIdentifiers ? ReadIdentity(set, ref info, count, at) : null;
                if (!Active()) return "ApprovalExpired";
                incomplete |= record[1].Value is not "Observed" || info.ClassGuid == Guid.Empty ||
                    (identity is not null && identity.ValueStatus != "Present");
                rows.AddRange(record);
                if (identity is not null) rows.Add(identity);
                count++;
            }
            return "ApprovalExpired";
        }
        finally { ReleaseDevices(set); }
    }
}
