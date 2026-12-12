using System.Runtime.InteropServices;
using EMI.Domain;

namespace EMI.Infrastructure.Windows.Collectors;

/// <summary>Reads aggregate system power status, not individual battery identities or capacities.</summary>
internal static partial class WindowsSystemPowerStatus
{
    internal static IReadOnlyList<Observation> Read(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        bool success = GetSystemPowerStatus(out var status);
        int error = success ? 0 : Marshal.GetLastPInvokeError();
        cancellationToken.ThrowIfCancellationRequested();
        return Project(success, error, status.AcLineStatus, status.BatteryFlag,
            status.BatteryLifePercent, DateTimeOffset.UtcNow);
    }

    // https://learn.microsoft.com/windows/win32/api/winbase/ns-winbase-system_power_status
    internal static IReadOnlyList<Observation> Project(bool success, int error, byte ac,
        byte flag, byte percent, DateTimeOffset now)
    {
        const string source = "GetSystemPowerStatus";
        const string entity = "power:system";
        string unavailable = error == 5 ? "NotAccessible" : "Unresolved";
        if (!success)
            return
            [
                new(entity, "acLineStatus", null, source, now, ValueStatus: unavailable),
                new(entity, "batteryPresent", null, source, now, ValueStatus: unavailable),
                new(entity, "batteryCharging", null, source, now, ValueStatus: unavailable),
                new(entity, "batteryChargePercent", null, source, now, "percent", unavailable)
            ];

        string? acState = ac switch { 0 => "Offline", 1 => "Online", _ => null };
        // 255 means unknown; bit 7 alone means no system battery.
        // Reserved bits and contradictory no-battery combinations are unresolved.
        bool? present = flag == 128 ? false : flag <= 15 ? true : null;
        bool? charging = present == true ? (flag & 8) != 0 : null;
        int? charge = present == true && percent <= 100 ? (int)percent : null;
        string batteryValueStatus = present == false ? "NotSupported" : "Unresolved";
        return
        [
            new(entity, "acLineStatus", acState, source, now,
                ValueStatus: acState is null ? "Unresolved" : "Present"),
            new(entity, "batteryPresent", present, source, now,
                ValueStatus: present.HasValue ? "Present" : "Unresolved"),
            new(entity, "batteryCharging", charging, source, now,
                ValueStatus: charging.HasValue ? "Present" : batteryValueStatus),
            new(entity, "batteryChargePercent", charge, source, now, "percent",
                charge.HasValue ? "Present" : batteryValueStatus)
        ];
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct SystemPowerStatus
    {
        public byte AcLineStatus;
        public byte BatteryFlag;
        public byte BatteryLifePercent;
        public byte SystemStatusFlag;
        public uint BatteryLifeTime;
        public uint BatteryFullLifeTime;
    }

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetSystemPowerStatus(out SystemPowerStatus status);
}
