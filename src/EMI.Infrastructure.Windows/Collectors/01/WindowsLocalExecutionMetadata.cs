using System.ComponentModel;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security;
using System.Security.Principal;
using EMI.Domain;
using Microsoft.Win32;

namespace EMI.Infrastructure.Windows.Collectors;

/// <summary>Coarse current local process metadata, without raw names or SIDs.</summary>
internal static partial class WindowsLocalExecutionMetadata
{
    internal sealed record Field(string Name, string Source, Func<object?> Read, string? Unit = null);

    [SupportedOSPlatform("windows")]
    private static object? ReadMachineCategory()
    {
        using var machine = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
        using var key = machine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\ProductOptions", writable: false);
        return MachineCategory(key?.GetValue("ProductType") as string);
    }

    internal static string? MachineCategory(string? productType) => productType switch
    {
        "WinNT" => "Client",
        "ServerNT" or "LanmanNT" => "Server",
        _ => null
    };

    [SupportedOSPlatform("windows")]
    private static object? ReadAccountCategory()
    {
        using var identity = WindowsIdentity.GetCurrent();
        var sid = identity.User;
        return sid is null ? null : AccountCategory(sid.IsWellKnown(WellKnownSidType.LocalSystemSid),
            sid.IsWellKnown(WellKnownSidType.LocalServiceSid), sid.IsWellKnown(WellKnownSidType.NetworkServiceSid));
    }

    internal static string AccountCategory(bool system, bool localService, bool networkService) =>
        system ? "System" : localService || networkService ? "Service" : "OtherAccount";

    internal static string? SessionCategory(uint? session, bool interactive) => session switch
    {
        null => null,
        0 => "SessionZero",
        _ when interactive => "Interactive",
        _ => "NonInteractive"
    };

    internal static IReadOnlyList<Observation> Read(CancellationToken token)
    {
        if (!OperatingSystem.IsWindows()) return [];
        var now = DateTimeOffset.UtcNow;
        return Project(
        [
            new("machineCategory", "Registry:HKLM ProductOptions.ProductType", ReadMachineCategory),
            new("accountCategory", "WindowsIdentity.GetCurrent: well-known SID category only", ReadAccountCategory),
            new("sessionCategory", "ProcessIdToSessionId and Environment.UserInteractive", () =>
                SessionCategory(ReadSessionId(), Environment.UserInteractive)),
            new("interactive", "Environment.UserInteractive", () => Environment.UserInteractive),
            new("processArchitecture", "RuntimeInformation.ProcessArchitecture", () => ArchitectureLabel(RuntimeInformation.ProcessArchitecture)),
            new("osArchitecture", "RuntimeInformation.OSArchitecture", () => ArchitectureLabel(RuntimeInformation.OSArchitecture)),
            new("culture", "CultureInfo.CurrentCulture", () => CultureLabel(CultureInfo.CurrentCulture)),
            new("uiCulture", "CultureInfo.CurrentUICulture", () => CultureLabel(CultureInfo.CurrentUICulture)),
            new("timeZone", "TimeZoneInfo.Local.Id", () => TimeZoneInfo.Local.Id),
            new("utcOffsetMinutes", "TimeZoneInfo.Local.GetUtcOffset at capture", () =>
                (int)TimeZoneInfo.Local.GetUtcOffset(now).TotalMinutes, "minutes")
        ], now, token);
    }

    internal static string? ArchitectureLabel(Architecture value) =>
        Enum.IsDefined(value) ? value.ToString() : null;
    internal static string CultureLabel(CultureInfo culture) =>
        culture.Name.Length == 0 ? "Invariant" : culture.Name;

    internal static IReadOnlyList<Observation> Project(IReadOnlyList<Field> fields, DateTimeOffset now,
        CancellationToken token)
    {
        var rows = new List<Observation>();
        foreach (var field in fields)
        {
            token.ThrowIfCancellationRequested();
            object? value = null;
            string status;
            try
            {
                value = field.Read();
                status = value is null ? "Unresolved" : "Present";
            }
            catch (Exception ex) when (ex is UnauthorizedAccessException or SecurityException ||
                ex is Win32Exception { NativeErrorCode: 5 })
            {
                status = "NotAccessible";
            }
            catch (PlatformNotSupportedException) { status = "NotSupported"; }
            catch (Exception ex) when (ex is IOException or Win32Exception or InvalidOperationException
                or TimeZoneNotFoundException or InvalidTimeZoneException)
            {
                status = "Unresolved";
            }
            rows.Add(new("execution:localContext", field.Name, value, field.Source, now, field.Unit,
                ValueStatus: status, EvidenceType: value is null ? "NotChecked" : "Observed",
                Classification: DataClassification.Restricted));
        }
        token.ThrowIfCancellationRequested();
        return rows.AsReadOnly();
    }

    private static uint? ReadSessionId()
    {
        if (ProcessIdToSessionId((uint)Environment.ProcessId, out uint id)) return id;
        throw new Win32Exception(Marshal.GetLastPInvokeError());
    }

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool ProcessIdToSessionId(uint processId, out uint sessionId);
}
