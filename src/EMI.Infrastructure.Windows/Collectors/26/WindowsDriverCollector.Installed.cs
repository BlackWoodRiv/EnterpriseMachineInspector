using System.Globalization;
using System.Runtime.Versioning;
using Microsoft.Win32;
using EMI.Domain;

namespace EMI.Infrastructure.Windows.Collectors;

public sealed partial class WindowsDriverCollector
{
    private const string InstalledSource = "Windows local driver class software keys";
    public const int InstalledRowLimit = 1024;
    private readonly DateTimeOffset? packageApproval;

    /// <summary>Enables local class metadata for two minutes after explicit module 26 approval.</summary>
    public WindowsDriverCollector(DateTimeOffset approvedAtUtc) : this() => packageApproval = approvedAtUtc;

    private void AddInstalled(List<Observation> rows, DateTimeOffset approved, CancellationToken token)
    {
        string status;
        int count = 0;
        try
        {
            status = !OperatingSystem.IsWindows() ? "NotSupported" :
                presentOnly ? ReadPresent(rows, approved, token, ref count) :
                ReadClasses(rows, approved, token, ref count);
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or System.Security.SecurityException)
        {
            status = "NotAccessible";
        }
        catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException)
        {
            status = "NotSupported";
        }
        catch (IOException) { status = "ReadFailed"; }
        string source = presentOnly ? DeviceSource : InstalledSource;
        rows.Add(new("localDrivers:coverage", "installedPackageCoverage", status, source, DateTimeOffset.UtcNow));
        rows.Add(new("localDrivers:coverage", "installedPackageRows", count, source, DateTimeOffset.UtcNow, "count"));
    }

    [SupportedOSPlatform("windows")]
    private static string ReadClasses(List<Observation> rows, DateTimeOffset approved, CancellationToken token, ref int count)
    {
        bool Active()
        {
            token.ThrowIfCancellationRequested();
            var elapsed = DateTimeOffset.UtcNow - approved;
            return elapsed >= TimeSpan.Zero && elapsed < TimeSpan.FromMinutes(2);
        }

        if (!Active()) return "ApprovalExpired";
        using var root = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\Class", false);
        if (root is null) return "NotCollected";
        if (root.SubKeyCount > 512) return "LimitExceeded";
        bool incomplete = false;
        int visited = 0;
        foreach (var group in root.GetSubKeyNames().Order(StringComparer.OrdinalIgnoreCase))
        {
            if (!Active()) return "ApprovalExpired";
            if (!Guid.TryParseExact(group, "B", out _)) continue;
            try
            {
                using var category = root.OpenSubKey(group, false);
                if (category is null) { incomplete = true; continue; }
                if (category.SubKeyCount > 4096 - visited) return "LimitExceeded";
                foreach (var key in category.GetSubKeyNames().Order(StringComparer.Ordinal))
                {
                    if (!Active()) return "ApprovalExpired";
                    if (++visited > 4096) return "LimitExceeded";
                    if (key.Length != 4 || !key.All(char.IsAsciiDigit)) continue;
                    if (count >= InstalledRowLimit) return "LimitExceeded";
                    using var item = category.OpenSubKey(key, false);
                    if (item is null) { incomplete = true; continue; }
                    var record = PackageFields(count,
                        item.GetValue("ProviderName", null, RegistryValueOptions.DoNotExpandEnvironmentNames) as string,
                        item.GetValue("DriverVersion", null, RegistryValueOptions.DoNotExpandEnvironmentNames) as string,
                        item.GetValue("DriverDate", null, RegistryValueOptions.DoNotExpandEnvironmentNames) as string, DateTimeOffset.UtcNow);
                    if (!record.Any(field => field.Value is not null)) { incomplete = true; continue; }
                    rows.AddRange(record);
                    count++;
                }
            }
            catch (Exception ex) when (ex is UnauthorizedAccessException or System.Security.SecurityException or IOException)
            {
                incomplete = true;
            }
        }
        return incomplete ? "Partial" : count == 0 ? "NoRecords" : "Observed";
    }

    internal static Observation[] PackageFields(int ordinal, string? provider, string? version, string? date,
        DateTimeOffset at)
    {
        Observation Field(string name, string? value) => new($"installedPackage:{ordinal}", name, value,
            InstalledSource, at, ValueStatus: value is null ? "Unresolved" : "Present",
            Classification: DataClassification.Restricted);
        var culture = CultureInfo.InvariantCulture;
        return [
            Field("installedProvider", provider is { Length: > 0 and <= 128 } &&
                !string.IsNullOrWhiteSpace(provider) && !provider.Any(char.IsControl) ? provider.Trim() : null),
            Field("installedVersion", version is { Length: <= 48 } && Version.TryParse(version, out var parsed)
                ? parsed.ToString() : null),
            Field("installedDate", date is { Length: <= 16 } && DateOnly.TryParseExact(date,
                new[] { "M/d/yyyy", "MM/dd/yyyy", "yyyy-MM-dd" }, culture, DateTimeStyles.None, out var day)
                ? day.ToString("yyyy-MM-dd", culture) : null)
        ];
    }
}
