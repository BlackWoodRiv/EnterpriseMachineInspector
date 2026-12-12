using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security;
using EMI.Abstractions;
using EMI.Domain;
using Microsoft.Win32;

namespace EMI.Infrastructure.Windows.Collectors;

/// <summary>Opt-in local, read-only posture assessment. Never changes protection, runs a scan,
/// reads recovery material, or contacts a remote computer.</summary>
public sealed class ApprovedPlatformPostureCollector : ICollector
{
    internal enum Channel { Defender, Tpm, BitLocker, Vbs, DefenderPolicy, VbsPolicy }
    internal sealed record Sample(string Coverage, object?[]? Values = null);
    private readonly ICollector baseline;
    private readonly DateTimeOffset approved;
    private readonly TimeProvider clock;
    private readonly Func<Channel, CancellationToken, Sample> read;

    public ApprovedPlatformPostureCollector(DateTimeOffset approved)
        : this(new WindowsSecurityPostureCollector(), approved, TimeProvider.System, ReadLocal) { }

    internal ApprovedPlatformPostureCollector(ICollector baseline, DateTimeOffset approved,
        TimeProvider clock, Func<Channel, CancellationToken, Sample> read)
    {
        this.baseline = baseline;
        this.approved = approved;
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
        var previous = approved;
        foreach (var channel in Enum.GetValues<Channel>())
        {
            token.ThrowIfCancellationRequested();
            Sample sample;
            if (!Active()) sample = new("ApprovalExpired");
            else
            {
                try { sample = read(channel, token); }
                catch (UnauthorizedAccessException) { sample = new("NotAccessible"); }
                catch (SecurityException) { sample = new("NotAccessible"); }
                catch (NotSupportedException) { sample = new("NotSupported"); }
                catch (COMException ex)
                {
                    sample = new(unchecked((uint)ex.ErrorCode) is 0x80070005 or 0x80041003 ? "NotAccessible" :
                        unchecked((uint)ex.ErrorCode) is 0x80041010 or 0x8004100E or 0x80040154
                            ? "NotSupported" : "Unavailable");
                }
                catch (Exception ex) when (ex is IOException or Microsoft.CSharp.RuntimeBinder.RuntimeBinderException)
                { sample = new("Unavailable"); }
                if (!Active()) sample = new("ApprovalExpired");
            }
            rows.AddRange(Project(channel, sample, clock.GetUtcNow()));
        }
        token.ThrowIfCancellationRequested();
        return result with { Status = RunStatus.Partial, Observations = rows.AsReadOnly(),
            Coverage = "Baseline UAC and Secure Boot, separately approved local Defender, platform and policy metadata. Provider snapshots are not effective-policy or third-party protection assessments. No remediation or recovery-material access." };

        bool Active()
        {
            token.ThrowIfCancellationRequested();
            var now = clock.GetUtcNow();
            if (approved == default || now < previous || now < approved || now - approved >= TimeSpan.FromMinutes(2))
                return false;
            previous = now;
            return true;
        }
    }

    internal static IReadOnlyList<Observation> Project(Channel channel, Sample sample, DateTimeOffset at)
    {
        var rows = new List<Observation>();
        var (entity, source, fields) = channel switch
        {
            Channel.Defender => ("security.defender", "Local MSFT_MpComputerStatus", new[] {
                "reportedAntivirusEnabled", "reportedEngineVersion", "reportedSignatureAgeDays" }),
            Channel.Tpm => ("security.tpm", "Local Win32_Tpm initial provider snapshot", new[] {
                "reportedTpmPresent", "reportedTpmEnabled", "reportedTpmActivated" }),
            Channel.BitLocker => ("security.bitLocker", "Local Win32_EncryptableVolume OS-volume snapshot", new[] {
                "reportedOsVolumeProtection", "reportedOsVolumeConversion" }),
            Channel.Vbs => ("security.vbs", "Local Win32_DeviceGuard", new[] { "reportedVbsState" }),
            Channel.DefenderPolicy => ("security.defenderPolicy", "Local Defender Group Policy registry declaration",
                new[] { "declaredRealtimeMonitoringRequired" }),
            Channel.VbsPolicy => ("security.vbsPolicy", "Local Device Guard Group Policy registry declaration",
                new[] { "declaredVbsEnabled" }),
            _ => throw new ArgumentOutOfRangeException(nameof(channel))
        };
        bool policy = channel is Channel.DefenderPolicy or Channel.VbsPolicy;
        string state = sample.Coverage;
        if (state == "Observed" && (sample.Values is null || sample.Values.Length != fields.Length))
            state = "InvalidEvidence";
        else if (state != "Observed" && sample.Values is not null)
            state = "InvalidEvidence";
        if (state is not ("Observed" or "InvalidEvidence" or "NotAccessible" or "NotSupported" or
            "Unavailable" or "NotCollected" or "NoRecords" or "Ambiguous" or "ApprovalExpired"))
            state = "InvalidEvidence";
        for (int i = 0; i < fields.Length; i++)
        {
            object? raw = state == "Observed" ? sample.Values![i] : null;
            object? value = Normalize(channel, i, raw);
            string status = value is not null ? "Present" : state != "Observed" ? state :
                raw is null ? "NotCollected" : "Unresolved";
            rows.Add(new(entity, fields[i], value, source, at.ToUniversalTime(),
                Unit: channel == Channel.Defender && i == 2 ? "days" : null,
                ValueStatus: status, EvidenceType: value is null ? "NotChecked" : policy ? "Configured" : "Observed",
                Classification: DataClassification.Restricted));
        }
        rows.Add(new(entity, "sourceCoverage", state == "Observed" && rows.Any(row => row.Value is null)
            ? "Partial" : state, source, at.ToUniversalTime(), EvidenceType: "Inferred",
            Classification: DataClassification.Restricted));
        return rows.AsReadOnly();
    }

    private static object? Normalize(Channel channel, int i, object? raw) => channel switch
    {
        Channel.Defender when i == 0 => raw is bool enabled ? enabled : null,
        Channel.Defender when i == 1 => raw is string version && version.Length is > 0 and <= 48 &&
            Version.TryParse(version, out var parsed) ? parsed.ToString() : null,
        Channel.Defender when i == 2 => Code(raw) is uint days && days <= 36500 ? days : null,
        Channel.Tpm => raw is bool flag ? flag : null,
        Channel.BitLocker when i == 0 => Code(raw) switch { 0 => "OffReported", 1 => "OnReported", _ => null },
        Channel.BitLocker when i == 1 => WindowsVolumePosture.ConversionLabel(Code(raw)),
        Channel.Vbs => Code(raw) switch { 0 => "NotEnabled", 1 => "EnabledNotRunning", 2 => "EnabledAndRunning", _ => null },
        Channel.DefenderPolicy => Code(raw) switch { 0 => true, 1 => false, _ => null },
        Channel.VbsPolicy => Code(raw) switch { 0 => false, 1 => true, _ => null },
        _ => null
    };

    private static uint? Code(object? raw) => raw switch
    {
        byte b => b, ushort s => s, uint u => u, int n when n >= 0 => (uint)n, _ => null
    };

    private static Sample ReadLocal(Channel channel, CancellationToken token)
    {
        if (!OperatingSystem.IsWindows()) return new("NotSupported");
        return ReadWindows(channel, token);
    }

    [SupportedOSPlatform("windows")]
    private static Sample ReadWindows(Channel channel, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        // Fixed read-only property allowlists; no provider methods are invoked.
        return channel switch
        {
            Channel.Defender => Query(@"root\Microsoft\Windows\Defender", "MSFT_MpComputerStatus",
                ["AntivirusEnabled", "AMEngineVersion", "AntivirusSignatureAge"], token),
            Channel.Tpm => ReadTpm(token),
            Channel.BitLocker => ReadOsVolume(token),
            Channel.Vbs => Query(@"root\Microsoft\Windows\DeviceGuard", "Win32_DeviceGuard",
                ["VirtualizationBasedSecurityStatus"], token),
            Channel.DefenderPolicy => Policy(@"SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection",
                "DisableRealtimeMonitoring"),
            Channel.VbsPolicy => Policy(@"SOFTWARE\Policies\Microsoft\Windows\DeviceGuard",
                "EnableVirtualizationBasedSecurity"),
            _ => new("NotSupported")
        };
    }

    [SupportedOSPlatform("windows")]
    private static Sample ReadTpm(CancellationToken token)
    {
        var sample = Query(@"root\CIMV2\Security\MicrosoftTpm", "Win32_Tpm",
            ["IsEnabled_InitialValue", "IsActivated_InitialValue"], token);
        return sample is { Coverage: "Observed", Values: { Length: 2 } values }
            ? new("Observed", [true, values[0], values[1]]) : sample;
    }

    [SupportedOSPlatform("windows")]
    private static Sample ReadOsVolume(CancellationToken token)
    {
        // Match the Windows installation drive only; do not retain volume identifiers or paths.
        string? root = Path.GetPathRoot(Environment.SystemDirectory);
        if (root is not { Length: 3 } || !char.IsAsciiLetter(root[0]) || root[1] != ':' || root[2] != '\\')
            return new("NotCollected");
        string drive = char.ToUpperInvariant(root[0]) + ":";
        return Query(@"root\CIMV2\Security\MicrosoftVolumeEncryption", "Win32_EncryptableVolume",
            ["ProtectionStatus", "ConversionStatus"], token, " WHERE DriveLetter='" + drive + "'");
    }

    [SupportedOSPlatform("windows")]
    private static Sample Policy(string path, string name)
    {
        using var machine = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
        using var key = machine.OpenSubKey(path, writable: false);
        var value = key?.GetValue(name, null, RegistryValueOptions.DoNotExpandEnvironmentNames);
        return value is null ? new("NotCollected") : new("Observed", [value]);
    }

    [SupportedOSPlatform("windows")]
    private static Sample Query(string ns, string className, string[] fields, CancellationToken token,
        string predicate = "")
    {
        object? locator = null, services = null, results = null;
        try
        {
            token.ThrowIfCancellationRequested();
            var type = Type.GetTypeFromProgID("WbemScripting.SWbemLocator");
            if (type is null) return new("NotSupported");
            locator = Activator.CreateInstance(type);
            if (locator is null) return new("NotSupported");
            services = ((dynamic)locator).ConnectServer(".", ns);
            token.ThrowIfCancellationRequested();
            results = ((dynamic)services!).ExecQuery(
                "SELECT " + string.Join(", ", fields) + " FROM " + className + predicate, "WQL", 48);
            object?[]? values = null;
            foreach (object row in (System.Collections.IEnumerable)results!)
            {
                try
                {
                    token.ThrowIfCancellationRequested();
                    if (values is not null) return new("Ambiguous");
                    values = new object?[fields.Length];
                    for (int i = 0; i < fields.Length; i++)
                    {
                        token.ThrowIfCancellationRequested();
                        object? properties = null, property = null;
                        try
                        {
                            properties = ((dynamic)row).Properties_;
                            property = ((dynamic)properties!).Item(fields[i], 0);
                            values[i] = ((dynamic)property!).Value;
                        }
                        catch (Exception ex) when (ex is COMException or Microsoft.CSharp.RuntimeBinder.RuntimeBinderException)
                        { values[i] = null; }
                        finally { Release(property); Release(properties); }
                    }
                }
                finally { Release(row); }
            }
            return values is null ? new("NoRecords") : new("Observed", values);
        }
        finally { Release(results); Release(services); Release(locator); }
    }

    [SupportedOSPlatform("windows")]
    private static void Release(object? value)
    {
        if (value is not null && Marshal.IsComObject(value)) _ = Marshal.ReleaseComObject(value);
    }
}
