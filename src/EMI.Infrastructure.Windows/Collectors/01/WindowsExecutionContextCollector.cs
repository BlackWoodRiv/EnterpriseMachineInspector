using System.Globalization;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Principal;
using System.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using EMI.Abstractions;
using EMI.Domain;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;

namespace EMI.Infrastructure.Windows.Collectors;

public sealed partial class WindowsExecutionContextCollector : ICollector
{
    private const int TokenElevationType = 18;
    private const int TokenElevation = 20;
    private const int TokenIntegrityLevel = 25;
    private const string IntegritySidPrefix = "S-1-16-";
    private const string RegistryProbePath = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion";
    private const int FileNotFound = unchecked((int)0x80070002);
    private const int AccessDenied = unchecked((int)0x80070005);
    private const int CryptographicObjectNotFound = unchecked((int)0x80092004);

    private readonly Func<ContextSnapshot?> read;
    private readonly IReadOnlyList<CapabilityProbe> probes;
    private readonly Func<CancellationToken, IReadOnlyList<Observation>> readMetadata;

    public WindowsExecutionContextCollector() : this(ReadContext,
    [
        new("registryRead", $@"Registry:HKLM\{RegistryProbePath}", ProbeRegistryRead),
        new("serviceEnumeration", "OpenSCManagerW(SC_MANAGER_ENUMERATE_SERVICE)", WindowsServiceCollector.ProbeEnumerationAccess),
        new("machineRootStoreRead", "X509Store:LocalMachine/Root", ProbeMachineRootStore)
    ], WindowsLocalExecutionMetadata.Read)
    {
    }

    internal WindowsExecutionContextCollector(Func<ContextSnapshot?> read, IReadOnlyList<CapabilityProbe>? probes = null,
        Func<CancellationToken, IReadOnlyList<Observation>>? readMetadata = null)
    {
        this.read = read;
        this.probes = probes ?? [];
        this.readMetadata = readMetadata ?? (_ => []);
    }

    public CollectorDescriptor Descriptor { get; } = new("01", "Execution context");

    public Task<Collection> CollectAsync(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var context = read();
        if (context is null)
            return Task.FromResult(new Collection(RunStatus.NotSupported, "Live collection requires Windows.", []));

        string? elevationType = context.ElevationType switch
        {
            1 => "Default",
            2 => "Full",
            3 => "Limited",
            _ => null
        };
        string? integrity = context.IntegrityRid switch
        {
            0 => "Untrusted",
            0x1000 => "Low",
            0x2000 => "Medium",
            0x2100 => "MediumPlus",
            0x3000 => "High",
            0x4000 => "System",
            0x5000 => "ProtectedProcess",
            _ => null
        };
        var observations = new List<Observation>
        {
            Observed("pid", context.ProcessId, "Environment.ProcessId"),
            Observed("effectiveAdministrator", context.EffectiveAdministrator, "WindowsPrincipal.IsInRole"),
            Observed("isElevated", context.IsElevated, "GetTokenInformation(TokenElevation)"),
            Observed("elevationTypeCode", context.ElevationType, "GetTokenInformation(TokenElevationType)"),
            Observed("elevationType", elevationType, "GetTokenInformation(TokenElevationType)",
                context.ElevationType.HasValue ? "Unresolved" : "NotAccessible"),
            Observed("integrityRid", context.IntegrityRid, "GetTokenInformation(TokenIntegrityLevel)"),
            Observed("integrityLevel", integrity, "GetTokenInformation(TokenIntegrityLevel)",
                context.IntegrityRid.HasValue ? "Unresolved" : "NotAccessible")
        };

        cancellationToken.ThrowIfCancellationRequested();
        observations.AddRange(readMetadata(cancellationToken));
        if (context.Privileges is not null)
            observations.AddRange(WindowsTokenPrivilegeEvidence.Project(context.Privileges, context.ObservedAtUtc));

        foreach (var probe in probes)
        {
            cancellationToken.ThrowIfCancellationRequested();
            observations.Add(new Observation("capability", probe.Name, ReadCapability(probe.Check),
                probe.Source, DateTimeOffset.UtcNow));
        }

        return Task.FromResult(new Collection(RunStatus.Partial,
            "Current effective token, bounded privilege state, coarse local execution metadata and selected local read probes. A probe covers only the named resource and access.", observations));

        Observation Observed(string field, object? value, string source, string missingStatus = "NotAccessible") =>
            new("process", field, value, source, context.ObservedAtUtc,
                ValueStatus: value is null ? missingStatus : "Present");
    }

    private static string ReadCapability(Func<bool> check)
    {
        try
        {
            return check() ? "Available" : "Missing";
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or SecurityException)
        {
            return "AccessDenied";
        }
        catch (CryptographicException ex) when (ex.HResult == AccessDenied)
        {
            return "AccessDenied";
        }
        catch (CryptographicException ex) when (ex.HResult is FileNotFound or CryptographicObjectNotFound)
        {
            return "Missing";
        }
        catch (PlatformNotSupportedException)
        {
            return "NotSupported";
        }
        catch (Exception ex) when (ex is CryptographicException or IOException)
        {
            return "Unresolved";
        }
    }

    private static bool ProbeRegistryRead()
    {
        if (!OperatingSystem.IsWindows())
            throw new PlatformNotSupportedException();

        using var machine = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
        using var key = machine.OpenSubKey(RegistryProbePath, writable: false);
        return key is not null;
    }

    private static bool ProbeMachineRootStore()
    {
        using var store = new X509Store(StoreName.Root, StoreLocation.LocalMachine);
        store.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);
        return true;
    }

    // A scalar for other read-only collectors. It neither requests elevation nor inspects a linked token.
    internal static bool? ReadCurrentTokenElevation()
    {
        if (!OperatingSystem.IsWindows())
            return null;

        try
        {
            using var identity = WindowsIdentity.GetCurrent();
            return ReadTokenInteger(identity.AccessToken, TokenElevation) is int elevation ? elevation != 0 : null;
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or SecurityException or System.ComponentModel.Win32Exception)
        {
            return null;
        }
    }

    private static ContextSnapshot? ReadContext()
    {
        if (!OperatingSystem.IsWindows())
            return null;

        using var identity = WindowsIdentity.GetCurrent();
        var principal = new WindowsPrincipal(identity);
        var token = identity.AccessToken;
        bool? elevated = ReadTokenInteger(token, TokenElevation) is int elevation ? elevation != 0 : null;
        return new ContextSnapshot(Environment.ProcessId, principal.IsInRole(WindowsBuiltInRole.Administrator),
            elevated, ReadTokenInteger(token, TokenElevationType), ReadIntegrityRid(token), DateTimeOffset.UtcNow,
            WindowsTokenPrivilegeEvidence.Read(token));
    }

    private static int? ReadTokenInteger(SafeAccessTokenHandle token, int informationClass) =>
        GetTokenInteger(token, informationClass, out int value, sizeof(int), out _) ? value : null;

    [SupportedOSPlatform("windows")]
    private static uint? ReadIntegrityRid(SafeAccessTokenHandle token)
    {
        // The first field of TOKEN_MANDATORY_LABEL is the SID pointer. The buffer owns its storage.
        GetTokenBuffer(token, TokenIntegrityLevel, IntPtr.Zero, 0, out int length);
        if (length < IntPtr.Size || length > 4096)
            return null;

        IntPtr buffer = Marshal.AllocHGlobal(length);
        try
        {
            if (!GetTokenBuffer(token, TokenIntegrityLevel, buffer, length, out _))
                return null;

            IntPtr sid = Marshal.ReadIntPtr(buffer);
            if (sid == IntPtr.Zero)
                return null;

            string label = new SecurityIdentifier(sid).Value;
            return label.StartsWith(IntegritySidPrefix, StringComparison.Ordinal) &&
                uint.TryParse(label.AsSpan(IntegritySidPrefix.Length), NumberStyles.None, CultureInfo.InvariantCulture,
                    out uint rid) ? rid : null;
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
    }

    [LibraryImport("advapi32.dll", EntryPoint = "GetTokenInformation")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetTokenInteger(
        SafeAccessTokenHandle token, int informationClass, out int information, int size, out int returnedSize);

    [LibraryImport("advapi32.dll", EntryPoint = "GetTokenInformation")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetTokenBuffer(
        SafeAccessTokenHandle token, int informationClass, IntPtr information, int size, out int returnedSize);

    internal sealed record CapabilityProbe(string Name, string Source, Func<bool> Check);

    internal sealed record ContextSnapshot(int ProcessId, bool EffectiveAdministrator, bool? IsElevated,
        int? ElevationType, uint? IntegrityRid, DateTimeOffset ObservedAtUtc,
        WindowsTokenPrivilegeEvidence.Snapshot? Privileges = null);
}
