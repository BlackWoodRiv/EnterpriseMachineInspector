using System.Globalization;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Principal;
using EMI.Abstractions;
using EMI.Domain;
using Microsoft.Win32.SafeHandles;

namespace EMI.Infrastructure.Windows.Collectors;

public sealed partial class WindowsExecutionContextCollector : ICollector
{
    private const int TokenElevationType = 18;
    private const int TokenElevation = 20;
    private const int TokenIntegrityLevel = 25;
    private const string IntegritySidPrefix = "S-1-16-";
    private readonly Func<ContextSnapshot?> read;

    public WindowsExecutionContextCollector() : this(ReadContext)
    {
    }

    internal WindowsExecutionContextCollector(Func<ContextSnapshot?> read) => this.read = read;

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
        return Task.FromResult(new Collection(RunStatus.Partial, "Current effective token only. Capability probes are pending.",
        [
            Observed("pid", context.ProcessId, "Environment.ProcessId"),
            Observed("effectiveAdministrator", context.EffectiveAdministrator, "WindowsPrincipal.IsInRole"),
            Observed("isElevated", context.IsElevated, "GetTokenInformation(TokenElevation)"),
            Observed("elevationTypeCode", context.ElevationType, "GetTokenInformation(TokenElevationType)"),
            Observed("elevationType", elevationType, "GetTokenInformation(TokenElevationType)",
                context.ElevationType.HasValue ? "Unresolved" : "NotAccessible"),
            Observed("integrityRid", context.IntegrityRid, "GetTokenInformation(TokenIntegrityLevel)"),
            Observed("integrityLevel", integrity, "GetTokenInformation(TokenIntegrityLevel)",
                context.IntegrityRid.HasValue ? "Unresolved" : "NotAccessible")
        ]));

        Observation Observed(string field, object? value, string source, string missingStatus = "NotAccessible") =>
            new("process", field, value, source, context.ObservedAtUtc,
                ValueStatus: value is null ? missingStatus : "Present");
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
            elevated, ReadTokenInteger(token, TokenElevationType), ReadIntegrityRid(token), DateTimeOffset.UtcNow);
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

    internal sealed record ContextSnapshot(int ProcessId, bool EffectiveAdministrator, bool? IsElevated,
        int? ElevationType, uint? IntegrityRid, DateTimeOffset ObservedAtUtc);
}
