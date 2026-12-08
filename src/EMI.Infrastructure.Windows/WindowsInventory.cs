using System.Runtime.InteropServices;
using System.Security.Principal;
using EMI.Abstractions;
using EMI.Domain;
using EMI.Infrastructure.Windows.Collectors;
using Microsoft.Win32.SafeHandles;

namespace EMI.Infrastructure.Windows;

public static partial class WindowsInventory
{
    private sealed class LocalCollector(
        string id, string name, Func<CancellationToken, Collection> read) : ICollector
    {
        public CollectorDescriptor Descriptor { get; } = new(id, name);

        public Task<Collection> CollectAsync(CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (!OperatingSystem.IsWindows())
                return Task.FromResult(WindowsRequired());
            return Task.FromResult(read(cancellationToken));
        }
    }

    public static IReadOnlyList<ICollector> CreateCollectors() =>
    [
        new LocalCollector("01", "Execution context", _ => ExecutionContext()),
        new WindowsOsCollector(),
        new WindowsHardwareCollector(),
        new WindowsVolumeCollector(),
        new WindowsNetworkCollector(),
        new WindowsSoftwareCollector(),
        new WindowsServiceCollector(),
        new WindowsProcessCollector(),
        new WindowsCertificateCollector(),
        new WindowsRuntimeCollector(),
        new WindowsTimeCollector()
    ];

    private static Collection WindowsRequired() =>
        new(RunStatus.NotSupported, "Live collection requires Windows.", []);

    private static Collection ExecutionContext()
    {
        if (!OperatingSystem.IsWindows())
            return WindowsRequired();

        using var identity = WindowsIdentity.GetCurrent();
        var principal = new WindowsPrincipal(identity);
        bool hasElevation = GetTokenInformation(identity.AccessToken, 20, out int elevation, sizeof(int), out _);
        return new Collection(RunStatus.Partial, "Current process token only; capability probes are pending.",
        [
            Observed("process", "pid", Environment.ProcessId, "Environment.ProcessId"),
            Observed("process", "effectiveAdministrator", principal.IsInRole(WindowsBuiltInRole.Administrator),
                "WindowsPrincipal.IsInRole"),
            Observed("process", "isElevated", hasElevation ? elevation != 0 : null, "GetTokenInformation(TokenElevation)",
                valueStatus: hasElevation ? "Present" : "NotAccessible")
        ]);
    }

    private static Observation Observed(string entity, string field, object? value, string source,
        string? unit = null, string valueStatus = "Present") =>
        new(entity, field, value, source, DateTimeOffset.UtcNow, unit, valueStatus);

    [LibraryImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetTokenInformation(
        SafeAccessTokenHandle token, int informationClass, out int information, int size, out int returnedSize);
}
