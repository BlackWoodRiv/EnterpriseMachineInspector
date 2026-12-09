using EMI.Abstractions;
using EMI.Infrastructure.Windows.Collectors;

namespace EMI.Infrastructure.Windows;

public static class WindowsInventory
{
    public static IReadOnlyList<ICollector> CreateCollectors() =>
    [
        new WindowsExecutionContextCollector(),
        new WindowsOsCollector(),
        new WindowsHardwareCollector(),
        new WindowsVolumeCollector(),
        new WindowsLocalGroupCollector(),
        new WindowsNetworkCollector(),
        new WindowsSoftwareCollector(),
        new WindowsServiceCollector(),
        new WindowsProcessCollector(),
        new WindowsCertificateCollector(),
        new WindowsScheduledTaskCollector(),
        new WindowsStartupCollector(),
        new WindowsSecurityPostureCollector(),
        new WindowsUpdateCollector(),
        new WindowsShareCollector(),
        new WindowsDriverCollector(),
        new WindowsRemoteAccessCollector(),
        new WindowsVirtualizationCollector(),
        new WindowsRuntimeCollector(),
        new WindowsLicenseCollector(),
        new WindowsTimeCollector()
    ];
}
