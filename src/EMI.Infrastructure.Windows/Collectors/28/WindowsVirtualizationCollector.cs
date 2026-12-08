using System.Runtime.InteropServices;
using EMI.Abstractions;
using EMI.Domain;

namespace EMI.Infrastructure.Windows.Collectors;

public sealed partial class WindowsVirtualizationCollector : ICollector
{
    // WinNT.h processor feature identifiers used by IsProcessorFeaturePresent.
    internal const uint SecondLevelAddressTranslation = 20;
    internal const uint FirmwareVirtualization = 21;

    private readonly Func<bool> isSupported;
    private readonly Func<uint, bool> readFeature;

    public WindowsVirtualizationCollector() : this(OperatingSystem.IsWindows, IsProcessorFeaturePresent)
    {
    }

    internal WindowsVirtualizationCollector(Func<bool> isSupported, Func<uint, bool> readFeature)
    {
        this.isSupported = isSupported;
        this.readFeature = readFeature;
    }

    public CollectorDescriptor Descriptor { get; } = new("28", "Virtualization");

    public Task<Collection> CollectAsync(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (!isSupported())
            return Task.FromResult(new Collection(RunStatus.NotSupported, "Live collection requires Windows.", []));

        var observations = new List<Observation>
        {
            Read("secondLevelAddressTranslationReported", SecondLevelAddressTranslation,
                "PF_SECOND_LEVEL_ADDRESS_TRANSLATION"),
            Read("firmwareVirtualizationReported", FirmwareVirtualization, "PF_VIRT_FIRMWARE_ENABLED")
        };

        return Task.FromResult(new Collection(RunStatus.Partial,
            "Processor features visible to Windows. Hypervisor identity, nested virtualization and VM inventory were not queried.",
            observations));

        Observation Read(string field, uint feature, string nativeName)
        {
            cancellationToken.ThrowIfCancellationRequested();
            return new Observation("virtualization", field, readFeature(feature),
                $"IsProcessorFeaturePresent({nativeName})", DateTimeOffset.UtcNow);
        }
    }

    [LibraryImport("kernel32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool IsProcessorFeaturePresent(uint feature);
}
