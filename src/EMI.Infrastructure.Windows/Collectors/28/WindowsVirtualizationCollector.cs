using System.Runtime.InteropServices;
using System.Runtime.Intrinsics.X86;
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
    private readonly Func<int?> readCpuidFeatures;
    private readonly Func<CancellationToken, IReadOnlyList<Observation>>? readWslRegistrations;
    private readonly Func<CancellationToken, IReadOnlyList<Observation>>? readHyperV;

    public WindowsVirtualizationCollector() : this(OperatingSystem.IsWindows, IsProcessorFeaturePresent, ReadCpuidFeatures)
    {
    }

    /// <summary>Only use after explicit approval of current-user WSL registration metadata.</summary>
    public static WindowsVirtualizationCollector ForApprovedCurrentUserWslMetadata() =>
        new(OperatingSystem.IsWindows, IsProcessorFeaturePresent, ReadCpuidFeatures, WindowsWslRegistrationInventory.Read);

    /// <summary>Only use after explicit approval of local Hyper-V inventory.</summary>
    public static WindowsVirtualizationCollector ForApprovedLocalHyperVMetadata() =>
        new(OperatingSystem.IsWindows, IsProcessorFeaturePresent, ReadCpuidFeatures, readHyperV: WindowsHyperVInventory.Read);

    internal WindowsVirtualizationCollector(
        Func<bool> isSupported, Func<uint, bool> readFeature, Func<int?> readCpuidFeatures,
        Func<CancellationToken, IReadOnlyList<Observation>>? readWslRegistrations = null,
        Func<CancellationToken, IReadOnlyList<Observation>>? readHyperV = null)
    {
        this.isSupported = isSupported;
        this.readFeature = readFeature;
        this.readCpuidFeatures = readCpuidFeatures;
        this.readWslRegistrations = readWslRegistrations;
        this.readHyperV = readHyperV;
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

        cancellationToken.ThrowIfCancellationRequested();
        // Microsoft Hypervisor TLFS, Feature Discovery: CPUID leaf 1 ECX bit 31.
        // This is the view exposed to the running process, including a root partition.
        int? cpuid = readCpuidFeatures();
        const string cpuidSource = "CPUID.01H:ECX[31]";
        bool? hypervisorBit = cpuid.HasValue ? (cpuid.Value & int.MinValue) != 0 : null;
        var observedAt = DateTimeOffset.UtcNow;
        observations.Add(new Observation("virtualization", "hypervisorPresentReported",
            hypervisorBit, cpuidSource, observedAt,
            ValueStatus: hypervisorBit.HasValue ? "Present" : "NotSupported"));
        observations.Add(new Observation("virtualization:coverage", "hypervisorProbeCoverage",
            hypervisorBit switch { true => "ObservedBitSet", false => "ObservedBitClear", null => "NotSupported" },
            cpuidSource, observedAt, EvidenceType: "Inferred"));

        cancellationToken.ThrowIfCancellationRequested();
        if (readWslRegistrations is not null)
            observations.AddRange(readWslRegistrations(cancellationToken));
        cancellationToken.ThrowIfCancellationRequested();
        if (readHyperV is not null)
            observations.AddRange(readHyperV(cancellationToken));
        return Task.FromResult(new Collection(RunStatus.Partial,
            readHyperV is not null
                ? "Processor features and explicitly approved local Hyper-V state and resource association counts. No guest contents, device paths or network addresses were queried."
                : readWslRegistrations is null
                    ? "Processor features and the x86/x64 hypervisor-present bit visible to the running process. Hypervisor identity, nested virtualization and VM inventory were not queried."
                    : "Processor features and explicitly approved current-user WSL registration metadata. Guest runtime state, contents and Hyper-V VM inventory were not queried.",
            observations));

        Observation Read(string field, uint feature, string nativeName)
        {
            cancellationToken.ThrowIfCancellationRequested();
            return new Observation("virtualization", field, readFeature(feature),
                $"IsProcessorFeaturePresent({nativeName})", DateTimeOffset.UtcNow);
        }
    }

    private static int? ReadCpuidFeatures() =>
        X86Base.IsSupported ? X86Base.CpuId(1, 0).Ecx : null;

    [LibraryImport("kernel32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool IsProcessorFeaturePresent(uint feature);
}
