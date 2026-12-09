using System.Runtime.InteropServices;
using EMI.Abstractions;
using EMI.Domain;

namespace EMI.Infrastructure.Windows.Collectors;

public sealed partial class WindowsLicenseCollector : ICollector
{
    private const uint ProductUnlicensed = 0xABCDABCD;
    private readonly Func<bool> isSupported;
    private readonly Func<uint?> getSku;

    public WindowsLicenseCollector() : this(OperatingSystem.IsWindows, ReadSku)
    {
    }

    internal WindowsLicenseCollector(Func<bool> isSupported, Func<uint?> getSku)
    {
        this.isSupported = isSupported;
        this.getSku = getSku;
    }

    public CollectorDescriptor Descriptor { get; } = new("37", "Licenses");

    public Task<Collection> CollectAsync(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (!isSupported())
            return Task.FromResult(new Collection(RunStatus.NotSupported, "Live collection requires Windows.", []));

        uint? reportedSku = getSku();
        // The undefined and unlicensed sentinel values are not edition SKUs.
        uint? sku = reportedSku is > 0 and not ProductUnlicensed ? reportedSku : null;
        string status = sku.HasValue ? "Present" : reportedSku.HasValue ? "Unresolved" : "NotAccessible";
        return Task.FromResult(new Collection(RunStatus.Partial,
            "Windows edition SKU only. Activation status and license entitlement were not queried.",
            [new Observation("windowsLicense", "editionSku", sku, "GetProductInfo", DateTimeOffset.UtcNow,
                ValueStatus: status)]));
    }

    private static uint? ReadSku()
    {
        Version version = Environment.OSVersion.Version;
        // The supported Windows desktop/server versions use major.minor with no service-pack version.
        return GetProductInfo((uint)version.Major, (uint)version.Minor, 0, 0, out uint sku) ? sku : null;
    }

    [LibraryImport("kernel32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetProductInfo(uint majorVersion, uint minorVersion, uint servicePackMajor,
        uint servicePackMinor, out uint productType);
}
