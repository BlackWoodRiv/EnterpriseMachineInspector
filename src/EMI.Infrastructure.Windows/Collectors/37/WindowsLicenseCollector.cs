using System.Runtime.InteropServices;
using EMI.Abstractions;
using EMI.Domain;

namespace EMI.Infrastructure.Windows.Collectors;

internal enum WindowsLicensingCoverage { NotCollected, AccessDenied, Unavailable, Observed }

internal enum WindowsActivationState { Activated, NotActivated, GracePeriod, Notification }

internal enum WindowsLicenseChannel { Retail, Oem, Volume }

internal sealed record WindowsLicenseChannelEvidence(
    WindowsLicensingCoverage Coverage, WindowsLicenseChannel? Channel = null);

internal sealed record WindowsActivationEvidence(
    WindowsLicensingCoverage Coverage, WindowsActivationState? State = null,
    WindowsLicenseChannelEvidence? Licensing = null);

public sealed partial class WindowsLicenseCollector : ICollector
{
    private const uint ProductUnlicensed = 0xABCDABCD;
    private readonly Func<bool> isSupported;
    private readonly Func<uint?> getSku;
    private readonly Func<WindowsActivationEvidence?>? readApprovedActivation;

    public WindowsLicenseCollector() : this(OperatingSystem.IsWindows, ReadSku)
    {
    }

    internal WindowsLicenseCollector(Func<bool> isSupported, Func<uint?> getSku,
        Func<WindowsActivationEvidence?>? readApprovedActivation = null)
    {
        this.isSupported = isSupported;
        this.getSku = getSku;
        this.readApprovedActivation = readApprovedActivation;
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
        var observations = new List<Observation>
        {
            new("windowsLicense", "editionSku", sku, "GetProductInfo", DateTimeOffset.UtcNow,
                ValueStatus: status)
        };
        // The default collector has no activation provider. A fixture or approved future adapter
        // supplies only typed evidence, never product identifiers, keys or provider payloads.
        if (readApprovedActivation is not null)
        {
            cancellationToken.ThrowIfCancellationRequested();
            WindowsActivationEvidence? activation = readApprovedActivation();
            var (observedState, activationStatus) = Normalize(activation?.Coverage, activation?.State);
            observations.Add(new("windowsLicense.activation", "activationState", observedState,
                "Supplied normalized activation evidence", DateTimeOffset.UtcNow,
                ValueStatus: activationStatus, Classification: DataClassification.Restricted));
            var licensing = activation?.Licensing;
            var (channel, channelStatus) = Normalize(licensing?.Coverage ?? WindowsLicensingCoverage.NotCollected, licensing?.Channel);
            observations.Add(new("windowsLicense.licensing", "licenseChannel", channel,
                "Supplied normalized licensing metadata", DateTimeOffset.UtcNow,
                ValueStatus: channelStatus, Classification: DataClassification.Restricted));
        }

        return Task.FromResult(new Collection(RunStatus.Partial, readApprovedActivation is null
            ? "Windows edition SKU only. Activation status and license entitlement were not queried."
            : "Windows edition SKU and scoped supplied activation and licensing metadata.",
            observations));
    }

    private static (string? Value, string Status) Normalize<T>(WindowsLicensingCoverage? coverage, T? value)
        where T : struct, Enum =>
        (coverage, value) switch
        {
            (WindowsLicensingCoverage.AccessDenied, null) => (null, "NotAccessible"),
            (WindowsLicensingCoverage.NotCollected, null) => (null, "NotCollected"),
            (WindowsLicensingCoverage.Observed, T observed) when Enum.IsDefined(observed) =>
                (observed.ToString(), "Present"),
            _ => (null, "Unresolved")
        };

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
