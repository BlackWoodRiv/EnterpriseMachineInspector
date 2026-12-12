using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using EMI.Abstractions;
using EMI.Domain;

namespace EMI.Infrastructure.Windows.Collectors;

internal enum WindowsLicensingCoverage { NotCollected, AccessDenied, Unavailable, Observed }

internal enum WindowsActivationState
{
    Activated, NotActivated, GracePeriod, Notification,
    InitialGracePeriod, OutOfToleranceGrace, NonGenuineGrace, ExtendedGrace
}

internal enum WindowsLicenseChannel { Retail, Oem, Volume }

internal sealed record WindowsLicenseChannelEvidence(
    WindowsLicensingCoverage Coverage, WindowsLicenseChannel? Channel = null);

internal sealed record WindowsActivationEvidence(
    WindowsLicensingCoverage Coverage, WindowsActivationState? State = null,
    WindowsLicenseChannelEvidence? Licensing = null)
{
    // SoftwareLicensingProduct.LicenseStatus is a product-specific observation, not a machine-wide entitlement.
    // https://learn.microsoft.com/en-us/previous-versions/windows/desktop/sppwmi/softwarelicensingproduct
    internal static WindowsActivationEvidence FromProductLicenseStatus(WindowsLicensingCoverage coverage,
        uint? status, WindowsLicenseChannelEvidence? licensing = null)
    {
        if (coverage != WindowsLicensingCoverage.Observed)
            return new(status.HasValue ? WindowsLicensingCoverage.Unavailable : coverage, Licensing: licensing);

        WindowsActivationState? state = status switch
        {
            0 => WindowsActivationState.NotActivated,
            1 => WindowsActivationState.Activated,
            2 => WindowsActivationState.InitialGracePeriod,
            3 => WindowsActivationState.OutOfToleranceGrace,
            4 => WindowsActivationState.NonGenuineGrace,
            5 => WindowsActivationState.Notification,
            6 => WindowsActivationState.ExtendedGrace,
            _ => null
        };
        return new(coverage, state, licensing);
    }
}

internal enum WindowsEntitlementRecord { Recorded, NoRecordInSuppliedScope }

internal sealed record WindowsEntitlementExpiry(WindowsLicensingCoverage Coverage, DateTimeOffset? ExpiresAt = null);

internal sealed record WindowsEntitlementEvidence(WindowsLicensingCoverage Coverage,
    WindowsEntitlementRecord? Record = null, WindowsEntitlementExpiry? Expiry = null);

public sealed partial class WindowsLicenseCollector : ICollector
{
    private const uint ProductUnlicensed = 0xABCDABCD;
    private readonly Func<bool> isSupported;
    private readonly Func<uint?> getSku;
    private readonly Func<WindowsActivationEvidence?>? readApprovedActivation;
    private Func<CancellationToken, WindowsActivationEvidence>? readNativeActivation;

    private readonly Func<WindowsEntitlementEvidence?>? readApprovedEntitlement;

    public WindowsLicenseCollector() : this(OperatingSystem.IsWindows, ReadSku)
    {
    }

    internal WindowsLicenseCollector(Func<bool> isSupported, Func<uint?> getSku,
        Func<WindowsActivationEvidence?>? readApprovedActivation = null,
        Func<WindowsEntitlementEvidence?>? readApprovedEntitlement = null)
    {
        this.isSupported = isSupported;
        this.getSku = getSku;
        this.readApprovedActivation = readApprovedActivation;
        this.readApprovedEntitlement = readApprovedEntitlement;
    }

    /// <summary>Uses the exact local Windows licensing metadata scope after the caller has
    /// established approval. Does not retrieve keys, identifiers, or invoke activation methods.</summary>
    public static WindowsLicenseCollector ForApprovedActivation(DateTimeOffset approvedAt, DateTimeOffset expiresAt)
    {
        if (approvedAt == default || expiresAt <= approvedAt)
            throw new ArgumentException("Expected a valid licensing metadata approval window.");
        return new WindowsLicenseCollector
        {
            readNativeActivation = token => ReadScopedActivation(approvedAt, expiresAt,
                TimeProvider.System, ReadLocalActivation, token)
        };
    }

    internal static WindowsActivationEvidence ReadScopedActivation(DateTimeOffset approvedAt, DateTimeOffset expiresAt,
        TimeProvider clock, Func<CancellationToken, WindowsActivationEvidence> provider, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        var started = clock.GetUtcNow();
        if (approvedAt == default || started < approvedAt || started >= expiresAt)
            return new(WindowsLicensingCoverage.NotCollected);
        var result = provider(token);
        token.ThrowIfCancellationRequested();
        var ended = clock.GetUtcNow();
        return ended < started || ended >= expiresAt ? new(WindowsLicensingCoverage.NotCollected) : result;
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
        // Default scans still collect only edition metadata. Explicit approval enables the local provider.
        if (readApprovedActivation is not null || readNativeActivation is not null)
        {
            cancellationToken.ThrowIfCancellationRequested();
            WindowsActivationEvidence? activation = readNativeActivation is { } native
                ? native(cancellationToken) : readApprovedActivation!();
            cancellationToken.ThrowIfCancellationRequested();
            string activationSource = readNativeActivation is null ? "Supplied normalized activation evidence" :
                "Local SoftwareLicensingProduct.LicenseStatus (approved product sample)";
            string channelSource = readNativeActivation is null ? "Supplied normalized licensing metadata" :
                "Local SoftwareLicensingProduct.Description (normalized channel only)";
            var (observedState, activationStatus) = Normalize(activation?.Coverage, activation?.State);
            observations.Add(new("windowsLicense.activation", "activationState", observedState,
                activationSource, DateTimeOffset.UtcNow,
                ValueStatus: activationStatus, Classification: DataClassification.Restricted));
            var licensing = activation?.Licensing;
            var (channel, channelStatus) = Normalize(licensing?.Coverage ?? WindowsLicensingCoverage.NotCollected, licensing?.Channel);
            observations.Add(new("windowsLicense.licensing", "licenseChannel", channel,
                channelSource, DateTimeOffset.UtcNow,
                ValueStatus: channelStatus, Classification: DataClassification.Restricted));
        }

        string coverage = readNativeActivation is not null
            ? "Windows edition SKU and approved local product activation and normalized licensing channel. No activation or entitlement determination."
            : readApprovedActivation is null
                ? "Windows edition SKU only. Activation status and license entitlement were not queried."
                : "Windows edition SKU and scoped supplied activation and licensing metadata.";
        if (readApprovedEntitlement is not null)
        {
            cancellationToken.ThrowIfCancellationRequested();
            WindowsEntitlementEvidence? supplied = readApprovedEntitlement();
            var (record, recordStatus) = Normalize(supplied?.Coverage, supplied?.Record);
            var (expiry, expiryStatus) = NormalizeExpiry(supplied, recordStatus);
            var observedAt = DateTimeOffset.UtcNow;
            const string entity = "windowsLicense.entitlement";
            const string source = "Supplied entitlement record; not a legal compliance determination";
            observations.Add(new(entity, "suppliedEntitlementRecord", record, source, observedAt,
                ValueStatus: recordStatus, EvidenceType: "Observed", Classification: DataClassification.Restricted));
            observations.Add(new(entity, "suppliedExpiryUtc", expiry, source, observedAt,
                ValueStatus: expiryStatus, EvidenceType: "Observed", Classification: DataClassification.Restricted));
            coverage += " Scoped supplied entitlement metadata is shown separately; it does not determine legal compliance.";
        }

        return Task.FromResult(new Collection(RunStatus.Partial, coverage, observations));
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

    private static (DateTimeOffset? Value, string Status) NormalizeExpiry(
        WindowsEntitlementEvidence? supplied, string recordStatus)
    {
        if (supplied?.Expiry is not { } expiry)
            return (null, "NotCollected");
        if (recordStatus != "Present" || supplied.Record != WindowsEntitlementRecord.Recorded)
            return (null, "Unresolved");

        return (expiry.Coverage, expiry.ExpiresAt) switch
        {
            (WindowsLicensingCoverage.Observed, DateTimeOffset value) when value != default => (value.ToUniversalTime(), "Present"),
            (WindowsLicensingCoverage.AccessDenied, null) => (null, "NotAccessible"),
            (WindowsLicensingCoverage.NotCollected, null) => (null, "NotCollected"),
            _ => (null, "Unresolved")
        };
    }

    internal static WindowsLicenseChannelEvidence NormalizeChannel(string? description)
    {
        // Only a fixed suffix is interpreted. The raw provider description never enters output.
        if (description is null || description.Length > 512)
            return new(WindowsLicensingCoverage.Unavailable);
        string label = description[(description.LastIndexOf(',') + 1)..].Trim().ToUpperInvariant();
        WindowsLicenseChannel? channel = label switch
        {
            "RETAIL CHANNEL" => WindowsLicenseChannel.Retail,
            "OEM_DM CHANNEL" or "OEM_SLP CHANNEL" or "OEM_COA_NSLP CHANNEL" or "OEM_COA CHANNEL" =>
                WindowsLicenseChannel.Oem,
            "VOLUME_KMSCLIENT CHANNEL" or "VOLUME_MAK CHANNEL" or "VOLUME_GVLK CHANNEL" =>
                WindowsLicenseChannel.Volume,
            _ => null
        };
        return channel.HasValue ? new(WindowsLicensingCoverage.Observed, channel)
            : new(WindowsLicensingCoverage.Unavailable);
    }

    internal static WindowsActivationEvidence SelectProductEvidence(
        IReadOnlyList<(uint? Status, WindowsLicenseChannelEvidence Channel)> rows)
    {
        // Multiple matching products do not establish which SKU is current, even if states agree.
        return rows.Count == 1
            ? WindowsActivationEvidence.FromProductLicenseStatus(WindowsLicensingCoverage.Observed,
                rows[0].Status, rows[0].Channel)
            : new(WindowsLicensingCoverage.Unavailable);
    }

    private static WindowsActivationEvidence ReadLocalActivation(CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        if (!OperatingSystem.IsWindows())
            return new(WindowsLicensingCoverage.Unavailable);
        return ReadWindowsActivation(token);
    }

    [SupportedOSPlatform("windows")]
    private static WindowsActivationEvidence ReadWindowsActivation(CancellationToken token)
    {
        // Fixed local namespace, fixed Windows application ID, non-addon products with an installed
        // key. The key field is only a server-side presence predicate and is never selected or read.
        const string query = "SELECT LicenseStatus, Description FROM SoftwareLicensingProduct " +
            "WHERE ApplicationID = '55c92734-d682-4d71-983e-d6ec3f16059f' " +
            "AND LicenseIsAddon = FALSE AND PartialProductKey IS NOT NULL";
        object? locator = null, services = null, results = null;
        try
        {
            var type = Type.GetTypeFromProgID("WbemScripting.SWbemLocator");
            if (type is null) return new(WindowsLicensingCoverage.Unavailable);
            locator = Activator.CreateInstance(type);
            if (locator is null) return new(WindowsLicensingCoverage.Unavailable);
            services = ((dynamic)locator).ConnectServer(".", @"root\cimv2");
            token.ThrowIfCancellationRequested();
            results = ((dynamic)services!).ExecQuery(query, "WQL", 48);
            token.ThrowIfCancellationRequested();
            var rows = new List<(uint? Status, WindowsLicenseChannelEvidence Channel)>(2);
            foreach (object row in (System.Collections.IEnumerable)results!)
            {
                try
                {
                    token.ThrowIfCancellationRequested();
                    if (rows.Count != 0)
                        return new(WindowsLicensingCoverage.Unavailable);
                    dynamic item = row;
                    object? rawStatus = item.LicenseStatus;
                    uint? status = rawStatus switch
                    {
                        uint value => value,
                        int value when value >= 0 => (uint)value,
                        _ => null
                    };
                    string? description = item.Description as string;
                    rows.Add((status, NormalizeChannel(description)));
                }
                finally { Release(row); }
            }
            return SelectProductEvidence(rows);
        }
        catch (UnauthorizedAccessException) { return new(WindowsLicensingCoverage.AccessDenied); }
        catch (COMException ex)
        {
            return new(unchecked((uint)ex.ErrorCode) is 0x80070005 or 0x80041003
                ? WindowsLicensingCoverage.AccessDenied : WindowsLicensingCoverage.Unavailable);
        }
        catch (Microsoft.CSharp.RuntimeBinder.RuntimeBinderException)
        { return new(WindowsLicensingCoverage.Unavailable); }
        finally
        {
            Release(results);
            Release(services);
            Release(locator);
        }

        static void Release(object? value)
        {
            if (value is not null && Marshal.IsComObject(value))
                Marshal.ReleaseComObject(value);
        }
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
