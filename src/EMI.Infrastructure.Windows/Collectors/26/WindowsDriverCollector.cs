using EMI.Abstractions;
using EMI.Domain;
using Snapshot = EMI.Infrastructure.Windows.Collectors.WindowsServiceCollector.ServiceSnapshot;

namespace EMI.Infrastructure.Windows.Collectors;

public sealed partial class WindowsDriverCollector : ICollector
{
    private const string Source = "Service Control Manager:EnumServicesStatusExW(SERVICE_DRIVER)";
    private readonly Func<bool> isSupported;
    private readonly Func<CancellationToken, Snapshot> takeSnapshot;
    private readonly IReadOnlyDictionary<string, DriverPackageEvidence>? packageEvidence;
    private readonly IReadOnlyList<SignedDriverObservation>? signedDriverEvidence;

    public WindowsDriverCollector() : this(OperatingSystem.IsWindows, WindowsServiceCollector.ReadLocalDrivers)
    {
    }

    internal WindowsDriverCollector(Func<bool> isSupported, Func<CancellationToken, Snapshot> takeSnapshot,
        IReadOnlyDictionary<string, DriverPackageEvidence>? packageEvidence = null,
        IReadOnlyList<SignedDriverObservation>? signedDriverEvidence = null)
    {
        this.isSupported = isSupported;
        this.takeSnapshot = takeSnapshot;
        this.packageEvidence = packageEvidence;
        this.signedDriverEvidence = signedDriverEvidence;
    }

    public CollectorDescriptor Descriptor { get; } = new("26", "Drivers");

    public Task<Collection> CollectAsync(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (!isSupported())
            return Task.FromResult(new Collection(RunStatus.NotSupported, "Live collection requires Windows.", []));

        var snapshot = takeSnapshot(cancellationToken);
        var observations = new List<Observation>
        {
            new("localDrivers", "observedDriverCount", snapshot.Services.Count, Source, snapshot.ObservedAtUtc, "count")
        };
        var packages = packageEvidence is null ? null :
            IndexPackages(packageEvidence, observations, snapshot.ObservedAtUtc, cancellationToken);
        var signed = signedDriverEvidence is null ? null :
            IndexSignedDrivers(signedDriverEvidence, observations, snapshot.ObservedAtUtc, cancellationToken);
        int supportedTypeCount = 0;
        foreach (var driver in snapshot.Services)
        {
            cancellationToken.ThrowIfCancellationRequested();
            string entity = $"driver:{driver.Name}";
            string? kind = driver.ServiceType switch
            {
                1 => "Kernel",
                2 => "FileSystem",
                8 => "FileSystemRecognizer",
                _ => null
            };
            if (kind is not null) supportedTypeCount++;
            string? state = WindowsServiceCollector.DescribeState(driver.State);
            observations.Add(new Observation(entity, "name", driver.Name, Source, snapshot.ObservedAtUtc));
            observations.Add(new Observation(entity, "displayName", driver.DisplayName, Source, snapshot.ObservedAtUtc));
            observations.Add(new Observation(entity, "typeCode", driver.ServiceType, Source, snapshot.ObservedAtUtc));
            observations.Add(new Observation(entity, "type", kind, Source, snapshot.ObservedAtUtc,
                ValueStatus: kind is null ? "Unresolved" : "Present"));
            observations.Add(new Observation(entity, "stateCode", driver.State, Source, snapshot.ObservedAtUtc));
            observations.Add(new Observation(entity, "state", state, Source, snapshot.ObservedAtUtc,
                ValueStatus: state is null ? "Unresolved" : "Present"));
            if (packages?.TryGetValue(driver.Name, out var supplied) == true)
            {
                if (supplied.Conflicting)
                {
                    observations.Add(new(entity, "driverPackageMatch", "Conflicting",
                        "Supplied normalized driver package declaration", snapshot.ObservedAtUtc,
                        EvidenceType: "Inferred", Classification: DataClassification.Restricted));
                }
                else AddPackageEvidence(observations, entity, supplied.Metadata, snapshot.ObservedAtUtc);
            }
            if (signed is not null)
            {
                signed.TryGetValue(driver.Name, out var match);
                AddSignedDriverEvidence(observations, entity, match, snapshot.ObservedAtUtc);
            }
        }

        observations.Add(new Observation("localDrivers:coverage", "sampledDriverTypesKnown",
            supportedTypeCount, Source, snapshot.ObservedAtUtc, "count", EvidenceType: "Inferred"));
        observations.Add(new Observation("localDrivers:coverage", "sampledDriverTypesUnresolved",
            snapshot.Services.Count - supportedTypeCount, Source, snapshot.ObservedAtUtc, "count", EvidenceType: "Inferred"));
        observations.Add(new Observation("localDrivers:coverage", "driverSampleTruncated",
            snapshot.Truncated, Source, snapshot.ObservedAtUtc, EvidenceType: "Inferred"));

        string coverage = packageEvidence is null
            ? "Visible local SCM driver services. PnP devices, driver packages and binaries were not queried."
            : "Visible SCM driver services and independently supplied package metadata. No PnP or driver binary query.";
        if (packageApproval is { } approved)
        {
            AddInstalled(observations, approved, cancellationToken);
            if (includeDriverSigners)
                AppendNativeSignerSample(observations, approved, TimeProvider.System, cancellationToken, ReadNativeSignerRecords);
            coverage = presentOnly
                ? "SCM services and software keys of present devices. Device ordinals are scan-local. No binary verification."
                : "SCM services and separately scoped local driver class records. Class entries may be stale; no service binding, device identity or binary verification.";
            if (includeDeviceIdentifiers)
                coverage += " Explicitly approved local PnP instance identifiers are restricted metadata; no interface paths or remote access.";
        }
        if (includeDriverSigners)
            coverage += " Separately approved local WMI signer and INF metadata; not independent signature verification.";
        if (signedDriverEvidence is not null)
            coverage += " Independently supplied signed-driver declaration evidence.";
        return Task.FromResult(new Collection(RunStatus.Partial, coverage,
            observations, snapshot.Truncated ? "DriverEnumerationLimit" : null));
    }

    internal const int MaximumPackageRows = 256;
    private sealed record PackageMatch(DriverPackageEvidence Metadata, bool Conflicting = false);

    private static Dictionary<string, PackageMatch>? IndexPackages(
        IReadOnlyDictionary<string, DriverPackageEvidence> evidence, List<Observation> output,
        DateTimeOffset observedAt, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        const string provenance = "Supplied normalized driver package declaration";
        if (evidence.Count > MaximumPackageRows) return Finish("LimitExceeded", null);
        var index = new Dictionary<string, PackageMatch>(StringComparer.OrdinalIgnoreCase);
        int examined = 0;
        foreach (var (name, metadata) in evidence)
        {
            token.ThrowIfCancellationRequested();
            if (++examined > MaximumPackageRows) return Finish("LimitExceeded", null);
            if (name is not { Length: > 0 and <= 256 } || name != name.Trim() ||
                name.Any(char.IsControl) || name.IndexOfAny(['/', '\\']) >= 0 || metadata is null)
                return Finish("InvalidEvidence", null);
            if (!index.TryGetValue(name, out var prior))
                index.Add(name, new(metadata));
            else if (prior.Metadata != metadata)
                index[name] = prior with { Conflicting = true };
        }
        return Finish(index.Values.Any(x => x.Conflicting) ? "Conflicting" : "Supplied", index);

        Dictionary<string, PackageMatch>? Finish(string status, Dictionary<string, PackageMatch>? result)
        {
            output.Add(new("localDrivers:coverage", "driverPackageSampleStatus", status, provenance,
                observedAt, EvidenceType: "Inferred", Classification: DataClassification.Restricted));
            return result;
        }
    }

    private static void AddPackageEvidence(List<Observation> output, string entity,
        DriverPackageEvidence supplied, DateTimeOffset observedAt)
    {
        const string provenance = "Supplied normalized driver package declaration";
        if (supplied.Coverage != DriverPackageCoverage.Observed)
        {
            string status = (supplied.Version, supplied.Provider, supplied.DeclaredDate, supplied.Coverage) switch
            {
                (null, null, null, DriverPackageCoverage.AccessDenied) => "NotAccessible",
                (null, null, null, DriverPackageCoverage.NotCollected) => "NotCollected",
                _ => "Unresolved"
            };
            Add("driverPackageVersion", null, status);
            Add("driverPackageProvider", null, status);
            Add("driverPackageDeclaredDate", null, status);
            return;
        }

        string? value = supplied.Provider;
        bool validProvider = IsValidPublisherLabel(value);
        Add("driverPackageVersion", supplied.Version?.ToString(), supplied.Version is null ? "Missing" : "Present");
        Add("driverPackageProvider", validProvider ? value : null,
            validProvider ? "Present" : value is null ? "Missing" : "Unresolved");
        Add("driverPackageDeclaredDate", supplied.DeclaredDate is { } date && date > DateOnly.MinValue ? date : null,
            supplied.DeclaredDate is null ? "Missing" : supplied.DeclaredDate > DateOnly.MinValue ? "Present" : "Unresolved");

        void Add(string field, object? fieldValue, string status) =>
            output.Add(new(entity, field, fieldValue, provenance, observedAt,
                ValueStatus: status, EvidenceType: fieldValue is null ? "NotChecked" : "Configured"));
    }

    private static bool IsValidPublisherLabel(string? value) =>
        value is { Length: > 0 and <= 80 } && value == value.Trim() &&
        value.Any(char.IsLetterOrDigit) &&
        value.All(c => char.IsLetterOrDigit(c) || c is ' ' or '-' or '.' or ',' or '&' or '(' or ')' or '+');

    internal enum DriverPackageCoverage { NotCollected, AccessDenied, Observed }
    internal sealed record DriverPackageEvidence(DriverPackageCoverage Coverage, Version? Version = null,
        string? Provider = null, DateOnly? DeclaredDate = null);
}
