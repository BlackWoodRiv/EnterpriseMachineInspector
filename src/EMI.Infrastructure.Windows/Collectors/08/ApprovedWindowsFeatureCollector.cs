using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using EMI.Abstractions;
using EMI.Domain;

namespace EMI.Infrastructure.Windows.Collectors;

/// <summary>Explicitly approved local Windows optional-feature totals and selected states.
/// Does not install features, enumerate feature descriptions, or query remote computers.</summary>
public sealed class ApprovedWindowsFeatureCollector : ICollector
{
    internal const int MaximumRows = 8192;
    private const string Source = "Local Win32_OptionalFeature name and install state";
    private static readonly (string Name, string Field)[] KnownFeatures =
    [
        ("IIS-WebServerRole", "iisWebServerRoleState"),
        ("NetFx3", "dotNetFramework35State"),
        ("Microsoft-Windows-Subsystem-Linux", "windowsSubsystemForLinuxState"),
        ("VirtualMachinePlatform", "virtualMachinePlatformState")
    ];
    private readonly ICollector baseline;
    private readonly DateTimeOffset startsAt, expiresAt;
    private readonly TimeProvider clock;
    private readonly Func<CancellationToken, IEnumerable<object?>> read;

    public ApprovedWindowsFeatureCollector(DateTimeOffset approvedAt, DateTimeOffset expiresAt)
        : this(new WindowsSoftwareCollector(), approvedAt, expiresAt, TimeProvider.System, ReadLocal) { }

    internal ApprovedWindowsFeatureCollector(ICollector baseline, DateTimeOffset approvedAt,
        DateTimeOffset expiresAt, TimeProvider clock, Func<CancellationToken, IEnumerable<object?>> read)
    {
        if (approvedAt == default || expiresAt <= approvedAt)
            throw new ArgumentException("Expected a valid feature inventory approval window.");
        this.baseline = baseline;
        startsAt = approvedAt;
        this.expiresAt = expiresAt;
        this.clock = clock;
        this.read = read;
    }

    public CollectorDescriptor Descriptor => baseline.Descriptor;

    public async Task<Collection> CollectAsync(CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        // Optional features have their own bounded approval. Collect them before the
        // unrelated registry sample can consume the remaining window.
        var (coverage, sample, observedAt) = CollectFeatureSample(token);
        token.ThrowIfCancellationRequested();
        var result = await baseline.CollectAsync(token).ConfigureAwait(false);
        token.ThrowIfCancellationRequested();
        if (result.Status == RunStatus.Cancelled) return result;
        return Append(coverage, sample, observedAt);

        Collection Append(string state, Sample? counts, DateTimeOffset at)
        {
            const string entity = "software.optionalFeatures";
            var rows = new List<Observation>(result.Observations);
            rows.Add(new(entity, "featureCoverage", state, Source, at.ToUniversalTime(),
                EvidenceType: "Inferred", Classification: DataClassification.Restricted));
            bool completeIdentityCoverage = state == "CompleteSourceSample" && counts?.Unidentified == 0;
            bool hasSample = counts is not null &&
                state is ("CompleteSourceSample" or "LimitExceeded" or "InterruptedAccessDenied" or "InterruptedUnavailable" or "InterruptedUnsupported");
            string status = state switch
            {
                "CompleteSourceSample" => "Present",
                "LimitExceeded" or "InterruptedAccessDenied" or "InterruptedUnavailable" or "InterruptedUnsupported" => "Partial",
                "AccessDenied" => "NotAccessible",
                "Unsupported" => "NotSupported",
                "OutsideApprovalWindow" => "NotCollected",
                _ => "Unresolved"
            };
            foreach (var (field, count) in new (string, int?)[]
            {
                ("enabledFeatureCount", counts?.Enabled), ("disabledFeatureCount", counts?.Disabled),
                ("absentFeatureCount", counts?.Absent), ("unknownFeatureStateCount", counts?.Unknown),
                ("sampledFeatureCount", counts?.Total), ("unidentifiedFeatureRowCount", counts?.Unidentified)
            })
                rows.Add(new(entity, field, hasSample ? count : null, Source,
                    at.ToUniversalTime(), "count", ValueStatus: status, EvidenceType: "Inferred",
                    Classification: DataClassification.Restricted));
            for (int i = 0; i < KnownFeatures.Length; i++)
            {
                string? value = hasSample ? counts?.KnownStates?[i] : null;
                if (completeIdentityCoverage) value ??= "NotInSource";
                rows.Add(new(entity, KnownFeatures[i].Field, value, Source, at.ToUniversalTime(),
                    ValueStatus: hasSample && value is null ? "Unresolved" : status,
                    EvidenceType: "Observed", Classification: DataClassification.Restricted));
            }
            var combinedStatus = (result.Status is RunStatus.Success or RunStatus.Partial) || hasSample
                ? RunStatus.Partial : result.Status;
            return result with { Status = combinedStatus, Observations = rows.AsReadOnly(),
                Coverage = $"Registry: {result.Status}. {result.Coverage} Approved local optional-feature totals and selected feature states; no installation or feature changes." };
        }
    }

    private (string Coverage, Sample? Sample, DateTimeOffset At) CollectFeatureSample(CancellationToken token)
    {
        var started = clock.GetUtcNow();
        if (!Active(started)) return ("OutsideApprovalWindow", null, started);
        Sample? sample;
        string coverage;
        try
        {
            sample = Count(read(token), token, () => Active(clock.GetUtcNow()));
            coverage = sample.Coverage;
        }
        catch (Exception ex) when (IsProviderFailure(ex))
        { sample = null; coverage = ProviderFailure(ex); }
        token.ThrowIfCancellationRequested();
        var ended = clock.GetUtcNow();
        if (!Active(ended)) return ("OutsideApprovalWindow", null, ended);
        return (coverage, sample, ended);

        bool Active(DateTimeOffset at) => at >= startsAt && at < expiresAt && at >= started;
    }

    private static bool IsProviderFailure(Exception exception) => exception is UnauthorizedAccessException or
        COMException or NotSupportedException or IOException or Microsoft.CSharp.RuntimeBinder.RuntimeBinderException;

    private static string ProviderFailure(Exception exception) => exception switch
    {
        UnauthorizedAccessException => "AccessDenied",
        COMException ex when unchecked((uint)ex.ErrorCode) is 0x80070005 or 0x80041003 => "AccessDenied",
        COMException ex when unchecked((uint)ex.ErrorCode) == 0x80041010 => "Unsupported",
        NotSupportedException => "Unsupported",
        _ => "Unavailable"
    };

    internal sealed record Sample(string Coverage, int Enabled = 0, int Disabled = 0,
        int Absent = 0, int Unknown = 0, int Total = 0, string?[]? KnownStates = null, int Unidentified = 0);

    internal readonly record struct FeatureRow(string? Name, object? State);

    internal static Sample Count(IEnumerable<object?> values, CancellationToken token, Func<bool> active)
    {
        int enabled = 0, disabled = 0, absent = 0, unknown = 0, total = 0, unidentified = 0;
        var known = new string?[KnownFeatures.Length];
        try
        {
            using var iterator = values.GetEnumerator();
            while (true)
            {
                token.ThrowIfCancellationRequested();
                if (!active()) return new("OutsideApprovalWindow");
                if (!iterator.MoveNext()) break;
                token.ThrowIfCancellationRequested();
                if (total == MaximumRows) return new("LimitExceeded", enabled, disabled, absent, unknown, total, known, unidentified);
                object? item = iterator.Current;
                total++;
                object? rawState = item is FeatureRow row ? row.State : item;
                uint? state = rawState switch { uint u => u, int i when i >= 0 => (uint)i, _ => null };
                if (item is FeatureRow { Name: { } name } && !string.IsNullOrWhiteSpace(name))
                {
                    int slot = Array.FindIndex(KnownFeatures, entry => StringComparer.OrdinalIgnoreCase.Equals(entry.Name, name));
                    if (slot >= 0)
                    {
                        string value = state switch { 1 => "Enabled", 2 => "Disabled", 3 => "Absent", _ => "Unknown" };
                        known[slot] = known[slot] is null || known[slot] == value ? value : "ConflictingRows";
                    }
                }
                else unidentified++;
                switch (state)
                {
                    case 1: enabled++; break;
                    case 2: disabled++; break;
                    case 3: absent++; break;
                    default: unknown++; break;
                }
            }
        }
        catch (Exception ex) when (IsProviderFailure(ex))
        {
            token.ThrowIfCancellationRequested();
            string cause = ProviderFailure(ex);
            return total == 0 ? new(cause) : new("Interrupted" + cause, enabled, disabled, absent, unknown, total, known, unidentified);
        }
        return new("CompleteSourceSample", enabled, disabled, absent, unknown, total, known, unidentified);
    }

    private static IEnumerable<object?> ReadLocal(CancellationToken token)
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException();
        return ReadWindows(token);
    }

    [SupportedOSPlatform("windows")]
    private static IEnumerable<object?> ReadWindows(CancellationToken token)
    {
        object? locator = null, services = null, results = null;
        try
        {
            token.ThrowIfCancellationRequested();
            var type = Type.GetTypeFromProgID("WbemScripting.SWbemLocator") ?? throw new PlatformNotSupportedException();
            locator = Activator.CreateInstance(type) ?? throw new PlatformNotSupportedException();
            services = ((dynamic)locator).ConnectServer(".", @"root\cimv2");
            token.ThrowIfCancellationRequested();
            // https://learn.microsoft.com/en-us/windows/win32/cimwin32prov/win32-optionalfeature
            results = ((dynamic)services!).ExecQuery("SELECT Name, InstallState FROM Win32_OptionalFeature", "WQL", 48);
            foreach (object row in (System.Collections.IEnumerable)results!)
            {
                FeatureRow value;
                try
                {
                    token.ThrowIfCancellationRequested();
                    object? name = ((dynamic)row).Name;
                    object? state = ((dynamic)row).InstallState;
                    value = new(name as string, state);
                }
                finally { Release(row); }
                yield return value;
            }
        }
        finally { Release(results); Release(services); Release(locator); }
    }

    [SupportedOSPlatform("windows")]
    private static void Release(object? value)
    {
        if (value is not null && Marshal.IsComObject(value)) _ = Marshal.ReleaseComObject(value);
    }
}
