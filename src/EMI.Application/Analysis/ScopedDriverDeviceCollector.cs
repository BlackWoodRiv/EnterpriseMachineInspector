using EMI.Abstractions;
using EMI.Domain;

namespace EMI.Application.Analysis;

public sealed record ApprovedDriverDeviceScope(Guid Scope, Guid Snapshot, DateTimeOffset StartsAt,
    DateTimeOffset ExpiresAt, IReadOnlyList<DriverDevicePair> Pairs);

public readonly record struct SuppliedDriverDeviceInputs(IReadOnlyList<SuppliedDeviceClassSample>? Classes,
    IReadOnlyList<SuppliedDeviceDriverSample>? Associations);

/// <summary>Reports only caller-supplied device-class and driver-association evidence.
/// No native device access, package inspection, identifiers in output, or device changes.</summary>
public sealed class ScopedDriverDeviceCollector(ApprovedDriverDeviceScope? approval,
    Func<ApprovedDriverDeviceScope, CancellationToken, ValueTask<SuppliedDriverDeviceInputs>> provider,
    TimeProvider clock) : ICollector
{
    private readonly ApprovedDriverDeviceScope? allowed = Freeze(approval);
    private readonly Func<ApprovedDriverDeviceScope, CancellationToken, ValueTask<SuppliedDriverDeviceInputs>> read =
        provider ?? throw new ArgumentNullException(nameof(provider));
    private readonly TimeProvider time = clock ?? throw new ArgumentNullException(nameof(clock));
    private const string ScopeText = "Supplied approved device and driver evidence only. No native PnP verification or device identifiers.";

    public CollectorDescriptor Descriptor { get; } = new("26", "Drivers");

    public async Task<Collection> CollectAsync(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var started = time.GetUtcNow();
        if (allowed is null || started < allowed.StartsAt || started >= allowed.ExpiresAt)
            return new(RunStatus.Skipped, ScopeText, [], "DeviceDriverScopeNotApproved");

        var supplied = await read(allowed, cancellationToken).ConfigureAwait(false);
        cancellationToken.ThrowIfCancellationRequested();
        var now = time.GetUtcNow();
        if (now < started || now >= allowed.ExpiresAt)
            return new(RunStatus.Partial, ScopeText, [], "DeviceDriverScopeExpired");

        var classes = supplied.Classes ?? [];
        var associations = supplied.Associations ?? [];
        if (classes.Count > ApprovedDriverDeviceReport.MaximumRows || associations.Count > ApprovedDriverDeviceReport.MaximumRows)
            return new(RunStatus.Partial, ScopeText, [], "DeviceDriverSourceLimit");

        var result = ApprovedDriverDeviceReport.Project(allowed.Scope, allowed.Snapshot, now, allowed.Pairs,
            classes, associations, allowed.StartsAt);
        return new(RunStatus.Partial, ScopeText, result.Observations, result.ErrorCode);
    }

    private static ApprovedDriverDeviceScope? Freeze(ApprovedDriverDeviceScope? supplied)
    {
        if (supplied is null || supplied.Scope == Guid.Empty || supplied.Snapshot == Guid.Empty ||
            supplied.StartsAt == default || supplied.ExpiresAt <= supplied.StartsAt ||
            supplied.Pairs is null || supplied.Pairs.Count is 0 or > ApprovedDriverDeviceReport.MaximumPairs)
            return null;

        var pairs = supplied.Pairs.ToArray();
        if (pairs.Length is 0 or > ApprovedDriverDeviceReport.MaximumPairs ||
            pairs.Any(pair => pair.Device == Guid.Empty || pair.Driver == Guid.Empty) ||
            pairs.Distinct().Count() != pairs.Length)
            return null;
        return supplied with { Pairs = Array.AsReadOnly(pairs) };
    }
}
