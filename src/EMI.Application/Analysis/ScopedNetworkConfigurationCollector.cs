using EMI.Abstractions;
using EMI.Domain;

namespace EMI.Application.Analysis;

[Flags]
public enum ApprovedNetworkConfigurationSource { None = 0, Proxy = 1, VpnProfile = 2, RemoteAccessPolicy = 4 }
public enum NetworkConfigurationCoverage { NotCollected, AccessDenied, Unsupported, Observed }
public enum SuppliedNetworkDeclaration { Declared, NotDeclared, ExplicitlyDisabled }

public sealed record ApprovedNetworkConfigurationScope(Guid Scope, Guid Snapshot, DateTimeOffset StartsAt,
    DateTimeOffset ExpiresAt, ApprovedNetworkConfigurationSource Sources);
public sealed record SuppliedNetworkConfigurationClaim(Guid Scope, Guid Snapshot, ApprovedNetworkConfigurationSource Source,
    DateTimeOffset CapturedAt, NetworkConfigurationCoverage Coverage, SuppliedNetworkDeclaration? Declaration = null);
public readonly record struct SuppliedNetworkConfigurationInputs(SuppliedNetworkConfigurationClaim? Proxy = null,
    SuppliedNetworkConfigurationClaim? VpnProfile = null, SuppliedNetworkConfigurationClaim? RemoteAccessPolicy = null);

/// <summary>Reports approved, pre-normalized local configuration categories from supplied evidence.</summary>
public sealed class ScopedNetworkConfigurationCollector(ApprovedNetworkConfigurationScope? approval,
    Func<ApprovedNetworkConfigurationScope, CancellationToken, ValueTask<SuppliedNetworkConfigurationInputs>> provider,
    TimeProvider clock) : ICollector
{
    private const ApprovedNetworkConfigurationSource All = ApprovedNetworkConfigurationSource.Proxy |
        ApprovedNetworkConfigurationSource.VpnProfile | ApprovedNetworkConfigurationSource.RemoteAccessPolicy;
    private const string CoverageText = "Supplied proxy, VPN profile and remote-access policy declarations under explicit scope.";
    private readonly Func<ApprovedNetworkConfigurationScope, CancellationToken, ValueTask<SuppliedNetworkConfigurationInputs>> read =
        provider ?? throw new ArgumentNullException(nameof(provider));
    private readonly TimeProvider time = clock ?? throw new ArgumentNullException(nameof(clock));

    public CollectorDescriptor Descriptor { get; } = new("06", "Network infrastructure");

    public async Task<Collection> CollectAsync(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var started = time.GetUtcNow();
        if (approval is not { } allowed || allowed.Scope == Guid.Empty || allowed.Snapshot == Guid.Empty ||
            allowed.StartsAt == default || started < allowed.StartsAt || started >= allowed.ExpiresAt ||
            allowed.Sources == ApprovedNetworkConfigurationSource.None || (allowed.Sources & ~All) != 0)
            return new(RunStatus.Skipped, CoverageText, [], "NetworkConfigurationScopeNotApproved");

        var supplied = await read(allowed, cancellationToken).ConfigureAwait(false);
        cancellationToken.ThrowIfCancellationRequested();
        var asOf = time.GetUtcNow();
        if (asOf < started || asOf >= allowed.ExpiresAt)
            return new(RunStatus.Partial, CoverageText, [], "NetworkConfigurationWindowClosed");

        var observations = new List<Observation>();
        Add(ApprovedNetworkConfigurationSource.Proxy, supplied.Proxy, "Supplied local proxy declaration");
        Add(ApprovedNetworkConfigurationSource.VpnProfile, supplied.VpnProfile, "Supplied local VPN profile declaration");
        Add(ApprovedNetworkConfigurationSource.RemoteAccessPolicy, supplied.RemoteAccessPolicy,
            "Supplied local remote-access policy declaration");
        return new(RunStatus.Partial, CoverageText, observations.AsReadOnly());

        void Add(ApprovedNetworkConfigurationSource source, SuppliedNetworkConfigurationClaim? claim, string provenance)
        {
            if ((allowed.Sources & source) == 0)
                return;
            string status = claim switch
            {
                null => "NotCollected",
                _ when claim.Scope != allowed.Scope || claim.Snapshot != allowed.Snapshot || claim.Source != source =>
                    "ScopeMismatch",
                _ when claim.CapturedAt < allowed.StartsAt || claim.CapturedAt > asOf => "OutsideCaptureWindow",
                { Coverage: NetworkConfigurationCoverage.Observed, Declaration: { } state } when Enum.IsDefined(state) => "Present",
                { Coverage: NetworkConfigurationCoverage.AccessDenied, Declaration: null } => "NotAccessible",
                { Coverage: NetworkConfigurationCoverage.Unsupported, Declaration: null } => "NotSupported",
                { Coverage: NetworkConfigurationCoverage.NotCollected, Declaration: null } => "NotCollected",
                _ => "InvalidEvidence"
            };
            const string entityPrefix = "network.approvedConfiguration.";
            bool observed = status == "Present";
            observations.Add(new(entityPrefix + source, "declaration", observed ? claim!.Declaration!.Value.ToString() : null,
                provenance, (observed ? claim!.CapturedAt : asOf).ToUniversalTime(), ValueStatus: status,
                EvidenceType: observed ? "Configured" : "NotChecked", Classification: DataClassification.Restricted));
        }
    }
}
