using EMI.Abstractions;
using EMI.Domain;

namespace EMI.Application.Analysis;

[Flags]
public enum ApprovedLocalEndpointProtocol { None = 0, Tcp = 1, Udp = 2 }
public enum LocalEndpointTableCoverage { NotCollected, AccessDenied, Unsupported, Partial, Complete }
public enum LocalEndpointBinding { Wildcard, Loopback, SpecificLocal, Unknown }
public enum LocalEndpointOwnerCoverage { Unknown, Observed, AccessDenied }
public readonly record struct SuppliedLocalEndpoint(Guid Reference, LocalEndpointBinding Binding, LocalEndpointOwnerCoverage Owner);
public sealed record SuppliedLocalEndpointTable(Guid Scope, Guid Snapshot, ApprovedLocalEndpointProtocol Protocol,
    DateTimeOffset CapturedAt, LocalEndpointTableCoverage Coverage, IReadOnlyList<SuppliedLocalEndpoint> Rows);
public sealed record ApprovedLocalEndpointScope(Guid Scope, Guid Snapshot, DateTimeOffset StartsAt, DateTimeOffset ExpiresAt,
    ApprovedLocalEndpointProtocol Protocols);
public readonly record struct SuppliedLocalEndpointInputs(SuppliedLocalEndpointTable? Tcp = null, SuppliedLocalEndpointTable? Udp = null);

/// <summary>Summarizes pre-normalized local binding and ownership coverage without endpoint identifiers.</summary>
public sealed class ScopedLocalEndpointCollector(ApprovedLocalEndpointScope? approval,
    Func<ApprovedLocalEndpointScope, CancellationToken, ValueTask<SuppliedLocalEndpointInputs>> provider,
    TimeProvider clock) : ICollector
{
    public const int MaximumRowsPerProtocol = 512;
    private const ApprovedLocalEndpointProtocol All = ApprovedLocalEndpointProtocol.Tcp | ApprovedLocalEndpointProtocol.Udp;
    private const string Summary = "Approved supplied local endpoint binding and ownership counts.";
    private readonly Func<ApprovedLocalEndpointScope, CancellationToken, ValueTask<SuppliedLocalEndpointInputs>> read =
        provider ?? throw new ArgumentNullException(nameof(provider));
    private readonly TimeProvider time = clock ?? throw new ArgumentNullException(nameof(clock));

    public CollectorDescriptor Descriptor { get; } = new("06", "Network infrastructure");

    public async Task<Collection> CollectAsync(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var started = time.GetUtcNow();
        if (approval is not { } allowed || allowed.Scope == Guid.Empty || allowed.Snapshot == Guid.Empty ||
            allowed.StartsAt == default || started < allowed.StartsAt || started >= allowed.ExpiresAt ||
            allowed.Protocols == ApprovedLocalEndpointProtocol.None || (allowed.Protocols & ~All) != 0)
            return new(RunStatus.Skipped, Summary, [], "EndpointScopeNotApproved");

        var supplied = await read(allowed, cancellationToken).ConfigureAwait(false);
        cancellationToken.ThrowIfCancellationRequested();
        var asOf = time.GetUtcNow();
        if (asOf < started || asOf >= allowed.ExpiresAt)
            return new(RunStatus.Partial, Summary, [], "EndpointScopeWindowClosed");

        var observations = new List<Observation>();
        Add(ApprovedLocalEndpointProtocol.Tcp, supplied.Tcp);
        Add(ApprovedLocalEndpointProtocol.Udp, supplied.Udp);
        return new(RunStatus.Partial, Summary, observations.AsReadOnly());

        void Add(ApprovedLocalEndpointProtocol protocol, SuppliedLocalEndpointTable? table)
        {
            if ((allowed.Protocols & protocol) == 0)
                return;
            string entity = "network.approvedEndpoints." + protocol;
            string status = table switch
            {
                null => "NotCollected",
                _ when table.Scope != allowed.Scope || table.Snapshot != allowed.Snapshot || table.Protocol != protocol
                    => "ScopeMismatch",
                _ when table.CapturedAt < allowed.StartsAt || table.CapturedAt > asOf => "OutsideCaptureWindow",
                _ when table.Rows is null || !Enum.IsDefined(table.Coverage) => "InvalidEvidence",
                _ when table.Rows.Count > MaximumRowsPerProtocol => "LimitExceeded",
                { Coverage: not (LocalEndpointTableCoverage.Partial or LocalEndpointTableCoverage.Complete), Rows.Count: not 0 }
                    => "InvalidEvidence",
                _ => table.Coverage.ToString()
            };
            var unique = new Dictionary<Guid, SuppliedLocalEndpoint>();
            if (status is ("Complete" or "Partial") && table?.Rows is { } sourceRows)
            {
                int seen = 0;
                foreach (var row in sourceRows)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    if (++seen > MaximumRowsPerProtocol)
                    {
                        status = "LimitExceeded";
                        break;
                    }
                    if (row.Reference == Guid.Empty || !Enum.IsDefined(row.Binding) || !Enum.IsDefined(row.Owner) ||
                        (unique.TryGetValue(row.Reference, out var previous) && previous != row))
                    {
                        status = "InvalidEvidence";
                        break;
                    }
                    unique.TryAdd(row.Reference, row);
                }
            }

            AddRow("endpointTableCoverage", status);
            if (status is not ("Complete" or "Partial"))
                return;
            AddRow("observedEndpointCount", unique.Count, "count");
            AddRow("wildcardBindingCount", unique.Values.Count(row => row.Binding == LocalEndpointBinding.Wildcard), "count");
            AddRow("loopbackBindingCount", unique.Values.Count(row => row.Binding == LocalEndpointBinding.Loopback), "count");
            AddRow("specificLocalBindingCount", unique.Values.Count(row => row.Binding == LocalEndpointBinding.SpecificLocal), "count");
            AddRow("unknownBindingCount", unique.Values.Count(row => row.Binding == LocalEndpointBinding.Unknown), "count");
            AddRow("ownerObservedCount", unique.Values.Count(row => row.Owner == LocalEndpointOwnerCoverage.Observed), "count");
            AddRow("ownerUnknownCount", unique.Values.Count(row => row.Owner == LocalEndpointOwnerCoverage.Unknown), "count");
            AddRow("ownerDeniedCount", unique.Values.Count(row => row.Owner == LocalEndpointOwnerCoverage.AccessDenied), "count");

            void AddRow(string field, object value, string? unit = null) =>
                observations.Add(new(entity, field, value, "Approved supplied local endpoint observations",
                    (status is "Complete" or "Partial" ? table!.CapturedAt : asOf).ToUniversalTime(), Unit: unit,
                    EvidenceType: "Inferred", Classification: DataClassification.Restricted));
        }
    }
}
