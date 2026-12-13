using EMI.Abstractions;
using EMI.Domain;

namespace EMI.Application.Analysis;

public sealed record ApprovedSuppliedServiceScope(Guid Scope, Guid Snapshot, Guid Service,
    DateTimeOffset StartsAt, DateTimeOffset ExpiresAt)
{
    /// <summary>Additional opaque services approved for origin evidence only, not configuration.</summary>
    public IReadOnlyList<Guid>? AdditionalOriginServices { get; init; }
    public ServiceEnumerationScopes EnumerationScopes { get; init; }
}
[Flags]
public enum ServiceEnumerationScopes { None = 0, Standard = 1, Elevated = 2 }
public enum ServiceEnumerationOutcome { Visible, Missing, AccessDenied, Unsupported, NotCollected }

/// <summary>Normalized result from an already authorized read-only sample, not a request for elevation.</summary>
public readonly record struct SuppliedServiceEnumeration(Guid Scope, Guid Snapshot, Guid Service,
    DateTimeOffset CapturedAt, ServiceEnumerationScopes AccessScope, ServiceEnumerationOutcome Outcome);

public sealed record SuppliedServiceConfigurationSnapshot(Guid Snapshot, SuppliedServiceConfiguration Declaration);
public readonly record struct SuppliedServiceScanInputs(
    IReadOnlyList<SuppliedServiceOrigin<bool>>? Catalog = null,
    IReadOnlyList<SuppliedServiceOrigin<SuppliedServicePublisher>>? Publishers = null,
    SuppliedServiceConfigurationSnapshot? Configuration = null)
{
    public IReadOnlyList<SuppliedServiceEnumeration>? Enumeration { get; init; }
}

/// <summary>Reports a supplied origin batch and configuration for its explicitly approved primary service. No live provider or service access.</summary>
public sealed class ScopedServiceEvidenceCollector(ApprovedSuppliedServiceScope? approval,
    Func<ApprovedSuppliedServiceScope, CancellationToken, ValueTask<SuppliedServiceScanInputs>> provider,
    TimeProvider clock) : ICollector
{
    private const int MaximumOriginServices = 128;
    private readonly ApprovedSuppliedServiceScope? approved = Freeze(approval);
    private readonly Func<ApprovedSuppliedServiceScope, CancellationToken, ValueTask<SuppliedServiceScanInputs>> read =
        provider ?? throw new ArgumentNullException(nameof(provider));
    private readonly TimeProvider time = clock ?? throw new ArgumentNullException(nameof(clock));

    public CollectorDescriptor Descriptor { get; } = new("09", "Windows services");

    public async Task<Collection> CollectAsync(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var started = time.GetUtcNow();
        if (approved is null || started < approved.StartsAt || started >= approved.ExpiresAt)
            return new(RunStatus.Skipped, "An active explicit scope is required for supplied service evidence.",
                [], "ServiceEvidenceScopeNotApproved");

        var supplied = await read(approved, cancellationToken).ConfigureAwait(false);
        cancellationToken.ThrowIfCancellationRequested();
        var asOf = time.GetUtcNow();
        if (asOf < started || asOf >= approved.ExpiresAt)
            return new(RunStatus.Partial, "The approved service evidence window closed before acceptance.",
                [], "ServiceEvidenceWindowClosed");

        var rows = new List<Observation>();
        Guid[] orderedMembers = [approved.Service, .. approved.AdditionalOriginServices ?? []];
        Add("origin", ApprovedServiceOriginReport.Project(approved.Scope, approved.Snapshot, approved.StartsAt, asOf,
            orderedMembers, supplied.Catalog, supplied.Publishers));
        if (approved.EnumerationScopes != ServiceEnumerationScopes.None)
            Add("enumeration", ProjectEnumeration(approved, orderedMembers, supplied.Enumeration, asOf, cancellationToken));
        var config = supplied.Configuration;
        if (config is not null && (config.Snapshot != approved.Snapshot || config.Declaration is null ||
            config.Declaration.ObservedAt < approved.StartsAt))
            Add("configuration", new(RunStatus.Partial, "The supplied declaration did not match the approval window or snapshot.",
                [], "ServiceConfigurationScopeMismatch"));
        else
            Add("configuration", ApprovedServiceConfigurationReport.Project(approved.Scope, approved.Service, asOf, config?.Declaration));

        return new(RunStatus.Partial,
            "Approved supplied service declarations only. No live service enumeration or service action.", rows.AsReadOnly());

        void Add(string group, Collection report)
        {
            rows.Add(new("services.approvedCoverage", group, report.Status.ToString(),
                "Supplied service evidence coverage", asOf, EvidenceType: "Inferred", Classification: DataClassification.Restricted));
            rows.AddRange(report.Observations);
        }
    }


    private static Collection ProjectEnumeration(ApprovedSuppliedServiceScope scope, IReadOnlyList<Guid> orderedMembers,
        IReadOnlyList<SuppliedServiceEnumeration>? input, DateTimeOffset asOf, CancellationToken token)
    {
        const string summary = "Supplied read-only service enumeration samples by explicitly approved access scope; no elevation or service access.";
        if (input is null)
            return new(RunStatus.Partial, summary, [], "ServiceEnumerationNotCollected");
        int declared = input.Count;
        if (declared < 0 || declared > MaximumOriginServices * 2)
            return new(RunStatus.Partial, summary, [], "ServiceEnumerationEvidenceLimit");
        var approvedMembers = orderedMembers.ToHashSet();
        var accepted = new Dictionary<(ServiceEnumerationScopes, Guid), Dictionary<ServiceEnumerationOutcome, DateTimeOffset>>();
        int seen = 0, rejected = 0;
        foreach (var row in input)
        {
            token.ThrowIfCancellationRequested();
            if (++seen > declared)
                return new(RunStatus.Partial, summary, [], "ServiceEnumerationEvidenceInvalid");
            if (row.Scope != scope.Scope || row.Snapshot != scope.Snapshot ||
                !approvedMembers.Contains(row.Service) || row.CapturedAt < scope.StartsAt || row.CapturedAt > asOf ||
                row.AccessScope is not (ServiceEnumerationScopes.Standard or ServiceEnumerationScopes.Elevated) ||
                !scope.EnumerationScopes.HasFlag(row.AccessScope) || !Enum.IsDefined(row.Outcome))
            { rejected++; continue; }
            var key = (row.AccessScope, row.Service);
            if (!accepted.TryGetValue(key, out var claims)) accepted.Add(key, claims = new());
            if (!claims.TryGetValue(row.Outcome, out var previous) || row.CapturedAt > previous)
                claims[row.Outcome] = row.CapturedAt;
        }
        if (seen != declared || input.Count != declared)
            return new(RunStatus.Partial, summary, [], "ServiceEnumerationEvidenceInvalid");
        var rows = new List<Observation>();
        bool complete = rejected == 0;
        foreach (var access in new[] { ServiceEnumerationScopes.Standard, ServiceEnumerationScopes.Elevated })
        {
            if (!scope.EnumerationScopes.HasFlag(access)) continue;
            var counts = new Dictionary<ServiceEnumerationOutcome, int>();
            int ambiguous = 0, unsupplied = 0;
            for (int i = 0; i < orderedMembers.Count; i++)
            {
                token.ThrowIfCancellationRequested();
                string field = access == ServiceEnumerationScopes.Standard
                    ? "standardEnumerationOutcome" : "elevatedEnumerationOutcome";
                var outcome = ServiceEnumerationOutcome.NotCollected;
                if (accepted.TryGetValue((access, orderedMembers[i]), out var claims))
                {
                    if (claims.Count != 1)
                    {
                        ambiguous++;
                        AddSlot(i, field, "Ambiguous");
                        continue;
                    }
                    outcome = claims.Keys.Single();
                }
                else
                {
                    unsupplied++;
                    counts[ServiceEnumerationOutcome.NotCollected] = counts.GetValueOrDefault(ServiceEnumerationOutcome.NotCollected) + 1;
                    AddSlot(i, field, "NotSupplied");
                    continue;
                }
                counts[outcome] = counts.GetValueOrDefault(outcome) + 1;
                AddSlot(i, field, outcome.ToString());
            }
            bool covered = ambiguous == 0 && counts.GetValueOrDefault(ServiceEnumerationOutcome.Visible) +
                counts.GetValueOrDefault(ServiceEnumerationOutcome.Missing) == approvedMembers.Count;
            complete &= covered;
            string entity = "services.approvedEnumeration." + access;
            rows.Add(new(entity, "enumerationCoverage", covered ? "CompleteSourceSample" : "Partial",
                summary, asOf.ToUniversalTime(), EvidenceType: "Inferred", Classification: DataClassification.Restricted));
            AddCount(entity, "approvedMemberCount", approvedMembers.Count);
            AddCount(entity, "ambiguousMemberCount", ambiguous);
            AddCount(entity, "unsuppliedMemberCount", unsupplied);
            AddCount(entity, "explicitlyUncollectedMemberCount",
                counts.GetValueOrDefault(ServiceEnumerationOutcome.NotCollected) - unsupplied);
            foreach (var outcome in Enum.GetValues<ServiceEnumerationOutcome>())
                AddCount(entity, outcome + "Count", counts.GetValueOrDefault(outcome));
        }
        AddCount("services.approvedEnumeration", "rejectedEvidenceCount", rejected);
        if (scope.EnumerationScopes == (ServiceEnumerationScopes.Standard | ServiceEnumerationScopes.Elevated))
        {
            const string entity = "services.approvedEnumeration.comparison";
            int bothVisible = 0, bothMissing = 0, standardOnly = 0, elevatedOnly = 0,
                incomplete = 0, outsideWindow = 0;
            for (int i = 0; i < orderedMembers.Count; i++)
            {
                token.ThrowIfCancellationRequested();
                var member = orderedMembers[i];
                string outcome;
                if (!TryComparable(ServiceEnumerationScopes.Standard, member, out var standard) ||
                    !TryComparable(ServiceEnumerationScopes.Elevated, member, out var elevated))
                { incomplete++; outcome = "Incomplete"; }
                else if ((standard.Value - elevated.Value).Duration() > TimeSpan.FromMinutes(10))
                { outsideWindow++; outcome = "OutsideComparisonWindow"; }
                else if (standard.Key == ServiceEnumerationOutcome.Visible && elevated.Key == ServiceEnumerationOutcome.Visible)
                { bothVisible++; outcome = "BothVisible"; }
                else if (standard.Key == ServiceEnumerationOutcome.Missing && elevated.Key == ServiceEnumerationOutcome.Missing)
                { bothMissing++; outcome = "NeitherObserved"; }
                else if (standard.Key == ServiceEnumerationOutcome.Visible)
                { standardOnly++; outcome = "StandardVisibleOnly"; }
                else
                { elevatedOnly++; outcome = "ElevatedVisibleOnly"; }
                AddSlot(i, "enumerationComparisonOutcome", outcome);
            }
            AddCount(entity, "bothVisibleCount", bothVisible);
            AddCount(entity, "bothMissingCount", bothMissing);
            AddCount(entity, "standardVisibleOnlyCount", standardOnly);
            AddCount(entity, "elevatedVisibleOnlyCount", elevatedOnly);
            AddCount(entity, "incompleteComparisonCount", incomplete);
            AddCount(entity, "outsideComparisonWindowCount", outsideWindow);
            bool comparable = incomplete == 0 && outsideWindow == 0 && rejected == 0;
            rows.Add(new(entity, "comparisonCoverage", comparable ? "CompleteSourceSample" : "Partial",
                "Independent supplied access-scope samples; differences do not establish their cause.",
                asOf.ToUniversalTime(), EvidenceType: "Inferred", Classification: DataClassification.Restricted));
            complete &= comparable;
        }
        return new(complete ? RunStatus.Success : RunStatus.Partial, summary, rows.AsReadOnly());

        bool TryComparable(ServiceEnumerationScopes access, Guid member,
            out KeyValuePair<ServiceEnumerationOutcome, DateTimeOffset> sample)
        {
            sample = default;
            if (!accepted.TryGetValue((access, member), out var claims) || claims.Count != 1)
                return false;
            sample = claims.Single();
            return sample.Key is ServiceEnumerationOutcome.Visible or ServiceEnumerationOutcome.Missing;
        }

        void AddSlot(int index, string field, string status) =>
            rows.Add(new(ApprovedServiceOriginReport.ApprovedSlotEntity(index), field, status,
                "Supplied access-scope sample for the same approved service slot; not proof of cause or origin",
                asOf.ToUniversalTime(), EvidenceType: "Inferred", Classification: DataClassification.Restricted));

        void AddCount(string entity, string field, int count) =>
            rows.Add(new(entity, field, count, summary, asOf.ToUniversalTime(), Unit: "count",
                EvidenceType: "Inferred", Classification: DataClassification.Restricted));
    }

    private static ApprovedSuppliedServiceScope? Freeze(ApprovedSuppliedServiceScope? scope)
    {
        if (scope is null || scope.Scope == Guid.Empty || scope.Snapshot == Guid.Empty ||
            scope.Service == Guid.Empty || scope.StartsAt == default || scope.ExpiresAt <= scope.StartsAt ||
            (scope.EnumerationScopes & ~(ServiceEnumerationScopes.Standard | ServiceEnumerationScopes.Elevated)) != 0)
            return null;
        if (scope.AdditionalOriginServices is not { } extra)
            return scope;
        int declared = extra.Count;
        if (declared < 0 || declared >= MaximumOriginServices)
            return null;
        var copy = extra.Take(MaximumOriginServices).ToArray();
        if (copy.Length != declared || extra.Count != declared || copy.Length >= MaximumOriginServices || copy.Any(id => id == Guid.Empty || id == scope.Service) ||
            copy.Distinct().Count() != copy.Length)
            return null;
        return scope with { AdditionalOriginServices = Array.AsReadOnly(copy) };
    }
}
