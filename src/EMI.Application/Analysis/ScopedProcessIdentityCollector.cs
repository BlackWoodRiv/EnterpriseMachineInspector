using EMI.Abstractions;
using EMI.Domain;

namespace EMI.Application.Analysis;

public enum ProcessIdentityCoverage { Observed, AccessDenied, Unsupported, NotCollected, Unavailable }
public enum SuppliedProcessImageArchitecture { X86, X64, Arm32, Arm64 }
public enum SuppliedProcessOwnerClass { SystemAccount, ServiceAccount, UserAccount }

public sealed record ApprovedProcessIdentityScope(Guid Scope, Guid Snapshot, Guid ProcessInstance,
    DateTimeOffset StartsAt, DateTimeOffset ExpiresAt);
public sealed record SuppliedProcessIdentityFact<T>(Guid Scope, Guid Snapshot, Guid ProcessInstance,
    DateTimeOffset CapturedAt, ProcessIdentityCoverage Coverage, T? Value = null) where T : struct;
public readonly record struct SuppliedProcessIdentityInputs(
    SuppliedProcessIdentityFact<SuppliedProcessImageArchitecture>? Architecture = null,
    SuppliedProcessIdentityFact<SuppliedProcessOwnerClass>? OwnerClass = null);

/// <summary>Reports typed architecture and coarse owner class for one approved opaque process instance.
/// No process, token, user record, account name or security identifier is read.</summary>
public sealed class ScopedProcessIdentityCollector(ApprovedProcessIdentityScope? approval,
    Func<ApprovedProcessIdentityScope, CancellationToken, ValueTask<SuppliedProcessIdentityInputs>> provider,
    TimeProvider clock) : ICollector
{
    private static readonly TimeSpan MaximumIdentityPairSkew = TimeSpan.FromMinutes(1);
    private const string Entity = "process.approvedIdentity";
    private const string Summary = "Approved supplied process image architecture and owner class only. No account identity, privileges, or executable trust is inferred.";
    private readonly Func<ApprovedProcessIdentityScope, CancellationToken, ValueTask<SuppliedProcessIdentityInputs>> read =
        provider ?? throw new ArgumentNullException(nameof(provider));
    private readonly TimeProvider time = clock ?? throw new ArgumentNullException(nameof(clock));

    public CollectorDescriptor Descriptor { get; } = new("10", "Processes and performance");

    public async Task<Collection> CollectAsync(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var started = time.GetUtcNow();
        if (approval is not { } allowed || allowed.Scope == Guid.Empty || allowed.Snapshot == Guid.Empty ||
            allowed.ProcessInstance == Guid.Empty || allowed.StartsAt == default ||
            started < allowed.StartsAt || started >= allowed.ExpiresAt)
            return new(RunStatus.Skipped, Summary, [], "ProcessIdentityScopeNotApproved");

        var supplied = await read(allowed, cancellationToken).ConfigureAwait(false);
        cancellationToken.ThrowIfCancellationRequested();
        var now = time.GetUtcNow();
        if (now < started || now >= allowed.ExpiresAt)
            return new(RunStatus.Partial, Summary, [], "ProcessIdentityWindowClosed");

        var architecture = Field("imageArchitecture", "Supplied image architecture", supplied.Architecture);
        var owner = Field("ownerClass", "Independent supplied account category", supplied.OwnerClass);
        string pairCoverage = (architecture.ValueStatus, owner.ValueStatus) switch
        {
            ("ScopeMismatch", _) or (_, "ScopeMismatch") => "ScopeMismatch",
            ("OutsideCaptureWindow", _) or (_, "OutsideCaptureWindow") => "OutsideCaptureWindow",
            ("Present", "Present") when (architecture.ObservedAtUtc - owner.ObservedAtUtc).Duration() > MaximumIdentityPairSkew
                => "OutsidePairWindow",
            ("Present", "Present") => "Matched",
            _ => "IndependentEvidenceOnly"
        };
        return new(RunStatus.Partial, Summary, [architecture, owner,
            new(Entity, "identityPairCoverage", pairCoverage, "Approved supplied identity provenance comparison",
                now.ToUniversalTime(), ValueStatus: "Present", EvidenceType: "Inferred", Classification: DataClassification.Restricted)
        ]);

        Observation Field<T>(string field, string source, SuppliedProcessIdentityFact<T>? fact) where T : struct, Enum
        {
            string status = fact switch
            {
                null => "NotCollected",
                _ when fact.Scope != allowed.Scope || fact.Snapshot != allowed.Snapshot ||
                    fact.ProcessInstance != allowed.ProcessInstance => "ScopeMismatch",
                _ when fact.CapturedAt < allowed.StartsAt || fact.CapturedAt > now => "OutsideCaptureWindow",
                { Coverage: ProcessIdentityCoverage.Observed, Value: { } value } when Enum.IsDefined(value) => "Present",
                { Coverage: ProcessIdentityCoverage.AccessDenied, Value: null } => "NotAccessible",
                { Coverage: ProcessIdentityCoverage.Unsupported, Value: null } => "NotSupported",
                { Coverage: ProcessIdentityCoverage.Unavailable, Value: null } => "Unavailable",
                { Coverage: ProcessIdentityCoverage.NotCollected, Value: null } => "NotCollected",
                _ => "InvalidEvidence"
            };
            bool present = status == "Present";
            bool accepted = fact is not null && status is "Present" or "NotAccessible" or "NotSupported" or "Unavailable" or "NotCollected";
            return new(Entity, field, present ? fact!.Value?.ToString() : null, source,
                (accepted ? fact!.CapturedAt : now).ToUniversalTime(), ValueStatus: status,
                EvidenceType: present ? "Observed" : "NotChecked", Classification: DataClassification.Restricted);
        }
    }
}
