using EMI.Abstractions;
using EMI.Domain;

namespace EMI.Application.Analysis;

public enum SuppliedExecutionContextCoverage { Observed, AccessDenied, Unsupported, NotCollected }
public enum SuppliedExecutionSession { Interactive, NonInteractive, ServiceSession }
public enum SuppliedExecutionArchitecture { X86, X64, Arm32, Arm64 }

public sealed record ApprovedExecutionContextScope(Guid Scope, Guid Snapshot, Guid ExecutionInstance,
    DateTimeOffset StartsAt, DateTimeOffset ExpiresAt);
public sealed record SuppliedExecutionContextField<T>(Guid Scope, Guid Snapshot, Guid ExecutionInstance,
    DateTimeOffset CapturedAt, SuppliedExecutionContextCoverage Coverage, T? Value = null) where T : struct;
public readonly record struct SuppliedExecutionContextInputs(
    SuppliedExecutionContextField<SuppliedExecutionSession>? Session = null,
    SuppliedExecutionContextField<SuppliedExecutionArchitecture>? ProcessArchitecture = null,
    SuppliedExecutionContextField<SuppliedExecutionArchitecture>? OsArchitecture = null);

/// <summary>Reports only explicitly supplied session and architecture observations for one approved opaque execution.</summary>
public sealed class ScopedExecutionContextCollector(ApprovedExecutionContextScope? approval,
    Func<ApprovedExecutionContextScope, CancellationToken, ValueTask<SuppliedExecutionContextInputs>> provider,
    TimeProvider clock) : ICollector
{
    private const string Entity = "execution.approvedContext";
    private const string Summary = "Supplied execution session and process and OS architecture only. No account identity, elevation, or emulation is inferred.";
    private readonly Func<ApprovedExecutionContextScope, CancellationToken, ValueTask<SuppliedExecutionContextInputs>> read =
        provider ?? throw new ArgumentNullException(nameof(provider));
    private readonly TimeProvider time = clock ?? throw new ArgumentNullException(nameof(clock));

    public CollectorDescriptor Descriptor { get; } = new("01", "Execution context");

    public async Task<Collection> CollectAsync(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var started = time.GetUtcNow();
        if (approval is not { } allowed || allowed.Scope == Guid.Empty || allowed.Snapshot == Guid.Empty ||
            allowed.ExecutionInstance == Guid.Empty || allowed.StartsAt == default ||
            started < allowed.StartsAt || started >= allowed.ExpiresAt)
            return new(RunStatus.Skipped, Summary, [], "ExecutionContextScopeNotApproved");

        var supplied = await read(allowed, cancellationToken).ConfigureAwait(false);
        cancellationToken.ThrowIfCancellationRequested();
        var now = time.GetUtcNow();
        if (now < started || now >= allowed.ExpiresAt)
            return new(RunStatus.Partial, Summary, [], "ExecutionContextWindowClosed");

        return new(RunStatus.Partial, Summary, [
            Field("sessionCategory", "Supplied execution session category", supplied.Session),
            Field("processArchitecture", "Supplied process architecture", supplied.ProcessArchitecture),
            Field("osArchitecture", "Independent supplied operating-system architecture", supplied.OsArchitecture)
        ]);

        Observation Field<T>(string field, string source, SuppliedExecutionContextField<T>? evidence) where T : struct, Enum
        {
            string status = evidence switch
            {
                null => "NotCollected",
                _ when evidence.Scope != allowed.Scope || evidence.Snapshot != allowed.Snapshot ||
                    evidence.ExecutionInstance != allowed.ExecutionInstance => "ScopeMismatch",
                _ when evidence.CapturedAt < allowed.StartsAt || evidence.CapturedAt > now => "OutsideCaptureWindow",
                { Coverage: SuppliedExecutionContextCoverage.Observed, Value: { } value } when Enum.IsDefined(value) => "Present",
                { Coverage: SuppliedExecutionContextCoverage.AccessDenied, Value: null } => "NotAccessible",
                { Coverage: SuppliedExecutionContextCoverage.Unsupported, Value: null } => "NotSupported",
                { Coverage: SuppliedExecutionContextCoverage.NotCollected, Value: null } => "NotCollected",
                _ => "InvalidEvidence"
            };
            bool present = status == "Present";
            return new(Entity, field, present ? evidence!.Value?.ToString() : null, source,
                (present ? evidence!.CapturedAt : now).ToUniversalTime(), ValueStatus: status,
                EvidenceType: present ? "Observed" : "NotChecked", Classification: DataClassification.Restricted);
        }
    }
}
