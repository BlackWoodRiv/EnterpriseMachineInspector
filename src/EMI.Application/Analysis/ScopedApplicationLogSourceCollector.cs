using EMI.Abstractions;
using EMI.Domain;

namespace EMI.Application.Analysis;

/// <summary>Collects normalized metadata from an explicitly injected source provider.
/// Each call is limited to one approved opaque source. No default provider or file reads.</summary>
public sealed class ScopedApplicationLogSourceCollector : ICollector
{
    private const string Summary = "Approved supplied application log-source metadata only; no log content, source paths or runtime discovery claim.";
    private readonly Guid scope;
    private readonly IReadOnlyList<LogSourceApproval>? approvals;
    private readonly Func<LogSourceApproval, CancellationToken, ValueTask<LogSourceDeclaration?>> provider;
    private readonly TimeProvider clock;

    public ScopedApplicationLogSourceCollector(Guid scope, IReadOnlyList<LogSourceApproval> approvals,
        Func<LogSourceApproval, CancellationToken, ValueTask<LogSourceDeclaration?>> provider, TimeProvider clock)
    {
        ArgumentNullException.ThrowIfNull(approvals);
        this.scope = scope;
        this.provider = provider ?? throw new ArgumentNullException(nameof(provider));
        this.clock = clock ?? throw new ArgumentNullException(nameof(clock));
        int count = approvals.Count;
        if (count is <= 0 or > ApplicationLogSourceManifest.MaximumSources) return;
        var frozen = new List<LogSourceApproval>(count);
        foreach (var approval in approvals)
        {
            if (frozen.Count >= count) return;
            frozen.Add(approval);
        }
        if (frozen.Count == count)
            this.approvals = frozen.AsReadOnly();
    }

    public CollectorDescriptor Descriptor { get; } = new("16", "Application logs");

    public async Task<Collection> CollectAsync(CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        var last = clock.GetUtcNow();
        if (approvals is not { } allowed ||
            ApplicationLogSourceManifest.Summarize(scope, last, allowed, []).InvalidScope)
            return new(RunStatus.Skipped, Summary, [], "LogSourceScopeNotApproved");

        var rows = new List<Observation>();
        int configured = 0, framework = 0, rolled = 0, denied = 0, unsupported = 0,
            unobserved = 0, unavailable = 0, rejected = 0, expired = 0, attempted = 0;
        bool clockInvalid = false;
        foreach (var approval in allowed)
        {
            token.ThrowIfCancellationRequested();
            var before = clock.GetUtcNow();
            clockInvalid |= before < last;
            if (clockInvalid || before >= approval.ExpiresAt)
            {
                expired++;
                continue;
            }
            last = before;
            attempted++;
            LogSourceDeclaration? declaration;
            try
            {
                declaration = await provider(approval, token).ConfigureAwait(false);
            }
            catch (UnauthorizedAccessException)
            {
                declaration = new(scope, approval.Source, approval.Kind, ApplicationLogSourceState.AccessDenied, before);
            }
            catch (NotSupportedException)
            {
                declaration = new(scope, approval.Source, approval.Kind, ApplicationLogSourceState.Unsupported, before);
            }
            catch (IOException)
            {
                declaration = new(scope, approval.Source, approval.Kind, ApplicationLogSourceState.MetadataUnavailable, before);
            }

            token.ThrowIfCancellationRequested();
            var completed = clock.GetUtcNow();
            clockInvalid |= completed < last;
            if (clockInvalid || completed >= approval.ExpiresAt)
            {
                expired++;
                continue;
            }
            last = completed;
            // The provider received the original grant; only the evidence window is tightened.
            // A capture from an earlier attempt cannot corroborate this metadata probe.
            var attemptWindow = approval with { GrantedAt = before };
            var count = ApplicationLogSourceManifest.Summarize(scope, completed, [attemptWindow],
                declaration is { } item ? [item] : []);
            configured += count.Configured;
            framework += count.Framework;
            rolled += count.Rolled;
            denied += count.Denied;
            unsupported += count.Unsupported;
            unobserved += count.Unobserved;
            unavailable += count.Unavailable;
            rejected += count.Rejected;
        }
        Add("approvedSourceCount", allowed.Count);
        Add("attemptedSourceCount", attempted);
        Add("configuredSourceCount", configured);
        Add("frameworkSourceCount", framework);
        Add("rolledSourceCount", rolled);
        Add("deniedSourceCount", denied);
        Add("unsupportedSourceCount", unsupported);
        Add("unobservedSourceCount", unobserved);
        Add("metadataUnavailableSourceCount", unavailable);
        Add("rejectedDeclarationCount", rejected);
        Add("expiredSourceCount", expired);
        var complete = configured + framework + rolled == allowed.Count;
        rows.Add(new("logs.approvedSources", "sourceCoverage", complete ? "AllApprovedSourcesDeclared" : "Partial",
            "Scoped supplied log-source metadata", last.ToUniversalTime(), EvidenceType: "Inferred",
            Classification: DataClassification.Restricted));
        return new(complete ? RunStatus.Success : RunStatus.Partial, Summary, rows.AsReadOnly());

        void Add(string field, int count) => rows.Add(new("logs.approvedSources", field, count,
            "Scoped supplied log-source metadata", last.ToUniversalTime(), Unit: "count",
            EvidenceType: "Inferred", Classification: DataClassification.Restricted));
    }
}
