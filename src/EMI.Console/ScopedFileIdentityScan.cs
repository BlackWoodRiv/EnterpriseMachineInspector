using EMI.Abstractions;
using EMI.Application;
using EMI.Domain;
using EMI.Infrastructure.Windows.Collectors;

internal sealed class ScopedFileIdentityScan : ICollector
{
    private readonly Guid operation = Guid.NewGuid();
    private readonly WindowsExplicitDataText.Selection first;
    private readonly WindowsExplicitDataText.Selection second;
    private readonly ScanOperationConsent consent;
    private readonly bool compareHashes, checkParsers;
    private readonly TimeProvider time;
    private readonly DateTimeOffset expires;

    internal ScopedFileIdentityScan(WindowsExplicitDataText.Selection first,
        WindowsExplicitDataText.Selection second, TimeProvider clock, bool compareHashes = false, bool checkParsers = false)
    {
        ArgumentNullException.ThrowIfNull(clock);
        var request = WindowsApprovedFileIdentity.Request(operation, first, second);
        this.first = first;
        this.second = second;
        time = clock;
        this.compareHashes = compareHashes;
        this.checkParsers = checkParsers;
        var approvedAt = clock.GetUtcNow();
        expires = approvedAt.AddMinutes(2);
        var requests = new List<OperationRequest> { request };
        if (compareHashes)
            requests.AddRange([WindowsApprovedFileHash.Request(operation, first), WindowsApprovedFileHash.Request(operation, second)]);
        if (checkParsers)
            requests.AddRange([WindowsExplicitDataText.ContentRequest(operation, first), WindowsExplicitDataText.ContentRequest(operation, second)]);
        consent = new ScanOperationConsent(operation, requests.Select(item =>
            new OperationApproval(Guid.NewGuid(), item.Scope, item.Budget, approvedAt, expires)), clock);
    }

    public CollectorDescriptor Descriptor { get; } = new("19", "File system");

    public Task<Collection> CollectAsync(CancellationToken cancellationToken)
    {
        var baseline = WindowsApprovedFileIdentity.Read(consent, operation, first, second, cancellationToken);
        var rows = new List<Observation>(baseline.Observations);
        if (compareHashes)
        {
            var hash = WindowsApprovedFileHash.ReadPair(consent, operation, first, second, cancellationToken);
            if (time.GetUtcNow() < expires) rows.AddRange(hash.Observations);
            else Add("filesystem:approvedHash", "hashComparison", "ApprovalExpired");
        }
        if (checkParsers)
        {
            int ordinal = 0;
            foreach (var selection in new[] { first, second })
            {
                cancellationToken.ThrowIfCancellationRequested();
                string entity = FormattableString.Invariant($"filesystem:approvedParser:{++ordinal}");
                if (time.GetUtcNow() >= expires) { Add(entity, "parserOutcome", "ApprovalExpired"); continue; }
                string outcome;
                try
                {
                    var parsed = WindowsExplicitDataText.ReadAuthorized(consent, operation, selection, cancellationToken, out _);
                    outcome = parsed.Coverage;
                }
                catch (System.Security.SecurityException) { outcome = "AccessDenied"; }
                cancellationToken.ThrowIfCancellationRequested();
                Add(entity, "parserOutcome", time.GetUtcNow() < expires ? outcome : "ApprovalExpired");
            }
        }
        return Task.FromResult(baseline with { Observations = rows.AsReadOnly(),
            Coverage = baseline.Coverage + (compareHashes ? " Approved bounded double-read digest comparison." : "") +
                (checkParsers ? " Separately approved bounded parser outcomes only." : "") });

        void Add(string entity, string field, string value) =>
            rows.Add(new(entity, field, value, "Approved exact-file assessment", time.GetUtcNow(),
                EvidenceType: "Inferred", Classification: DataClassification.Restricted));
    }
}
