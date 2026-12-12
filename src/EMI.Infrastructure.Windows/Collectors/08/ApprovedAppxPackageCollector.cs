using System.ComponentModel;
using System.Globalization;
using EMI.Abstractions;
using EMI.Domain;

namespace EMI.Infrastructure.Windows.Collectors;

/// <summary>Opt-in read-only AppX/MSIX count for the current Windows user, never other profiles.</summary>
public sealed class ApprovedAppxPackageCollector : ICollector
{
    public const int MaximumPackages = 8192;
    public const int MaximumSeconds = 15;
    private const string Source = "Local Get-AppxPackage, current user, Main/Framework/Resource/Bundle/Optional";
    private readonly ICollector baseline;
    private readonly DateTimeOffset startsAt;
    private readonly TimeProvider clock;
    private readonly Func<CancellationToken, Task<Result>> read;

    public ApprovedAppxPackageCollector(ICollector baseline, DateTimeOffset approvedAt)
        : this(baseline, approvedAt, TimeProvider.System, ReadLocalAsync) { }

    internal ApprovedAppxPackageCollector(ICollector baseline, DateTimeOffset approvedAt,
        TimeProvider clock, Func<CancellationToken, Task<Result>> read)
    {
        if (approvedAt == default) throw new ArgumentOutOfRangeException(nameof(approvedAt));
        this.baseline = baseline;
        startsAt = approvedAt;
        this.clock = clock;
        this.read = read;
    }

    public CollectorDescriptor Descriptor => baseline.Descriptor;

    public async Task<Collection> CollectAsync(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var inventory = await baseline.CollectAsync(cancellationToken).ConfigureAwait(false);
        if (inventory.Status is not (RunStatus.Success or RunStatus.Partial)) return inventory;
        var started = clock.GetUtcNow();
        var result = new Result("OutsideApprovalWindow");
        if (InScope(started))
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeout.CancelAfter(TimeSpan.FromSeconds(MaximumSeconds));
            try { result = await read(timeout.Token).ConfigureAwait(false); }
            catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
            { result = new("TimedOut"); }
            catch (Exception ex) when (ex is UnauthorizedAccessException or Win32Exception { NativeErrorCode: 5 })
            { result = new("AccessDenied"); }
            catch (Exception ex) when (ex is Win32Exception or IOException or InvalidOperationException)
            { result = new("Unavailable"); }
            cancellationToken.ThrowIfCancellationRequested();
        }
        var ended = clock.GetUtcNow();
        if (ended < started || !InScope(ended)) result = new("OutsideApprovalWindow");

        const string entity = "software.currentUserAppx";
        var rows = new List<Observation>(inventory.Observations)
        {
            new(entity, "packageCoverage", result.Coverage, Source, ended.ToUniversalTime(),
                EvidenceType: "Inferred", Classification: DataClassification.Restricted),
            new(entity, "registeredPackageCount", result.Count, Source, ended.ToUniversalTime(), "count",
                ValueStatus: result.Coverage switch
                {
                    "Observed" => "Present",
                    "AccessDenied" => "NotAccessible",
                    "Unsupported" => "NotSupported",
                    "OutsideApprovalWindow" => "NotCollected",
                    _ => "Unresolved"
                }, EvidenceType: "Observed", Classification: DataClassification.Restricted)
        };
        return inventory with { Status = RunStatus.Partial, Observations = rows.AsReadOnly(),
            Coverage = inventory.Coverage + " Approved local AppX/MSIX counts apply only to the current user." };

        bool InScope(DateTimeOffset at) => at >= startsAt && at - startsAt < TimeSpan.FromMinutes(2);
    }

    internal readonly record struct Result(string Coverage, int? Count = null);

    internal static Result ParseResult(string output)
    {
        string value = output.Trim();
        if (value is "Unsupported" or "AccessDenied" or "Unavailable") return new(value);
        if (!int.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out int count))
            return new("Unavailable");
        return count <= MaximumPackages ? new("Observed", count) : new("LimitExceeded");
    }

    private static async Task<Result> ReadLocalAsync(CancellationToken token) =>
        ParseResult(await WindowsInventoryScalarQuery.ReadAsync(WindowsInventoryScalarQuery.Kind.Appx, token)
            .ConfigureAwait(false));
}
