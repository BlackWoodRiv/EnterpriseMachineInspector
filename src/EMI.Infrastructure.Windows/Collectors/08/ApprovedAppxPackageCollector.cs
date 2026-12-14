using System.ComponentModel;
using System.Globalization;
using EMI.Abstractions;
using EMI.Domain;

namespace EMI.Infrastructure.Windows.Collectors;

/// <summary>Opt-in read-only AppX/MSIX architecture counts for the current Windows user, never other profiles.</summary>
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
        // Acquire the separately approved sample before the independent software inventory.
        // Freeze its outcome before a slower baseline can consume the rest of the window.
        long startedTimestamp = clock.GetTimestamp();
        var started = clock.GetUtcNow();
        var ceiling = TimeSpan.FromSeconds(MaximumSeconds);
        var result = new Result("OutsideApprovalWindow");
        if (InScope(started))
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            var remaining = TimeSpan.FromMinutes(2) - (started - startsAt);
            timeout.CancelAfter(remaining < ceiling ? remaining : ceiling);
            try
            {
                result = await read(timeout.Token).ConfigureAwait(false);
                timeout.Token.ThrowIfCancellationRequested();
            }
            catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
            { result = new(timeout.IsCancellationRequested ? "TimedOut" : "QueryInterrupted"); }
            catch (Exception ex) when (ex is UnauthorizedAccessException or Win32Exception { NativeErrorCode: 5 })
            { result = new("AccessDenied"); }
            catch (Exception ex) when (ex is Win32Exception or IOException or InvalidOperationException)
            { result = new("Unavailable"); }
            cancellationToken.ThrowIfCancellationRequested();
        }
        var ended = clock.GetUtcNow();
        if (ended < started || !InScope(ended)) result = new("OutsideApprovalWindow");
        // A delayed cancellation callback does not validate evidence returned after the time budget.
        else if (InScope(started) && (clock.GetElapsedTime(startedTimestamp) >= ceiling || ended - started >= ceiling))
            result = new("TimedOut");
        var inventory = await baseline.CollectAsync(cancellationToken).ConfigureAwait(false);
        cancellationToken.ThrowIfCancellationRequested();
        if (inventory.Status == RunStatus.Cancelled) return inventory;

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
        if (result.Architectures is { } architecture)
        {
            foreach (var (field, count) in new (string, int)[]
            {
                ("registeredX86PackageCount", architecture.X86), ("registeredX64PackageCount", architecture.X64),
                ("registeredArmPackageCount", architecture.Arm), ("registeredArm64PackageCount", architecture.Arm64),
                ("registeredNeutralPackageCount", architecture.Neutral), ("registeredOtherArchitecturePackageCount", architecture.Other)
            })
                rows.Add(new(entity, field, count, Source, ended.ToUniversalTime(), "count",
                    EvidenceType: "Observed", Classification: DataClassification.Restricted));
        }
        if (result.InboxFamilies is { } families)
        {
            foreach (var (field, count) in new (string, int)[]
            {
                ("calculatorAppxRegistrationCount", families.Calculator),
                ("storeAppxRegistrationCount", families.Store),
                ("notepadAppxRegistrationCount", families.Notepad)
            })
                rows.Add(new(entity, field, count, Source, ended.ToUniversalTime(), "count",
                    EvidenceType: "Observed", Classification: DataClassification.Restricted));
        }
        var combinedStatus = (inventory.Status is RunStatus.Success or RunStatus.Partial) || result.Coverage == "Observed"
            ? RunStatus.Partial : inventory.Status;
        return inventory with { Status = combinedStatus, Observations = rows.AsReadOnly(),
            Coverage = $"Baseline: {inventory.Status}. {inventory.Coverage} Approved local AppX/MSIX registration counts, architecture and selected inbox families apply only to the current user." };

        bool InScope(DateTimeOffset at) => at >= startsAt && at - startsAt < TimeSpan.FromMinutes(2);
    }

    internal readonly record struct ArchitectureCounts(int X86, int X64, int Arm, int Arm64, int Neutral, int Other);
    internal readonly record struct InboxFamilyCounts(int Calculator, int Store, int Notepad);
    internal readonly record struct Result(string Coverage, int? Count = null, ArchitectureCounts? Architectures = null,
        InboxFamilyCounts? InboxFamilies = null);

    internal static Result ParseResult(string output)
    {
        string value = output.Trim();
        if (value is "Unsupported" or "AccessDenied" or "Unavailable") return new(value);
        string[] fields = value.Split(':');
        if (fields.Length is not (1 or 7 or 10)) return new("Unavailable");

        var counts = new int[fields.Length];
        for (int i = 0; i < fields.Length; i++)
            if (!int.TryParse(fields[i], NumberStyles.None, CultureInfo.InvariantCulture, out counts[i]))
                return new("Unavailable");
        int total = counts[0];
        if (total > MaximumPackages) return new("LimitExceeded");
        if (counts.Length == 1) return new("Observed", total);
        if (counts.Skip(1).Take(6).Sum(count => (long)count) != total) return new("Unavailable");
        InboxFamilyCounts? inbox = null;
        if (counts.Length == 10)
        {
            if (counts.Skip(7).Sum(count => (long)count) > total) return new("Unavailable");
            inbox = new(counts[7], counts[8], counts[9]);
        }
        return new("Observed", total, new ArchitectureCounts(counts[1], counts[2], counts[3], counts[4], counts[5], counts[6]), inbox);
    }

    private static async Task<Result> ReadLocalAsync(CancellationToken token) =>
        ParseResult(await WindowsInventoryScalarQuery.ReadAsync(WindowsInventoryScalarQuery.Kind.Appx, token)
            .ConfigureAwait(false));
}
