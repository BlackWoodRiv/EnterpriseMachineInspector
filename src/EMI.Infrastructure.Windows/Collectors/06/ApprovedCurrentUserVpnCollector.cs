using System.ComponentModel;
using System.Globalization;
using EMI.Abstractions;
using EMI.Domain;

namespace EMI.Infrastructure.Windows.Collectors;

/// <summary>Counts configured profiles of the current user, without querying a remote host or connecting.</summary>
public sealed class ApprovedCurrentUserVpnCollector : ICollector
{
    public const int MaximumProfiles = 4096;
    public const int MaximumSeconds = 15;
    private const string Source = "Built-in local Get-VpnConnection, current-user profile count";
    private readonly ICollector baseline;
    private readonly DateTimeOffset approval;
    private readonly TimeProvider clock;
    private readonly Func<CancellationToken, Task<string>> read;

    public ApprovedCurrentUserVpnCollector(ICollector baseline, DateTimeOffset approvedAt)
        : this(baseline, approvedAt, TimeProvider.System,
            token => WindowsInventoryScalarQuery.ReadAsync(WindowsInventoryScalarQuery.Kind.Vpn, token)) { }

    internal ApprovedCurrentUserVpnCollector(ICollector baseline, DateTimeOffset approvedAt,
        TimeProvider clock, Func<CancellationToken, Task<string>> read)
    {
        if (approvedAt == default) throw new ArgumentOutOfRangeException(nameof(approvedAt));
        this.baseline = baseline;
        approval = approvedAt;
        this.clock = clock;
        this.read = read;
    }

    public CollectorDescriptor Descriptor => baseline.Descriptor;

    public async Task<Collection> CollectAsync(CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        var result = await baseline.CollectAsync(token).ConfigureAwait(false);
        if (result.Status is not (RunStatus.Success or RunStatus.Partial)) return result;

        var started = clock.GetUtcNow();
        var sample = new Reading("NotCollected");
        if (InWindow(started))
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(token);
            timeout.CancelAfter(TimeSpan.FromSeconds(MaximumSeconds));
            try { sample = Parse(await read(timeout.Token).ConfigureAwait(false)); }
            catch (OperationCanceledException) when (!token.IsCancellationRequested)
            { sample = new("TimedOut"); }
            catch (Exception ex) when (ex is UnauthorizedAccessException or Win32Exception { NativeErrorCode: 5 })
            { sample = new("AccessDenied"); }
            catch (Exception ex) when (ex is IOException or Win32Exception or InvalidOperationException)
            { sample = new("Unavailable"); }
        }
        token.ThrowIfCancellationRequested();
        var ended = clock.GetUtcNow();
        if (ended < started || !InWindow(ended))
            sample = new("NotCollected");

        const string entity = "network.currentUserVpnProfiles";
        var rows = new List<Observation>(result.Observations)
        {
            new(entity, "vpnProfileCoverage", sample.Coverage, Source, ended.ToUniversalTime(),
                EvidenceType: "Inferred", Classification: DataClassification.Restricted),
            new(entity, "configuredVpnProfileCount", sample.Count, Source, ended.ToUniversalTime(), "count",
                ValueStatus: sample.Coverage switch
                {
                    "Observed" => "Present",
                    "AccessDenied" => "NotAccessible",
                    "Unsupported" => "NotSupported",
                    "NotCollected" => "NotCollected",
                    _ => "Unresolved"
                }, EvidenceType: "Observed", Classification: DataClassification.Restricted)
        };
        return result with { Status = RunStatus.Partial, Observations = rows.AsReadOnly(),
            Coverage = result.Coverage + " Approved local VPN profile count only; connection status is not collected." };

        bool InWindow(DateTimeOffset at) => at >= approval && at - approval < TimeSpan.FromMinutes(2);
    }

    internal readonly record struct Reading(string Coverage, int? Count = null);

    internal static Reading Parse(string output)
    {
        string value = output.Trim();
        if (value is "Unsupported" or "AccessDenied" or "Unavailable") return new(value);
        if (!int.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out int count))
            return new("Unavailable");
        return count <= MaximumProfiles ? new("Observed", count) : new("LimitExceeded");
    }
}
