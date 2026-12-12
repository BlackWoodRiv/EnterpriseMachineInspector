using EMI.Abstractions;
using EMI.Domain;

namespace EMI.Infrastructure.Windows.Collectors;

/// <summary>Reads configured Remote Desktop flags only, without interrogating any service or endpoint.</summary>
public sealed class ApprovedLocalRemoteDesktopPolicyCollector : ICollector
{
    private const string PolicyKey = @"SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services";
    private const string LocalKey = @"SYSTEM\CurrentControlSet\Control\Terminal Server";
    private const string ValueName = "fDenyTSConnections";
    private readonly ICollector baseline;
    private readonly DateTimeOffset approval;
    private readonly TimeProvider clock;
    private readonly Func<bool, Declaration> read;

    public ApprovedLocalRemoteDesktopPolicyCollector(ICollector baseline, DateTimeOffset approvedAt)
        : this(baseline, approvedAt, TimeProvider.System, ReadLocal) { }

    internal ApprovedLocalRemoteDesktopPolicyCollector(ICollector baseline, DateTimeOffset approvedAt,
        TimeProvider clock, Func<bool, Declaration> read)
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
        var policy = InWindow(started) ? read(true) : new Declaration("NotCollected");
        token.ThrowIfCancellationRequested();
        var intermediate = clock.GetUtcNow();
        var local = intermediate >= started && InWindow(intermediate) ? read(false) : new Declaration("NotCollected");
        token.ThrowIfCancellationRequested();
        var ended = clock.GetUtcNow();
        if (intermediate < started || ended < intermediate || !InWindow(ended))
            policy = local = new("NotCollected");

        const string entity = "network.localRemoteDesktopPolicy";
        var rows = new List<Observation>(result.Observations);
        Add("policyAllowsRemoteDesktop", PolicyKey, policy);
        Add("localSettingAllowsRemoteDesktop", LocalKey, local);
        string consistency = policy.Allows is bool first && local.Allows is bool second
            ? first == second ? "Agrees" : "Differs" : "NotComparable";
        rows.Add(new(entity, "declarationAgreement", consistency, "Comparison of two scoped registry declarations",
            ended.ToUniversalTime(), EvidenceType: "Inferred", Classification: DataClassification.Restricted));

        return result with { Status = RunStatus.Partial, Observations = rows.AsReadOnly(),
            Coverage = result.Coverage + " Approved local RDP declarations only; listener, reachability and effective access are not assessed." };

        void Add(string field, string path, Declaration outcome) =>
            rows.Add(new(entity, field, outcome.Allows, @"HKLM\" + path + "\\" + ValueName, ended.ToUniversalTime(),
                ValueStatus: outcome.Status, EvidenceType: "Configured", Classification: DataClassification.Restricted));
        bool InWindow(DateTimeOffset at) => at >= approval && at - approval < TimeSpan.FromMinutes(2);
    }

    internal readonly record struct Declaration(string Status, bool? Allows = null);

    internal static Declaration Interpret(int status, uint length, uint data) => status switch
    {
        0 when length == sizeof(uint) && data <= 1 => new("Present", data == 0),
        2 => new("Missing"),
        5 => new("NotAccessible"),
        _ => new("Unresolved")
    };

    private static Declaration ReadLocal(bool policy)
    {
        if (!OperatingSystem.IsWindows()) return new("NotSupported");
        var raw = ApprovedCurrentUserProxyCollector.ReadTypedDword(true, policy ? PolicyKey : LocalKey, ValueName);
        return Interpret(raw.Status, raw.Length, raw.Data);
    }
}
