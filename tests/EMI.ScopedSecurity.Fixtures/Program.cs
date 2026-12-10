using System.Text.Json;
using EMI.Abstractions;
using EMI.Application;
using EMI.Application.Analysis;
using EMI.Domain;
using EMI.Reporting;
using Channels = EMI.Application.Analysis.ScopedSecurityChannels;
using Provider = EMI.Application.Analysis.ScopedSecurityProvider;
using State = EMI.Application.Analysis.ScopedSecurityProviderState;
using Status = EMI.Application.Analysis.ScopedSecurityReadStatus;

int checks = 0;
void Check(bool condition, string message)
{
    if (!condition)
        throw new InvalidOperationException(message);
    checks++;
}

var now = new DateTimeOffset(2026, 12, 10, 4, 0, 0, TimeSpan.Zero);
var clock = new FixtureClock(now);
Guid scope = Guid.NewGuid(), snapshot = Guid.NewGuid(), foreign = Guid.NewGuid();
var approval = new ApprovedScopedSecurityPosture(scope, snapshot, now.AddMinutes(-2),
    now.AddMinutes(2), Channels.All, Provider.Defender);

ScopedSecuritySample<T> Sample<T>(Channels channel, Status status = Status.Observed, T? value = null)
    where T : struct => new(scope, snapshot, now.AddMinutes(-1), channel, status, value,
        (channel & Channels.Provider) != 0 ? Provider.Defender : null);

var supplied = new ScopedSecurityInputs(
    Sample<State>(Channels.ProviderState, value: State.Inactive),
    Sample<ScopedSecurityEngineVersion>(Channels.EngineVersion, value: new(1, 21, 10010, 2)),
    Sample<DateTimeOffset>(Channels.SignatureTiming, value: now.AddMinutes(-92).AddSeconds(-30)),
    Sample<bool>(Channels.Tpm, Status.AccessDenied),
    Sample<bool>(Channels.BitLocker, Status.Unsupported),
    Sample<bool>(Channels.Vbs, Status.Unknown),
    Sample<bool>(Channels.LocalPolicy, value: true));

var plan = Catalog.ForProfile("security").Where(item => item.Id == "22").ToArray();
async Task<ScanReport> Scan(ApprovedScopedSecurityPosture? consent,
    Func<ApprovedScopedSecurityPosture, CancellationToken, ValueTask<ScopedSecurityInputs>> producer,
    CancellationToken token = default)
{
    ICollector collector = new ScopedSecurityPostureCollector(consent, producer, clock);
    return await new Scanner(new CollectorRegistry([collector]), clock)
        .ScanAsync("synthetic-machine", "security", plan, token);
}
Task<ScanReport> Report(ApprovedScopedSecurityPosture? consent, ScopedSecurityInputs input) =>
    Scan(consent, (_, _) => ValueTask.FromResult(input));
Collection Result(ScanReport report) => report.Runs.Single().Result;
Observation? Observation(Collection result, string entity, string field) =>
    result.Observations.SingleOrDefault(row => row.Entity == entity && row.Field == field);
object? Field(Collection result, string entity, string field) => Observation(result, entity, field)?.Value;

int invocations = 0;
ValueTask<ScopedSecurityInputs> Probe(ApprovedScopedSecurityPosture _, CancellationToken token)
{
    token.ThrowIfCancellationRequested();
    invocations++;
    return ValueTask.FromResult(supplied);
}

foreach (var blocked in new ApprovedScopedSecurityPosture?[]
{
    null, approval with { ExpiresAt = now }, approval with { StartsAt = now.AddTicks(1) },
    approval with { StartsAt = default }, approval with { Scope = Guid.Empty }, approval with { Snapshot = Guid.Empty },
    approval with { Channels = Channels.None }, approval with { Channels = (Channels)128 },
    approval with { Provider = null }, approval with { Provider = Provider.Unspecified },
    approval with { Channels = Channels.LocalPolicy }
})
{
    Check(Result(await Scan(blocked, Probe)) is
        { Status: RunStatus.Skipped, ErrorCode: "SecurityPostureScopeNotApproved", Observations.Count: 0 },
        "Unapproved or ill-formed scope cannot produce evidence.");
}
Check(invocations == 0, "Ineligible scopes do not invoke the supplied producer.");

var closed = Result(await Scan(approval, (_, _) =>
{
    clock.Now = approval.ExpiresAt;
    return ValueTask.FromResult(supplied);
}));
clock.Now = now;
Check(closed is { Status: RunStatus.Partial, ErrorCode: "SecurityPostureWindowClosed", Observations.Count: 0 },
    "Expiry during acquisition suppresses otherwise valid evidence.");

var reversed = Result(await Scan(approval, (_, _) =>
{
    clock.Now = now.AddSeconds(-1);
    return ValueTask.FromResult(supplied);
}));
clock.Now = now;
Check(reversed.ErrorCode == "SecurityPostureWindowClosed", "A backwards wall clock cannot admit a snapshot.");

using (var cancelled = new CancellationTokenSource())
{
    var cancellation = Result(await Scan(approval, (_, _) =>
    {
        cancelled.Cancel();
        return ValueTask.FromResult(supplied);
    }, cancelled.Token));
    Check(cancellation is { Status: RunStatus.Cancelled, Observations.Count: 0 },
        "Cancellation during acquisition emits no supplied observations.");
}

var scan = await Scan(approval, Probe);
var result = Result(scan);
Check(invocations == 1 && scan.Runs.Single().Collector.Id == "22" && result.Status == RunStatus.Partial &&
    Observation(result, "security.provider.state", "observedState") is { Value: "Inactive", EvidenceType: "Observed" } stateRow &&
    stateRow.ObservedAtUtc == now.AddMinutes(-1),
    "The standard Scanner uses independently timestamped provider state for module 22.");
Check(Field(result, "security.provider.version", "observedEngineVersion") is "1.21.10010.2" &&
    Observation(result, "security.provider.signatures", "signatureAgeMinutesAtCapture") is
        { Value: 91L, EvidenceType: "Inferred", Unit: "minutes" },
    "The numeric version and whole signature age minutes are independently derived at capture, not at review.");
Check(Field(result, "security.posture.tpm", "coverage") is "AccessDenied" &&
    Field(result, "security.posture.bitLocker", "coverage") is "Unsupported" &&
    Field(result, "security.posture.vbs", "coverage") is "Unknown" &&
    new[] { "tpmPresent", "bitLockerProtectionEnabled", "vbsRunning" }.All(field =>
        result.Observations.All(row => row.Field != field)),
    "TPM, BitLocker and VBS retain independent coverage without representing unknown as false.");
Check(Observation(result, "security.policy", "declaredRealtimeProtectionRequired") is
    { Value: true, EvidenceType: "Configured" } &&
    Field(result, "security.provider.state", "observedState") is "Inactive",
    "A policy declaration is neither promoted to observed status nor overwritten by it.");

var state = supplied.ProviderState!;
var timing = supplied.SignatureUpdatedAt!;
foreach (var (candidate, expected) in new (ScopedSecuritySample<DateTimeOffset>?, string)[]
{
    (null, "Missing"), (timing with { CapturedAt = now.AddTicks(1) }, "ScopeMismatch"),
    (timing with { CapturedAt = approval.StartsAt.AddTicks(-1) }, "ScopeMismatch"),
    (timing with { Provider = Provider.OtherSupported }, "ScopeMismatch"),
    (timing with { Value = timing.CapturedAt.AddTicks(1) }, "Invalid"),
    (timing with { Value = default(DateTimeOffset) }, "Invalid"),
    (timing with { Status = Status.Unsupported, Value = null }, "Unsupported"),
    (timing with { Status = Status.Unknown }, "Invalid")
})
{
    var missing = Result(await Report(approval, supplied with
    {
        ProviderState = state with { Status = Status.AccessDenied, Value = null }, SignatureUpdatedAt = candidate
    }));
    Check(Field(missing, "security.provider.state", "coverage") is "AccessDenied" &&
        Field(missing, "security.provider.state", "observedState") is null &&
        Field(missing, "security.provider.signatures", "coverage") is string actual && actual == expected &&
        Field(missing, "security.provider.signatures", "signatureAgeMinutesAtCapture") is null &&
        Field(missing, "security.provider.version", "observedEngineVersion") is "1.21.10010.2",
        "An unavailable state or unusable signature timestamp does not erase the valid version.");
}

var orphans = Result(await Report(approval, supplied with { ProviderState = state with { Snapshot = foreign } }));
Check(Field(orphans, "security.provider.state", "coverage") is "ScopeMismatch" &&
    Field(orphans, "security.provider.state", "observedState") is null &&
    Field(orphans, "security.policy", "declaredRealtimeProtectionRequired") is true,
    "A foreign provider snapshot does not discard an independently admitted declaration.");

var policy = supplied.PolicyRequiresRealtimeProtection!;
var foreignPolicy = Result(await Report(approval, supplied with { PolicyRequiresRealtimeProtection = policy with { Scope = foreign } }));
Check(Field(foreignPolicy, "security.policy", "coverage") is "ScopeMismatch" &&
    Field(foreignPolicy, "security.policy", "declaredRealtimeProtectionRequired") is null &&
    Field(foreignPolicy, "security.provider.state", "observedState") is "Inactive",
    "A foreign policy does not discard independently admitted provider evidence.");
var independentFlags = Result(await Report(approval, supplied with
{
    TpmPresent = Sample<bool>(Channels.Tpm, value: false),
    BitLockerProtection = Sample<bool>(Channels.BitLocker, value: true) with { Channel = Channels.Vbs },
    VbsRunning = Sample<bool>(Channels.Vbs, value: true)
}));
Check(Field(independentFlags, "security.posture.tpm", "tpmPresent") is false &&
    Field(independentFlags, "security.posture.bitLocker", "coverage") is "ScopeMismatch" &&
    Field(independentFlags, "security.posture.vbs", "vbsRunning") is true,
    "Explicit false differs from missing; two valid flags survive a mislabeled sibling.");

var policyOnly = Result(await Report(approval with { Channels = Channels.LocalPolicy, Provider = null },
    supplied with { PolicyRequiresRealtimeProtection = policy with { Value = false } }));
Check(policyOnly is { Status: RunStatus.Success, Observations.Count: 2 } &&
    Field(policyOnly, "security.policy", "declaredRealtimeProtectionRequired") is false &&
    policyOnly.Observations.All(row => row.Entity == "security.policy"),
    "Unapproved channels remain invisible to a policy-only approval.");
var otherProvider = Result(await Report(approval with { Channels = Channels.ProviderState, Provider = Provider.OtherSupported },
    supplied with { ProviderState = state with { Provider = Provider.OtherSupported, Value = State.Active } }));
Check(otherProvider.Status == RunStatus.Success && Field(otherProvider, "security.provider.state", "observedState") is "Active",
    "An independently supplied normalized supported provider uses the same restricted evidence contract.");

var folder = Directory.CreateTempSubdirectory("emi-supplied-security-");
try
{
    ReportWriter.Write(scan, folder);
    var bundle = ReportValidator.LoadSnapshot(folder);
    string html = File.ReadAllText(Path.Combine(folder.FullName, "index.html"));
    string json = JsonSerializer.Serialize(bundle.Report, ReportWriter.Json);
    Check(bundle is { Validation.Valid: true, Classification: DataClassification.Restricted } &&
        html.Contains("declaredRealtimeProtectionRequired", StringComparison.Ordinal) &&
        json.Contains("signatureAgeMinutesAtCapture", StringComparison.Ordinal),
        "The standard report writer emits valid JSON/HTML with bounded normalized observations.");
    Check(new[] { scope, snapshot, foreign }.All(id => new[] { id.ToString("D"), id.ToString("N") }.All(form =>
        !html.Contains(form, StringComparison.OrdinalIgnoreCase) && !json.Contains(form, StringComparison.OrdinalIgnoreCase))),
        "Neither report contains input identifiers.");
}
finally { folder.Delete(recursive: true); }

Console.WriteLine($"Scoped security posture: {checks} checks passed.");

sealed class FixtureClock(DateTimeOffset now) : TimeProvider
{
    public DateTimeOffset Now { get; set; } = now;
    public override DateTimeOffset GetUtcNow() => Now;
}
