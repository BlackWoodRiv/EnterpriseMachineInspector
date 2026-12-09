using EMI.Application.Analysis;

int checks = 0;
void Check(bool pass, string message)
{
    if (!pass) throw new InvalidOperationException(message);
    checks++;
}

var now = DateTimeOffset.UnixEpoch.AddDays(10);
var ageLimit = TimeSpan.FromMinutes(5);
var observed = new TimeSyncRuntimeSample(TimeRuntimeCoverage.Observed, now.AddMinutes(-5),
    ObservedClockSynchronization.Unsynchronized, ObservedTimeSourceKind.LocalClock, SuccessfulSyncEvidence.Timestamp,
    now.AddDays(-1).ToOffset(TimeSpan.FromHours(3.5)));
TimeSynchronizationResult Evaluate(TimeSyncRuntimeSample sample) =>
    TimeSynchronizationEvidence.Evaluate(TimeConfigurationMode.Ntp, sample, now, ageLimit);

var known = Evaluate(observed);
Check(known is { ConfiguredMode: TimeConfigurationMode.Ntp, RuntimeCoverage: TimeRuntimeCoverage.Observed,
    ObservedSynchronization: ObservedClockSynchronization.Unsynchronized, ObservedSource: ObservedTimeSourceKind.LocalClock },
    "Configured NTP does not imply use of an NTP peer or current synchronization.");
Check(known.LastSuccessfulAtUtc is { } at && at.Offset == TimeSpan.Zero &&
    at == now.AddDays(-1) && known.LastSuccessfulAge == TimeSpan.FromDays(1),
    "Last successful sync remains historical even when a fresh status says unsynchronized.");
Check(Evaluate(observed with { CapturedAt = now.AddMinutes(-5).AddTicks(-1) }) is
    { RuntimeCoverage: TimeRuntimeCoverage.Stale, CapturedAtUtc: not null },
    "A past sample at the exact age threshold is usable, but older snapshots are labeled stale.");
Check(Evaluate(observed with { LastSuccessEvidence = SuccessfulSyncEvidence.NeverObserved, LastSuccessfulAt = null }) is
    { LastSuccessEvidence: SuccessfulSyncEvidence.NeverObserved, LastSuccessfulAge: null } &&
    Evaluate(observed with { LastSuccessEvidence = SuccessfulSyncEvidence.Unknown, LastSuccessfulAt = null }) is
    { LastSuccessEvidence: SuccessfulSyncEvidence.Unknown, LastSuccessfulAge: null },
    "An explicit never-synced assertion is distinct from unknown history.");
Check(Evaluate(observed with { LastSuccessfulAt = now.AddMinutes(-4) }) is
    { LastSuccessEvidence: SuccessfulSyncEvidence.Invalid, LastSuccessfulAtUtc: null,
        ObservedSynchronization: ObservedClockSynchronization.Unsynchronized },
    "A success timestamp after sampling is rejected without erasing independently observed status.");
Check(Evaluate(observed with { Synchronization = ObservedClockSynchronization.Synchronized,
    LastSuccessEvidence = SuccessfulSyncEvidence.NeverObserved, LastSuccessfulAt = null }) is
    { LastSuccessEvidence: SuccessfulSyncEvidence.Invalid, ObservedSynchronization: ObservedClockSynchronization.Synchronized },
    "Contradictory history cannot invent a timestamp or override the independently reported sample.");
Check(Evaluate(new(TimeRuntimeCoverage.AccessDenied)) is { RuntimeCoverage: TimeRuntimeCoverage.AccessDenied } &&
    Evaluate(new(TimeRuntimeCoverage.Unavailable)) is { RuntimeCoverage: TimeRuntimeCoverage.Unavailable } &&
    Evaluate(new(TimeRuntimeCoverage.NotSampled)) is { RuntimeCoverage: TimeRuntimeCoverage.NotSampled },
    "Denied, unavailable and not sampled are not treated as unsynchronized.");
Check(Evaluate(observed with { Coverage = TimeRuntimeCoverage.AccessDenied }) is
    { RuntimeCoverage: TimeRuntimeCoverage.Invalid, CapturedAtUtc: null, LastSuccessfulAtUtc: null } &&
    Evaluate(observed with { CapturedAt = now.AddTicks(1) }) is
    { RuntimeCoverage: TimeRuntimeCoverage.Invalid, ObservedSource: ObservedTimeSourceKind.Unknown },
    "Contradictory denied or future observations never emit time or peer details.");
Check(TimeSynchronizationEvidence.Evaluate((TimeConfigurationMode)99, observed, now, ageLimit) is
    { ConfiguredMode: TimeConfigurationMode.Unknown, RuntimeCoverage: TimeRuntimeCoverage.Observed },
    "Malformed configuration does not override valid runtime evidence.");
Console.WriteLine($"Windows Time synchronization fixture: {checks} checks passed.");
