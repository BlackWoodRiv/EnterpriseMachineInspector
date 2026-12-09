namespace EMI.Application.Analysis;

public enum TimeConfigurationMode { Unknown, NoSync, Ntp, DomainHierarchy, AllSources }
public enum TimeRuntimeCoverage { NotSampled, Unavailable, AccessDenied, Observed, Stale, Invalid }
public enum ObservedClockSynchronization { Unknown, Synchronized, Unsynchronized }
public enum ObservedTimeSourceKind { Unknown, LocalClock, NetworkPeer, DomainHierarchy, Other }
public enum SuccessfulSyncEvidence { Unknown, NeverObserved, Timestamp, Invalid }

public readonly record struct TimeSyncRuntimeSample(
    TimeRuntimeCoverage Coverage, DateTimeOffset? CapturedAt = null,
    ObservedClockSynchronization Synchronization = ObservedClockSynchronization.Unknown,
    ObservedTimeSourceKind Source = ObservedTimeSourceKind.Unknown,
    SuccessfulSyncEvidence LastSuccessEvidence = SuccessfulSyncEvidence.Unknown,
    DateTimeOffset? LastSuccessfulAt = null);

public readonly record struct TimeSynchronizationResult(
    TimeConfigurationMode ConfiguredMode, TimeRuntimeCoverage RuntimeCoverage, DateTimeOffset? CapturedAtUtc = null,
    ObservedClockSynchronization ObservedSynchronization = ObservedClockSynchronization.Unknown,
    ObservedTimeSourceKind ObservedSource = ObservedTimeSourceKind.Unknown,
    SuccessfulSyncEvidence LastSuccessEvidence = SuccessfulSyncEvidence.Unknown,
    DateTimeOffset? LastSuccessfulAtUtc = null, TimeSpan? LastSuccessfulAge = null);

/// <summary>Projects already sampled time status without reading settings, contacting peers or resynchronizing Windows.</summary>
public static class TimeSynchronizationEvidence
{
    /// <summary>
    /// Runtime observations describe only their sampling instant, independently of configuration. A stale
    /// sample retains that instant for context. Unknown history never means "no successful sync".
    /// </summary>
    public static TimeSynchronizationResult Evaluate(
        TimeConfigurationMode configured, TimeSyncRuntimeSample runtime, DateTimeOffset asOf, TimeSpan maximumSampleAge)
    {
        if (maximumSampleAge < TimeSpan.Zero)
            throw new ArgumentOutOfRangeException(nameof(maximumSampleAge));
        if (!Enum.IsDefined(configured))
            configured = TimeConfigurationMode.Unknown;

        if (runtime.Coverage != TimeRuntimeCoverage.Observed)
        {
            bool validMissing = (runtime.Coverage is TimeRuntimeCoverage.NotSampled or TimeRuntimeCoverage.Unavailable or
                TimeRuntimeCoverage.AccessDenied) && runtime.CapturedAt is null &&
                runtime.Synchronization == ObservedClockSynchronization.Unknown && runtime.Source == ObservedTimeSourceKind.Unknown &&
                runtime.LastSuccessEvidence == SuccessfulSyncEvidence.Unknown && runtime.LastSuccessfulAt is null;
            return new(configured, validMissing ? runtime.Coverage : TimeRuntimeCoverage.Invalid);
        }

        if (runtime.CapturedAt is not { } captured || captured == default || captured > asOf ||
            !Enum.IsDefined(runtime.Synchronization) || !Enum.IsDefined(runtime.Source))
            return new(configured, TimeRuntimeCoverage.Invalid);

        var coverage = asOf - captured > maximumSampleAge ? TimeRuntimeCoverage.Stale : TimeRuntimeCoverage.Observed;
        var lastSuccessfulAt = runtime.LastSuccessfulAt;
        var last = runtime.LastSuccessEvidence switch
        {
            SuccessfulSyncEvidence.Timestamp when lastSuccessfulAt is { } time && time != default && time <= captured =>
                SuccessfulSyncEvidence.Timestamp,
            SuccessfulSyncEvidence.NeverObserved when lastSuccessfulAt is null &&
                runtime.Synchronization != ObservedClockSynchronization.Synchronized =>
                SuccessfulSyncEvidence.NeverObserved,
            SuccessfulSyncEvidence.Unknown when lastSuccessfulAt is null =>
                SuccessfulSyncEvidence.Unknown,
            _ => SuccessfulSyncEvidence.Invalid
        };

        // Invalid history must not erase a separately sampled current state or source category.
        return new(configured, coverage, captured.ToUniversalTime(), runtime.Synchronization, runtime.Source, last,
            last == SuccessfulSyncEvidence.Timestamp ? lastSuccessfulAt?.ToUniversalTime() : null,
            last == SuccessfulSyncEvidence.Timestamp ? asOf - lastSuccessfulAt : null);
    }
}
