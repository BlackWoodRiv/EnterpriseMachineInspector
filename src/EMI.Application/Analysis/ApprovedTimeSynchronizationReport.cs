using System.Globalization;
using EMI.Domain;

namespace EMI.Application.Analysis;

public sealed record SuppliedTimeConfiguration(Guid Scope, DateTimeOffset ObservedAt, TimeConfigurationMode Mode);
public sealed record SuppliedTimeRuntime(Guid Scope, TimeSyncRuntimeSample Sample);

/// <summary>Reports independently supplied configuration and recorded runtime snapshots without contacting a time source.</summary>
public static class ApprovedTimeSynchronizationReport
{
    private const string CoverageText = "Recorded synchronization evidence only. Configuration does not prove synchronization, and no clock or peer was queried or changed.";

    public static Collection Project(Guid approvedScope, DateTimeOffset asOf, TimeSpan maximumAge,
        SuppliedTimeConfiguration? configuration, SuppliedTimeRuntime? runtime)
    {
        if (approvedScope == Guid.Empty || asOf == default || maximumAge < TimeSpan.Zero || maximumAge > TimeSpan.FromDays(7))
            return new(RunStatus.Partial, CoverageText, [], "TimeSynchronizationScopeOrLimit");
        var at = asOf.ToUniversalTime();
        bool configAccepted = configuration is not null && configuration.Scope == approvedScope &&
            configuration.ObservedAt != default && configuration.ObservedAt <= asOf && Enum.IsDefined(configuration.Mode);
        var mode = configAccepted ? configuration!.Mode : TimeConfigurationMode.Unknown;
        bool runtimeAccepted = runtime is not null && runtime.Scope == approvedScope;
        var observed = TimeSynchronizationEvidence.Evaluate(mode,
            runtimeAccepted ? runtime!.Sample : new(TimeRuntimeCoverage.NotSampled), asOf, maximumAge);
        bool fresh = observed.RuntimeCoverage == TimeRuntimeCoverage.Observed;
        var sampleAt = observed.CapturedAtUtc ?? at;
        const string configSource = "Approved supplied Windows Time configuration";
        const string runtimeSource = "Approved supplied time runtime observation";
        var rows = new List<Observation>();
        Add("configuredMode", configAccepted ? mode.ToString() : null, configSource,
            configAccepted ? configuration!.ObservedAt.ToUniversalTime() : at, "Configured");
        Add("configurationCoverage", configAccepted ? "Provided" : configuration is null ? "NotCollected" : "Rejected",
            configSource, configAccepted ? configuration!.ObservedAt.ToUniversalTime() : at, "Configured");
        Add("runtimeCoverage", runtime is not null && !runtimeAccepted ? "ScopeMismatch" : observed.RuntimeCoverage.ToString(),
            runtimeSource, sampleAt, "Observed");
        Add("runtimeCaptureUtc", Date(observed.CapturedAtUtc), runtimeSource, sampleAt, "Observed");
        Add("observedSynchronization", fresh ? observed.ObservedSynchronization.ToString() : null, runtimeSource, sampleAt, "Observed");
        Add("observedSourceCategory", fresh ? observed.ObservedSource.ToString() : null, runtimeSource, sampleAt, "Observed");
        Add("lastSuccessfulSyncEvidence", fresh ? observed.LastSuccessEvidence.ToString() : null, runtimeSource, sampleAt, "Observed");
        Add("lastSuccessfulSyncUtc", fresh ? Date(observed.LastSuccessfulAtUtc) : null, runtimeSource, sampleAt, "Observed");
        bool complete = configAccepted && fresh && observed.ObservedSynchronization != ObservedClockSynchronization.Unknown &&
            observed.ObservedSource != ObservedTimeSourceKind.Unknown &&
            observed.LastSuccessEvidence is SuccessfulSyncEvidence.Timestamp or SuccessfulSyncEvidence.NeverObserved;
        return new(complete ? RunStatus.Success : RunStatus.Partial, CoverageText, rows.AsReadOnly());

        void Add(string field, string? value, string source, DateTimeOffset when, string kind) =>
            rows.Add(new("clock.synchronizationEvidence", field, value, source, when,
                ValueStatus: value is null ? "NotCollected" : "Present", EvidenceType: kind,
                Classification: DataClassification.Restricted));
        static string? Date(DateTimeOffset? value) => value?.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture);
    }
}
