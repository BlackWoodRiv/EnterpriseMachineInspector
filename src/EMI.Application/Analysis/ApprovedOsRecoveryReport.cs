using EMI.Domain;

namespace EMI.Application.Analysis;

public enum RecoverySourceCoverage { Observed, AccessDenied, Unsupported, NotCollected }
public enum RecoveryAvailability { Available, Unavailable }
public sealed record SuppliedRecoveryObservation<T>(Guid Scope, Guid Snapshot, DateTimeOffset CapturedAt,
    RecoverySourceCoverage Coverage, T? Value = null) where T : struct;

/// <summary>Projects already supplied recovery configuration and independent availability without reading or invoking recovery.</summary>
public static class ApprovedOsRecoveryReport
{
    private static readonly TimeSpan MaximumComparisonSkew = TimeSpan.FromMinutes(10);

    public static Collection Project(Guid scope, Guid snapshot, DateTimeOffset from, DateTimeOffset asOf,
        SuppliedRecoveryObservation<bool>? configuration,
        SuppliedRecoveryObservation<RecoveryAvailability>? availability)
    {
        const string entity = "os.approvedRecovery";
        const string summary = "Supplied recovery configuration and availability only. No recovery operation or recovery-readiness assessment.";
        const string configurationSource = "Supplied recovery configuration";
        const string availabilitySource = "Independent supplied recovery availability";
        if (scope == Guid.Empty || snapshot == Guid.Empty || from == default || asOf < from)
            return new(RunStatus.Skipped, summary, [], "RecoveryScopeInvalid");

        string configurationCoverage = Status(configuration, _ => true);
        string availabilityCoverage = Status(availability, state => Enum.IsDefined(state));
        bool bothObserved = configurationCoverage == "Present" && availabilityCoverage == "Present";
        bool comparable = bothObserved &&
            (configuration!.CapturedAt - availability!.CapturedAt).Duration() <= MaximumComparisonSkew;
        string comparison = comparable ? (configuration!.Value, availability!.Value) switch
        {
            (true, RecoveryAvailability.Available) => "EnabledAndObservedAvailable",
            (true, RecoveryAvailability.Unavailable) => "EnabledAndObservedUnavailable",
            (false, RecoveryAvailability.Available) => "DisabledAndObservedAvailable",
            (false, RecoveryAvailability.Unavailable) => "DisabledAndObservedUnavailable",
            _ => "Unresolved"
        } : bothObserved ? "OutsideComparisonWindow" : "NotComparable";
        var rows = new Observation[]
        {
            Value("configuredEnabled", configurationSource, configurationCoverage,
                configuration?.Value, configuration?.CapturedAt, "Configured"),
            Value("observedAvailability", availabilitySource, availabilityCoverage,
                availability?.Value?.ToString(), availability?.CapturedAt, "Observed"),
            Value("configurationCoverage", configurationSource, "Present", configurationCoverage, asOf, "Inferred"),
            Value("availabilityCoverage", availabilitySource, "Present", availabilityCoverage, asOf, "Inferred"),
            Value("comparison", "Independent supplied recovery-source comparison", "Present", comparison, asOf, "Inferred")
        };
        return new(comparable ? RunStatus.Success : RunStatus.Partial, summary, Array.AsReadOnly(rows));

        string Status<T>(SuppliedRecoveryObservation<T>? row, Func<T, bool> valid) where T : struct => row switch
        {
            null => "NotCollected",
            _ when row.Scope != scope || row.Snapshot != snapshot => "ScopeMismatch",
            _ when row.CapturedAt < from || row.CapturedAt > asOf => "OutsideCaptureWindow",
            { Coverage: RecoverySourceCoverage.Observed, Value: { } value } when valid(value) => "Present",
            { Coverage: RecoverySourceCoverage.AccessDenied, Value: null } => "NotAccessible",
            { Coverage: RecoverySourceCoverage.Unsupported, Value: null } => "NotSupported",
            { Coverage: RecoverySourceCoverage.NotCollected, Value: null } => "NotCollected",
            _ => "Unresolved"
        };

        Observation Value(string field, string source, string status, object? value, DateTimeOffset? captured, string type) =>
            new(entity, field, status == "Present" ? value : null, source,
                (status == "Present" ? captured ?? asOf : asOf).ToUniversalTime(), ValueStatus: status,
                EvidenceType: status == "Present" ? type : "NotChecked", Classification: DataClassification.Restricted);
    }
}
