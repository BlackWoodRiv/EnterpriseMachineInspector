using EMI.Domain;

namespace EMI.Application.Analysis;

/// <summary>Evidence about one explicitly expected-running service, not an application health verdict.</summary>
public enum ExpectedServiceState
{
    Missing,
    AccessDenied,
    Unavailable,
    InvalidEvidence,
    ConflictingEvidence,
    Running,
    Stopped,
    Transitional,
    Paused,
}

public static class ServiceHealthEvidence
{
    /// <summary>
    /// Evaluates supplied observed state evidence for the service explicitly expected to be running.
    /// No identity or raw observation is returned; the caller must supply observations from the intended snapshot.
    /// </summary>
    public static ExpectedServiceState EvaluateExpectedRunning(
        string expectedService, IReadOnlyList<Observation> observations)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(expectedService);
        ArgumentNullException.ThrowIfNull(observations);

        string? explicitState = null;
        ExpectedServiceState state = ExpectedServiceState.Missing;
        bool denied = false, missing = false, unavailable = false, invalid = false;
        foreach (Observation observation in observations)
        {
            if (!string.Equals(observation.Entity, expectedService, StringComparison.OrdinalIgnoreCase) ||
                observation.Field != "state" || observation.EvidenceType != "Observed")
                continue;

            switch (observation.ValueStatus)
            {
                case "Present":
                    string? value = observation.Value as string;
                    ExpectedServiceState current = value switch
                    {
                        "Running" => ExpectedServiceState.Running,
                        "Stopped" => ExpectedServiceState.Stopped,
                        "Paused" => ExpectedServiceState.Paused,
                        "StartPending" or "StopPending" or "ContinuePending" or "PausePending"
                            => ExpectedServiceState.Transitional,
                        _ => ExpectedServiceState.InvalidEvidence,
                    };
                    if (current == ExpectedServiceState.InvalidEvidence)
                    {
                        invalid = true;
                        break;
                    }
                    if (explicitState is not null && explicitState != value)
                        return ExpectedServiceState.ConflictingEvidence;
                    explicitState = value;
                    state = current;
                    break;
                case "AccessDenied" or "Denied":
                    denied = true;
                    break;
                case "Missing":
                    missing = true;
                    break;
                case "Unresolved" or "NotCollected" or "NotApplicable" or "Unavailable":
                    unavailable = true;
                    break;
                default:
                    invalid = true;
                    break;
            }
        }

        // Do not turn partial, denied, or malformed evidence into a healthy finding.
        if (invalid)
            return ExpectedServiceState.InvalidEvidence;
        if (denied)
            return ExpectedServiceState.AccessDenied;
        if (unavailable || (missing && explicitState is not null))
            return ExpectedServiceState.Unavailable;
        return state;
    }
}
