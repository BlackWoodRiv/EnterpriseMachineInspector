using EMI.Application.Analysis;
using EMI.Domain;

internal static class ServiceHealthEvidenceTests
{
    public static void Run(Action<bool, string> check)
    {
        const string expected = "FixtureService";
        Observation Observed(object? value, string status = "Present", string service = expected) =>
            new(service, "state", value, "synthetic", DateTimeOffset.UnixEpoch, ValueStatus: status);

        void Expect(ExpectedServiceState state, string description, params Observation[] observations) =>
            check(ServiceHealthEvidence.EvaluateExpectedRunning(expected, observations) == state, description);

        Expect(ExpectedServiceState.Missing, "Service evidence: an empty snapshot is not a stopped service");
        Expect(ExpectedServiceState.Missing, "Service evidence: another service is outside the expected scope",
            Observed("Stopped", service: "OtherFixture"));
        Expect(ExpectedServiceState.Missing, "Service evidence: configured values are not observation of runtime state",
            Observed("Running") with { EvidenceType = "Configured" });
        Expect(ExpectedServiceState.Missing, "Service evidence: explicit absence is not a stopped service",
            Observed(null, "Missing"));
        Expect(ExpectedServiceState.Running, "Service evidence: matching duplicates and differently cased service IDs agree",
            Observed("Running"), Observed("Running", service: "fixtureservice"));
        Expect(ExpectedServiceState.Stopped, "Service evidence: observed stopped service remains distinct",
            Observed("Stopped"));
        Expect(ExpectedServiceState.Paused, "Service evidence: paused service is not treated as stopped",
            Observed("Paused"));
        Expect(ExpectedServiceState.Transitional, "Service evidence: a pending state is not treated as running",
            Observed("StartPending"));
        Expect(ExpectedServiceState.AccessDenied, "Service evidence: apparent values do not override denied evidence",
            Observed("Running"), Observed("Stopped", "AccessDenied"));
        Expect(ExpectedServiceState.Unavailable, "Service evidence: unresolved state stays unavailable",
            Observed(null, "Unresolved"));
        Expect(ExpectedServiceState.Unavailable, "Service evidence: absence and positive observation are not conclusive",
            Observed(null, "Missing"), Observed("Running"));
        Expect(ExpectedServiceState.InvalidEvidence, "Service evidence: a non-string present state is invalid",
            Observed(4));
        Expect(ExpectedServiceState.InvalidEvidence, "Service evidence: unknown present states are invalid",
            Observed("Unrecognized"));
        Expect(ExpectedServiceState.ConflictingEvidence, "Service evidence: conflicting facts are not overwritten",
            Observed("Running"), Observed("Stopped"));
        Expect(ExpectedServiceState.ConflictingEvidence, "Service evidence: different pending states still conflict",
            Observed("StartPending"), Observed("StopPending"));
    }
}
