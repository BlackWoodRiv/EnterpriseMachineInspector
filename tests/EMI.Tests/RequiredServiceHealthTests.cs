using EMI.Application.Analysis;
using EMI.Domain;

internal static class RequiredServiceHealthTests
{
    public static void Run(Action<bool, string> check)
    {
        static Observation Observe(string service, string? value, string status = "Present") =>
            new(service, "state", value, "synthetic", DateTimeOffset.UnixEpoch, ValueStatus: status);

        void Expect(string[] required, Observation[] evidence, RequiredServiceHealthResult result, string title) =>
            check(RequiredServiceHealth.Evaluate(required, evidence) == result, title);

        void Reject(string[] required, Observation[] evidence, string title)
        {
            bool rejected = false;
            try
            {
                RequiredServiceHealth.Evaluate(required, evidence);
            }
            catch (ArgumentException)
            {
                rejected = true;
            }
            check(rejected, title);
        }

        Expect(["A", "B"], [Observe("b", "Running"), Observe("a", "Running"), Observe("C", "Stopped")],
            new(RequiredServiceSetState.AllRunning, 2, 0, 0),
            "Required services: case-insensitive scope ignores unrelated services");
        Expect(["A", "B", "C", "D"], [Observe("A", "Running"), Observe("B", "Stopped"), Observe("C", "Paused")],
            new(RequiredServiceSetState.NotAllRunning, 1, 2, 1),
            "Required services: confirmed not-running disproves all-running even with unknown evidence");
        Expect(["A", "B", "C", "D", "E"], [Observe("B", null, "AccessDenied"), Observe("C", "StartPending"),
                Observe("D", "Running"), Observe("D", "Stopped"), Observe("E", "InvalidState")],
            new(RequiredServiceSetState.Indeterminate, 0, 0, 5),
            "Required services: missing, denied, transitional, conflicting and invalid evidence stay uncertain");
        Expect(["A", "B"], [Observe("A", "Running"), Observe("B", "Running") with { EvidenceType = "Configured" }],
            new(RequiredServiceSetState.Indeterminate, 1, 0, 1),
            "Required services: configured state does not establish a running service");
        Expect(["B", "A"], [Observe("B", "Running"), Observe("A", "Paused"), Observe("B", "Running")],
            new(RequiredServiceSetState.NotAllRunning, 1, 1, 0),
            "Required services: duplicate observations count as one service");
        Reject([], [], "Required services: empty scope does not vacuously pass");
        Reject(["A", "a"], [], "Required services: duplicate expected names are rejected case-insensitively");
        Reject([" "], [], "Required services: blank expected name is rejected");
        Reject([new string('a', 257)], [], "Required services: oversized expected name is rejected");
        Reject(Enumerable.Range(0, RequiredServiceHealth.MaximumRequiredServices + 1).Select(i => $"S{i}").ToArray(),
            [], "Required services: oversized service count is rejected");
        Reject(["A"], Enumerable.Repeat(Observe("A", "Running"), RequiredServiceHealth.MaximumObservations + 1).ToArray(),
            "Required services: oversized observation count is rejected");
    }
}
