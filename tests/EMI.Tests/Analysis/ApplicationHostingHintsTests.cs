using EMI.Application.Analysis;

internal static class ApplicationHostingHintsTests
{
    public static void Run(Action<bool, string> check)
    {
        const ApplicationHostingHintKind native = ApplicationHostingHintKind.NativeExecutable;
        const ApplicationHostingHintKind managed = ApplicationHostingHintKind.ManagedRuntime;
        const ApplicationHostingHintKind web = ApplicationHostingHintKind.WebDeploymentMetadata;
        const ApplicationHostingHintKind service = ApplicationHostingHintKind.ServiceRegistration;
        const ApplicationHostingHintState unknown = ApplicationHostingHintState.Unknown;
        const ApplicationHostingHintState present = ApplicationHostingHintState.ReportedPresent;
        const ApplicationHostingHintState absent = ApplicationHostingHintState.ReportedAbsent;
        const ApplicationHostingHintState conflicting = ApplicationHostingHintState.Conflicting;

        static ApplicationHostingCandidate Candidate(params ApplicationHostingHint[] rows) => new(rows);
        static ApplicationHostingHintsResult Evaluate(params ApplicationHostingCandidate[] rows) =>
            ApplicationHostingHints.Evaluate(rows);

        var both = Evaluate(Candidate(new(native, true), new(managed, true), new(web, true), new(service, true)));
        check(both.ValidEvidence && both.Candidates.Single() == new ApplicationHostingCandidateHints(
                present, present, present, present),
            "Native, managed, web, and service hints coexist without assigning an app type");
        var missing = Evaluate(Candidate(new(native, false), new(managed, null)));
        check(missing.Candidates.Single() == new ApplicationHostingCandidateHints(absent, unknown, unknown, unknown),
            "Explicit absence remains distinct from missing or unknown hints");
        var conflict = Evaluate(Candidate(new(web, true), new(web, false), new(native, true)));
        var reversed = Evaluate(Candidate(new(web, false), new(native, true), new(web, true)));
        check(conflict.Candidates.Single() == new ApplicationHostingCandidateHints(present, unknown, conflicting, unknown)
                && reversed.Candidates.Single() == conflict.Candidates.Single(),
            "Conflicts are localized to one hint kind and preserve result order independence");
        check(Evaluate(Candidate(new(service, true), new(service, null), new(service, true))).Candidates
                .Single().ServiceRegistration == present,
            "Repeated same-value or unknown hints do not create an unsupported contradiction");
        var ordered = Evaluate(Candidate(new ApplicationHostingHint(native, false)),
            Candidate(new ApplicationHostingHint(managed, true)));
        check(ordered.Candidates.SequenceEqual(new ApplicationHostingCandidateHints[]
            {
                new(absent, unknown, unknown, unknown), new(unknown, present, unknown, unknown)
            }), "Candidates are separate and returned in caller-provided order");
        check(Evaluate() is { ValidEvidence: true, Candidates.Count: 0 }
            && Evaluate(Candidate()).Candidates.Single() == new ApplicationHostingCandidateHints(
                unknown, unknown, unknown, unknown),
            "No explicit candidates stays empty; an explicit candidate with no evidence remains unknown");
        check(Evaluate(Candidate(new ApplicationHostingHint(native, true)),
                Candidate(new ApplicationHostingHint((ApplicationHostingHintKind)999, true))) is
            { ValidEvidence: false, Candidates.Count: 0 },
            "An unrecognized normalized hint fails closed without retaining earlier candidate results");
        check(Evaluate(Enumerable.Repeat(Candidate(), ApplicationHostingHints.MaxCandidates).ToArray()).ValidEvidence
            && Evaluate(Enumerable.Repeat(Candidate(), ApplicationHostingHints.MaxCandidates + 1).ToArray()) is
                { ValidEvidence: false, Candidates.Count: 0 }, "The candidate bound does not produce partial results");
        check(Evaluate(Candidate(Enumerable.Repeat(new ApplicationHostingHint(native, true),
                ApplicationHostingHints.MaxHintsPerCandidate).ToArray())).ValidEvidence
            && Evaluate(Candidate(Enumerable.Repeat(new ApplicationHostingHint(native, true),
                ApplicationHostingHints.MaxHintsPerCandidate + 1).ToArray())) is
                    { ValidEvidence: false, Candidates.Count: 0 },
            "The per-candidate bound counts even repeated hints");
    }
}
