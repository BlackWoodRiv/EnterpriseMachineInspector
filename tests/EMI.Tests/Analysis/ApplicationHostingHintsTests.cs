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

        const ApplicationHostingHintKind declaredManaged = ApplicationHostingHintKind.ManagedRuntime;
        const HostingDeclarationChannel package = HostingDeclarationChannel.PackageMetadata;
        const HostingDeclarationChannel runtime = HostingDeclarationChannel.RuntimeMetadata;
        var duplicate = ApplicationHostingHints.AssessDeclarations([new(declaredManaged, package, true),
            new(declaredManaged, package, true), new(declaredManaged, runtime, null)])!.Single(row => row.Kind == declaredManaged);
        check(duplicate is { Corroboration: HostingCorroboration.SingleDeclaration, PresentChannels: 1 },
            "Repeated same-channel or unknown hosting declarations do not corroborate a hint");
        var corroborated = ApplicationHostingHints.AssessDeclarations([new(declaredManaged, package, false),
            new(declaredManaged, runtime, false)])!.Single(row => row.Kind == declaredManaged);
        check(corroborated is { Corroboration: HostingCorroboration.Corroborated, PresentChannels: 0, AbsentChannels: 2 },
            "Independent negative declarations agree without implying runtime absence");
        var contradiction = ApplicationHostingHints.AssessDeclarations([new(declaredManaged, package, true),
            new(declaredManaged, package, false), new(declaredManaged, runtime, true)])!.Single(row => row.Kind == declaredManaged);
        check(contradiction is { Corroboration: HostingCorroboration.Contradictory, PresentChannels: 2,
                AbsentChannels: 1 } &&
            ApplicationHostingHints.AssessDeclarations([new(declaredManaged, (HostingDeclarationChannel)99, false)]) is null,
            "Contradiction overrides agreement and unrecognized declaration channels invalidate evidence");

        IReadOnlyList<DeclaredHostingHint>?[] declarationCandidates =
        [
            [new(declaredManaged, package, true)],
            [new(declaredManaged, runtime, false)],
            [new(declaredManaged, runtime, true), new(declaredManaged, package, false)],
            [new(declaredManaged, runtime, true), new(declaredManaged, package, true)],
            []
        ];
        var totals = ApplicationHostingHints.SummarizeDeclarations(declarationCandidates)!;
        check(totals.Single(row => row.Kind == declaredManaged) ==
                new HostingDeclarationCounts(declaredManaged, 1, 2, 1, 1) &&
            totals.Where(row => row.Kind != declaredManaged).All(row => row.Unknown == 5) &&
            totals.SequenceEqual(ApplicationHostingHints.SummarizeDeclarations(declarationCandidates.Reverse().ToArray())!),
            "Contradiction and agreement arise within each candidate only; aggregate counts do not retain order");
        check(ApplicationHostingHints.SummarizeDeclarations([[], null]) is null &&
            ApplicationHostingHints.SummarizeDeclarations(
                new IReadOnlyList<DeclaredHostingHint>?[ApplicationHostingHints.MaxCandidates + 1]) is null,
            "Null or oversized candidates cannot produce partial declarations counts");

        const HostingDeclarationChannel deployChannel = HostingDeclarationChannel.DeploymentMetadata;
        var declaredComparison = ApplicationHostingHints.CompareDeploymentRuntime([
            new(declaredManaged, deployChannel, true), new(declaredManaged, runtime, false),
            new(ApplicationHostingHintKind.NativeExecutable, package, true),
            new(ApplicationHostingHintKind.NativeExecutable, runtime, true),
            new(ApplicationHostingHintKind.ServiceRegistration, deployChannel, false),
            new(ApplicationHostingHintKind.ServiceRegistration, runtime, false)
        ])!;
        check(declaredComparison.Single(item => item.Kind == declaredManaged) is
                { Deployment: ApplicationHostingHintState.ReportedPresent, Runtime: ApplicationHostingHintState.ReportedAbsent,
                    Relation: DeploymentRuntimeEvidence.Contradicts } &&
            declaredComparison.Single(item => item.Kind == ApplicationHostingHintKind.NativeExecutable).Relation ==
                DeploymentRuntimeEvidence.NotComparable &&
            declaredComparison.Single(item => item.Kind == ApplicationHostingHintKind.ServiceRegistration).Relation ==
                DeploymentRuntimeEvidence.Agrees,
            "Contradictory declarations, matching absences and missing deployment context remain distinct");
        check(ApplicationHostingHints.CompareDeploymentRuntime([new(declaredManaged, deployChannel, true),
                new(declaredManaged, runtime, true), new(declaredManaged, runtime, false)])!
                .Single(item => item.Kind == declaredManaged).Relation == DeploymentRuntimeEvidence.Ambiguous &&
            ApplicationHostingHints.CompareDeploymentRuntime([new(declaredManaged, (HostingDeclarationChannel)99, false)]) is null,
            "Conflicting runtime evidence is ambiguous and malformed channels do not produce partial results");
    }
}
