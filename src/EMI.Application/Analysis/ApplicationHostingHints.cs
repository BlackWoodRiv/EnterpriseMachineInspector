namespace EMI.Application.Analysis;

public enum ApplicationHostingHintKind { NativeExecutable, ManagedRuntime, WebDeploymentMetadata, ServiceRegistration }
public enum ApplicationHostingHintState { Unknown, ReportedPresent, ReportedAbsent, Conflicting }

public readonly record struct ApplicationHostingHint(ApplicationHostingHintKind Kind, bool? Present);

public sealed record ApplicationHostingCandidate(IReadOnlyList<ApplicationHostingHint> Hints);

public readonly record struct ApplicationHostingCandidateHints(
    ApplicationHostingHintState NativeExecutable,
    ApplicationHostingHintState ManagedRuntime,
    ApplicationHostingHintState WebDeploymentMetadata,
    ApplicationHostingHintState ServiceRegistration);

public sealed record ApplicationHostingHintsResult(
    bool ValidEvidence, IReadOnlyList<ApplicationHostingCandidateHints> Candidates);

public enum HostingDeclarationChannel { PackageMetadata, ServiceMetadata, DeploymentMetadata, RuntimeMetadata }

public readonly record struct DeclaredHostingHint(
    ApplicationHostingHintKind Kind, HostingDeclarationChannel Channel, bool? Present);

public enum HostingCorroboration { Unknown, SingleDeclaration, Corroborated, Contradictory }

public readonly record struct HostingDeclarationAssessment(
    ApplicationHostingHintKind Kind, HostingCorroboration Corroboration, int PresentChannels, int AbsentChannels);

public readonly record struct HostingDeclarationCounts(
    ApplicationHostingHintKind Kind, int Unknown, int SingleDeclaration, int Corroborated, int Contradictory);

public enum DeploymentRuntimeEvidence { NotComparable, Agrees, Contradicts, Ambiguous }

public readonly record struct DeploymentRuntimeAssessment(ApplicationHostingHintKind Kind,
    ApplicationHostingHintState Deployment, ApplicationHostingHintState Runtime, DeploymentRuntimeEvidence Relation);

public static class ApplicationHostingHints
{
    public const int MaxCandidates = 128;
    public const int MaxHintsPerCandidate = 32;

    /// <summary>
    /// Summarizes evidence for explicit candidates in caller order. Hints are independent and
    /// do not establish discovered applications, app types, runtime state, or identities.
    /// </summary>
    public static ApplicationHostingHintsResult Evaluate(IReadOnlyList<ApplicationHostingCandidate> candidates)
    {
        ArgumentNullException.ThrowIfNull(candidates);
        if (candidates.Count > MaxCandidates)
            return Invalid();

        var results = new ApplicationHostingCandidateHints[candidates.Count];
        for (int i = 0; i < candidates.Count; i++)
        {
            if (candidates[i]?.Hints is not { } hints || hints.Count > MaxHintsPerCandidate)
                return Invalid();

            int present = 0, absent = 0;
            foreach (var hint in hints)
            {
                if (!Enum.IsDefined(hint.Kind))
                    return Invalid();
                int flag = 1 << (int)hint.Kind;
                if (hint.Present is true)
                    present |= flag;
                else if (hint.Present is false)
                    absent |= flag;
            }

            results[i] = new(
                Read(ApplicationHostingHintKind.NativeExecutable),
                Read(ApplicationHostingHintKind.ManagedRuntime),
                Read(ApplicationHostingHintKind.WebDeploymentMetadata),
                Read(ApplicationHostingHintKind.ServiceRegistration));

            ApplicationHostingHintState Read(ApplicationHostingHintKind kind)
            {
                int flag = 1 << (int)kind;
                return ((present & flag) != 0, (absent & flag) != 0) switch
                {
                    (true, true) => ApplicationHostingHintState.Conflicting,
                    (true, false) => ApplicationHostingHintState.ReportedPresent,
                    (false, true) => ApplicationHostingHintState.ReportedAbsent,
                    _ => ApplicationHostingHintState.Unknown,
                };
            }
        }

        return new(true, Array.AsReadOnly(results));
    }

    /// <summary>
    /// Summarizes one caller-selected candidate's declared hints, grouped by hint kind.
    /// Repeated claims from one normalized channel do not increase corroboration. A negative
    /// claim does not prove that the application is absent. No source identities are returned.
    /// </summary>
    public static IReadOnlyList<HostingDeclarationAssessment>? AssessDeclarations(
        IReadOnlyList<DeclaredHostingHint> hints)
    {
        ArgumentNullException.ThrowIfNull(hints);
        if (hints.Count > MaxHintsPerCandidate)
            return null;

        var kinds = Enum.GetValues<ApplicationHostingHintKind>();
        var declarations = new (int Present, int Absent)[kinds.Length];
        foreach (var hint in hints)
        {
            if (!Enum.IsDefined(hint.Kind) || !Enum.IsDefined(hint.Channel))
                return null;
            int bit = 1 << (int)hint.Channel;
            ref var claims = ref declarations[(int)hint.Kind];
            if (hint.Present is true)
                claims.Present |= bit;
            else if (hint.Present is false)
                claims.Absent |= bit;
        }

        return Array.AsReadOnly(kinds.Select(kind =>
        {
            var claims = declarations[(int)kind];
            int present = System.Numerics.BitOperations.PopCount((uint)claims.Present);
            int absent = System.Numerics.BitOperations.PopCount((uint)claims.Absent);
            var outcome = present > 0 && absent > 0 ? HostingCorroboration.Contradictory
                : present + absent > 1 ? HostingCorroboration.Corroborated
                : present + absent == 1 ? HostingCorroboration.SingleDeclaration
                : HostingCorroboration.Unknown;
            return new HostingDeclarationAssessment(kind, outcome, present, absent);
        }).ToArray());
    }

    /// <summary>
    /// Aggregates declaration outcomes per hint kind. Separate candidates cannot corroborate or
    /// contradict one another. The result retains neither candidate ordering nor channel details.
    /// </summary>
    public static IReadOnlyList<HostingDeclarationCounts>? SummarizeDeclarations(
        IReadOnlyList<IReadOnlyList<DeclaredHostingHint>?> candidates)
    {
        ArgumentNullException.ThrowIfNull(candidates);
        if (candidates.Count > MaxCandidates)
            return null;

        var kinds = Enum.GetValues<ApplicationHostingHintKind>();
        var counts = new int[kinds.Length, Enum.GetValues<HostingCorroboration>().Length];
        foreach (var candidate in candidates)
        {
            if (candidate is null || AssessDeclarations(candidate) is not { } rows)
                return null;
            foreach (var row in rows)
                counts[(int)row.Kind, (int)row.Corroboration]++;
        }

        return Array.AsReadOnly(kinds.Select(kind =>
        {
            int index = (int)kind;
            return new HostingDeclarationCounts(kind, counts[index, (int)HostingCorroboration.Unknown],
                counts[index, (int)HostingCorroboration.SingleDeclaration],
                counts[index, (int)HostingCorroboration.Corroborated],
                counts[index, (int)HostingCorroboration.Contradictory]);
        }).ToArray());
    }

    /// <summary>
    /// Compares only explicit deployment and runtime declarations for one supplied candidate.
    /// Agreement does not establish a deployed or running application. Package and service
    /// hints do not substitute for either declaration channel.
    /// </summary>
    public static IReadOnlyList<DeploymentRuntimeAssessment>? CompareDeploymentRuntime(
        IReadOnlyList<DeclaredHostingHint> hints)
    {
        ArgumentNullException.ThrowIfNull(hints);
        if (hints.Count > MaxHintsPerCandidate ||
            hints.Any(item => !Enum.IsDefined(item.Kind) || !Enum.IsDefined(item.Channel)))
            return null;

        var normalized = Evaluate([Channel(HostingDeclarationChannel.DeploymentMetadata),
            Channel(HostingDeclarationChannel.RuntimeMetadata)]);
        var deployment = normalized.Candidates[0];
        var runtime = normalized.Candidates[1];
        return Array.AsReadOnly(new[]
        {
            Compare(ApplicationHostingHintKind.NativeExecutable, deployment.NativeExecutable, runtime.NativeExecutable),
            Compare(ApplicationHostingHintKind.ManagedRuntime, deployment.ManagedRuntime, runtime.ManagedRuntime),
            Compare(ApplicationHostingHintKind.WebDeploymentMetadata, deployment.WebDeploymentMetadata, runtime.WebDeploymentMetadata),
            Compare(ApplicationHostingHintKind.ServiceRegistration, deployment.ServiceRegistration, runtime.ServiceRegistration)
        });

        ApplicationHostingCandidate Channel(HostingDeclarationChannel channel) => new(hints
            .Where(item => item.Channel == channel).Select(item => new ApplicationHostingHint(item.Kind, item.Present)).ToArray());

        static DeploymentRuntimeAssessment Compare(ApplicationHostingHintKind kind, ApplicationHostingHintState declared,
            ApplicationHostingHintState observed)
        {
            var relation = declared == ApplicationHostingHintState.Conflicting || observed == ApplicationHostingHintState.Conflicting
                ? DeploymentRuntimeEvidence.Ambiguous
                : declared == ApplicationHostingHintState.Unknown || observed == ApplicationHostingHintState.Unknown
                    ? DeploymentRuntimeEvidence.NotComparable
                    : declared == observed ? DeploymentRuntimeEvidence.Agrees : DeploymentRuntimeEvidence.Contradicts;
            return new(kind, declared, observed, relation);
        }
    }

    private static ApplicationHostingHintsResult Invalid() => new(false, []);
}
