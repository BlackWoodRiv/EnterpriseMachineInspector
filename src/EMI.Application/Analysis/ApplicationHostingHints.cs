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

    private static ApplicationHostingHintsResult Invalid() => new(false, []);
}
