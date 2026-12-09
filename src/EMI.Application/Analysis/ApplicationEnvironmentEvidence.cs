using EMI.Domain;

namespace EMI.Application.Analysis;

public enum ApplicationEnvironmentSource { Machine, Application }
public enum EnvironmentKeyPresence { Unavailable, Present, Absent, AccessDenied }

public sealed record ApplicationEnvironmentApproval(Guid ScopeId, IReadOnlyList<Guid> ApprovedKeyReferences);
public readonly record struct EnvironmentKeyObservation(Guid ScopeId, Guid KeyReference,
    ApplicationEnvironmentSource Source, EnvironmentKeyPresence Presence);

/// <summary>Reports the precedence of supplied key-presence evidence for one approved application.</summary>
public static class ApplicationEnvironmentEvidence
{
    public const int MaximumKeys = ConfigurationPresencePrecedence.MaxEvidence;
    public const int MaximumObservations = 4 * MaximumKeys;
    private static readonly int[] ExpectedPriorities =
        [(int)ApplicationEnvironmentSource.Machine, (int)ApplicationEnvironmentSource.Application];
    private const string Entity = "applicationEnvironment";
    private const string Source = "Supplied authorized environment key presence";

    /// <summary>
    /// Reports counts only. The caller supplies authority and opaque references for an application
    /// overlay and its machine defaults. No key names, values, or process environment are received.
    /// </summary>
    public static Collection CreateReport(ApplicationEnvironmentApproval approval,
        IReadOnlyList<EnvironmentKeyObservation> evidence, DateTimeOffset observedAt)
    {
        ArgumentNullException.ThrowIfNull(approval);
        ArgumentNullException.ThrowIfNull(approval.ApprovedKeyReferences);
        ArgumentNullException.ThrowIfNull(evidence);
        if (approval.ApprovedKeyReferences.Count > MaximumKeys || evidence.Count > MaximumObservations)
            return Reject(RunStatus.Failed, "EnvironmentEvidenceLimitExceeded");
        if (approval.ScopeId == Guid.Empty || approval.ApprovedKeyReferences.Count == 0)
            return Reject(RunStatus.AccessDenied, "EnvironmentScopeNotApproved");

        var approvedKeys = approval.ApprovedKeyReferences.ToHashSet();
        if (approvedKeys.Contains(Guid.Empty) || approvedKeys.Count != approval.ApprovedKeyReferences.Count)
            return Reject(RunStatus.Failed, "InvalidEnvironmentEvidence");

        var byKey = new Dictionary<Guid, HashSet<EnvironmentKeyObservation>>();
        foreach (var row in evidence)
        {
            if (row.ScopeId != approval.ScopeId || !approvedKeys.Contains(row.KeyReference))
                return Reject(RunStatus.AccessDenied, "EnvironmentScopeNotApproved");
            if (!Enum.IsDefined(row.Source) || !Enum.IsDefined(row.Presence))
                return Reject(RunStatus.Failed, "InvalidEnvironmentEvidence");
            if (!byKey.TryGetValue(row.KeyReference, out var rows))
                byKey.Add(row.KeyReference, rows = []);
            rows.Add(row);
        }

        var outcomes = new List<ConfigurationPresenceOutcome>(approvedKeys.Count);
        var coverage = new SourceCoverage[ExpectedPriorities.Length];
        int applicationWins = 0, machineFallback = 0;
        foreach (Guid key in approvedKeys)
        {
            var rows = byKey.GetValueOrDefault(key);
            var input = rows?.Select(row => new ConfigurationPresenceEvidence((int)row.Source,
                row.Presence switch
                {
                    EnvironmentKeyPresence.Present => ConfigurationPresence.Present,
                    EnvironmentKeyPresence.Absent => ConfigurationPresence.Absent,
                    _ => ConfigurationPresence.Unknown
                })).ToArray() ?? [];
            var assessment = ConfigurationPresencePrecedence.AssessExpectedScopes(ExpectedPriorities, input);
            outcomes.Add(assessment.Resolution.Outcome);
            if (assessment.Resolution is { Outcome: ConfigurationPresenceOutcome.Present, DecisivePriority: int priority })
            {
                if (priority == (int)ApplicationEnvironmentSource.Application)
                    applicationWins++;
                else
                    machineFallback++;
            }

            foreach (var source in assessment.Scopes)
            {
                bool denied = rows?.Any(row => (int)row.Source == source.Priority &&
                    row.Presence == EnvironmentKeyPresence.AccessDenied) == true;
                coverage[source.Priority] = coverage[source.Priority].Add(source, denied);
            }
        }

        var totals = ConfigurationPresencePrecedence.SummarizeOutcomes(outcomes);
        var observations = new List<Observation>();
        Add(Entity, ("applicationScopeWins", applicationWins), ("machineFallback", machineFallback),
            ("absentAtBothSources", totals.Absent), ("unknown", totals.Unknown), ("ambiguous", totals.Ambiguous));
        AddCoverage(Entity + ".application", coverage[(int)ApplicationEnvironmentSource.Application]);
        AddCoverage(Entity + ".machine", coverage[(int)ApplicationEnvironmentSource.Machine]);
        var status = coverage.Any(source => source.Unavailable + source.Denied + source.Conflicting > 0)
            ? RunStatus.Partial : RunStatus.Success;
        return new(status, "Application overlay and machine default key-presence counts.", observations.AsReadOnly());

        void Add(string entity, params (string Field, int Count)[] counts)
        {
            foreach (var (field, count) in counts)
                observations.Add(new(entity, field, count, Source, observedAt, "count", EvidenceType: "Inferred"));
        }

        void AddCoverage(string entity, SourceCoverage item) =>
            Add(entity, ("present", item.Present), ("absent", item.Absent), ("unavailable", item.Unavailable),
                ("accessDenied", item.Denied), ("conflicting", item.Conflicting));
    }

    private static Collection Reject(RunStatus status, string code) =>
        new(status, "Application environment evidence could not be assessed.", [], ErrorCode: code);

    private readonly record struct SourceCoverage(int Present, int Absent, int Unavailable, int Denied, int Conflicting)
    {
        internal SourceCoverage Add(ConfigurationScopeCoverage source, bool denied) => source switch
        {
            { HasContradiction: true } => this with { Conflicting = Conflicting + 1 },
            { HasUnknown: true } when denied => this with { Denied = Denied + 1 },
            { HasUnknown: true } => this with { Unavailable = Unavailable + 1 },
            { ObservedPresent: true } => this with { Present = Present + 1 },
            _ => this with { Absent = Absent + 1 }
        };
    }
}
