using EMI.Domain;

namespace EMI.Application.Analysis;

public sealed record ApprovedApplicationProducerReferences(Guid Scope, Guid Application, Guid Evidence,
    Guid? HostKey, Guid? ProcessKey, Guid? ConfigurationKey, Collection ApplicationMetadata);

public sealed record ApprovedApplicationProducerEvidence(Guid Scope, ApplicationEvidenceRole Role, Guid Key,
    Guid Target, Guid Evidence, Collection NormalizedOutput, Guid? ConfigurationReference = null);

/// <summary>Adapts exact scoped producer observations to opaque correlation inputs, without reading live sources.</summary>
public static class ApprovedApplicationProducerLink
{
    private static readonly TimeSpan MaximumWindow = TimeSpan.FromDays(1);
    private const int MaximumObservationsPerProducer = 1024;

    public static Collection Project(Guid approvedScope, ApprovedApplicationProducerReferences application,
        IReadOnlyList<ApprovedApplicationProducerEvidence> supplied, DateTimeOffset windowStart, DateTimeOffset windowEnd)
    {
        ArgumentNullException.ThrowIfNull(application);
        ArgumentNullException.ThrowIfNull(supplied);
        const string guidance = "Normalized reference links only; not live discovery, site health, or process control.";
        if (approvedScope == Guid.Empty || application.Scope != approvedScope || application.Application == Guid.Empty ||
            application.Evidence == Guid.Empty || application.HostKey == Guid.Empty || application.ProcessKey == Guid.Empty ||
            application.ConfigurationKey == Guid.Empty || windowStart == default || windowEnd < windowStart ||
            windowEnd - windowStart > MaximumWindow)
            return new(RunStatus.Skipped, guidance, [], "ApplicationProducerScopeNotApproved");
        if (supplied.Count > ApplicationEvidenceCorrelation.MaxCandidates)
            return new(RunStatus.Partial, guidance, [], "ApplicationProducerLimitExceeded");

        var anchor = Read(application.ApplicationMetadata, "application.staticMetadata", "approvedApplicationIdentity",
            "Approved static application declarations", "Configured", DataClassification.Restricted, windowStart, windowEnd);
        if (anchor?.Value is not string { Length: > 0 and <= 64 })
            return new(RunStatus.Partial, guidance, [], "ApplicationIdentityNotObserved");

        var candidates = new List<ApplicationEvidenceCandidate>();
        foreach (var wrapped in supplied)
        {
            if (wrapped is null || wrapped.Scope != approvedScope || wrapped.Key == Guid.Empty ||
                wrapped.Target == Guid.Empty || wrapped.Target == application.Application ||
                wrapped.Evidence == Guid.Empty || wrapped.Evidence == application.Evidence)
                continue;
            bool matched = wrapped.Role switch
            {
                ApplicationEvidenceRole.Host when wrapped.Key == application.HostKey =>
                    Read(wrapped.NormalizedOutput, "iis.pool.configuration", "autoStartConfigured",
                        "Supplied IIS pool declaration", "Configured", DataClassification.Internal, windowStart, windowEnd)?.Value is bool,
                ApplicationEvidenceRole.Process when wrapped.Key == application.ProcessKey =>
                    Read(wrapped.NormalizedOutput, "processCounterWindow", "comparableWindow",
                        "Supplied monotonic process samples", "Inferred", DataClassification.Internal, windowStart, windowEnd)?.Value is true,
                ApplicationEvidenceRole.Configuration when wrapped.Key == application.ConfigurationKey &&
                    wrapped.ConfigurationReference is Guid setting && setting != Guid.Empty =>
                    Read(wrapped.NormalizedOutput, $"configuration.setting.{setting:N}", "presenceOutcome",
                        "Scoped configuration parser (presence only)", "Inferred", DataClassification.Restricted, windowStart, windowEnd)?.Value is "Present",
                _ => false
            };
            if (matched)
                candidates.Add(new(wrapped.Role, Id(wrapped.Key), Id(wrapped.Target), Id(wrapped.Evidence)));
        }

        var references = new ApplicationEvidenceReferences(Id(application.Application), Id(application.Evidence),
            application.HostKey?.ToString("N"), application.ProcessKey?.ToString("N"), application.ConfigurationKey?.ToString("N"));
        var result = ApplicationEvidenceCorrelation.Project([references], candidates, windowEnd);
        return result with { Coverage = guidance };
    }

    private static string Id(Guid id) => id.ToString("N");

    private static Observation? Read(Collection? output, string entity, string field, string source,
        string evidenceType, string classification, DateTimeOffset start, DateTimeOffset end)
    {
        if (output is not { Status: RunStatus.Success or RunStatus.Partial, ErrorCode: null } ||
            output.Observations.Count > MaximumObservationsPerProducer)
            return null;
        var rows = output.Observations.Where(row => row.Entity == entity && row.Field == field).Take(2).ToArray();
        if (rows.Length != 1)
            return null;
        var evidence = rows[0];
        return evidence is { ValueStatus: "Present", Unit: null } && evidence.Source == source &&
            evidence.EvidenceType == evidenceType && evidence.Classification == classification &&
            evidence.ObservedAtUtc >= start && evidence.ObservedAtUtc <= end ? evidence : null;
    }
}
