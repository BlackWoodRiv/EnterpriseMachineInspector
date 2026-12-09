using EMI.Domain;

namespace EMI.Application.Analysis;

public enum StartupTargetFamily { Application, Service, ScheduledTask }

public sealed record ApprovedStartupReference(Guid Scope, Guid Entry, Guid Evidence, string EntryEntity,
    Guid? ApplicationKey, Guid? ServiceKey, Guid? TaskKey, Collection StartupEvidence);

public sealed record StartupProducerReference(Guid Scope, StartupTargetFamily Family, Guid Key,
    Guid Target, Guid Evidence, string Entity, Collection NormalizedOutput);

/// <summary>Correlates supplied approved startup records to normalized producer identities, not execution evidence.</summary>
public static class ApprovedStartupProducerLink
{
    private const int MaximumCandidates = 512;
    private const int MaximumObservations = 8192;
    private static readonly TimeSpan MaximumWindow = TimeSpan.FromDays(1);

    public static Collection Project(Guid approvedScope, ApprovedStartupReference startup,
        IReadOnlyList<StartupProducerReference> candidates, DateTimeOffset start, DateTimeOffset end)
    {
        ArgumentNullException.ThrowIfNull(startup);
        ArgumentNullException.ThrowIfNull(candidates);
        const string guidance = "Approved startup-declaration links only. Registration and related records are not execution.";
        if (approvedScope == Guid.Empty || startup.Scope != approvedScope || startup.Entry == Guid.Empty ||
            startup.Evidence == Guid.Empty || start == default || end < start || end - start > MaximumWindow)
            return new(RunStatus.Skipped, guidance, [], "StartupLinkScopeNotApproved");
        if (candidates.Count > MaximumCandidates)
            return new(RunStatus.Partial, guidance, [], "StartupLinkLimitExceeded");
        var entry = Read(startup.StartupEvidence, startup.EntryEntity, "registrationName", start, end);
        if (entry?.Value is not string { Length: > 0 } name || entry.EvidenceType != "Configured" ||
            entry.Classification != DataClassification.Restricted ||
            !KnownRegistrationSource(entry.Source) ||
            startup.EntryEntity != entry.Source + "#" + name)
            return new(RunStatus.Partial, guidance, [], "StartupEntryNotObserved");

        var at = end.ToUniversalTime();
        const string source = "Scoped startup and normalized producer evidence";
        var rows = new List<Observation>();
        bool complete = true;
        foreach (var family in Enum.GetValues<StartupTargetFamily>())
        {
            Guid? key = family switch
            {
                StartupTargetFamily.Application => startup.ApplicationKey,
                StartupTargetFamily.Service => startup.ServiceKey,
                _ => startup.TaskKey
            };
            var accepted = candidates.Where(candidate => candidate is not null && candidate.Scope == approvedScope &&
                key is Guid concrete && concrete != Guid.Empty && candidate.Key == concrete && candidate.Family == family &&
                candidate.Target != Guid.Empty && candidate.Target != startup.Entry && candidate.Evidence != Guid.Empty &&
                candidate.Evidence != startup.Evidence && Admitted(candidate, start, end)).ToArray();
            var targets = accepted.Select(candidate => candidate.Target).Distinct().Take(2).ToArray();
            string entity = $"startup.link/{startup.Entry:N}/{family}";
            string state = key is null ? "MissingReference" : targets.Length switch
            {
                0 => "Unresolved", 1 => "MatchedDeclaration", _ => "Ambiguous"
            };
            Guid[] evidence = targets.Length == 1
                ? accepted.Select(candidate => candidate.Evidence).Distinct().Order().ToArray() : [];
            bool capped = evidence.Length > EvidenceRelationshipSet.MaxEvidenceIds;
            complete &= state == "MatchedDeclaration" && !capped;
            Add("targetFamily", family.ToString());
            Add("relationshipState", state);
            Add("startupEvidenceId", startup.Evidence.ToString("N"));
            Add("targetReference", targets.Length == 1 ? targets[0].ToString("N") : null);
            Add("sourceReferenceCount", targets.Length == 1 ? evidence.Length : null, capped ? "Truncated" : null);
            for (int i = 0; i < Math.Min(evidence.Length, EvidenceRelationshipSet.MaxEvidenceIds); i++)
                Add("sourceEvidence." + (i + 1).ToString("D2", System.Globalization.CultureInfo.InvariantCulture), evidence[i].ToString("N"));

            void Add(string field, object? value, string? status = null) =>
                rows.Add(new(entity, field, value, source, at, ValueStatus: status ?? (value is null ? "Unresolved" : "Present"),
                    EvidenceType: "Inferred", Confidence: "Low", Classification: DataClassification.Restricted));
        }
        return new(complete ? RunStatus.Success : RunStatus.Partial, guidance, rows.AsReadOnly());
    }

    private static bool KnownRegistrationSource(string source)
    {
        const string prefix = @"Registry:";
        const string location = @"\SOFTWARE\Microsoft\Windows\CurrentVersion\";
        foreach (var hive in new[] { "HKCU", "HKLM (32-bit view)", "HKLM (64-bit view)" })
            if (source == prefix + hive + location + "Run" || source == prefix + hive + location + "RunOnce")
                return true;
        return false;
    }

    private static bool Admitted(StartupProducerReference candidate, DateTimeOffset start, DateTimeOffset end)
    {
        var field = candidate.Family switch
        {
            StartupTargetFamily.Application => "approvedApplicationIdentity",
            StartupTargetFamily.Service => "stateCode",
            _ => "enabled"
        };
        var evidence = Read(candidate.NormalizedOutput, candidate.Entity, field, start, end);
        return (candidate.Family, evidence) switch
        {
            (StartupTargetFamily.Application, { Entity: "application.staticMetadata", Value: string { Length: > 0 },
                Source: "Approved static application declarations", EvidenceType: "Configured",
                Classification: DataClassification.Restricted }) => true,
            (StartupTargetFamily.Service, { Value: uint state, Source: "Service Control Manager:EnumServicesStatusExW",
                EvidenceType: "Observed", Classification: DataClassification.Internal }) when state is >= 1 and <= 7 => true,
            (StartupTargetFamily.ScheduledTask, { Value: bool, EvidenceType: "Observed",
                Classification: DataClassification.Restricted }) when evidence.Source.StartsWith(
                    "TaskScheduler:LocalMachine/", StringComparison.Ordinal) &&
                candidate.Entity.StartsWith("task:", StringComparison.Ordinal) => true,
            _ => false
        };
    }

    private static Observation? Read(Collection? output, string entity, string field, DateTimeOffset start, DateTimeOffset end)
    {
        if (output is not { Status: RunStatus.Success or RunStatus.Partial, ErrorCode: null } ||
            string.IsNullOrWhiteSpace(entity) || entity.Length > 512 || output.Observations.Count > MaximumObservations)
            return null;
        var rows = output.Observations.Where(row => row.Entity == entity && row.Field == field).Take(2).ToArray();
        return rows.Length == 1 && rows[0] is { ValueStatus: "Present", Unit: null } row &&
            row.ObservedAtUtc >= start && row.ObservedAtUtc <= end ? row : null;
    }
}
