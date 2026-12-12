using EMI.Domain;

namespace EMI.Application.Analysis;

/// <summary>Keeps independent, pre-normalized declaration evidence alongside local engine observations.
/// There is deliberately no join between caller-supplied members and observed workloads.</summary>
public static class ContainerDeclaredConfigurationReport
{
    private const string Entity = "container.suppliedConfiguration";
    private const string Source = "Caller-supplied configuration snapshot, not matched to observed Docker containers";

    public static Collection Combine(Collection observed, Collection declared, DateTimeOffset at)
    {
        var rows = new List<Observation>(observed.Observations);
        rows.Add(new(Entity, "runtimeAssociation", "NotAttempted", Source, at.ToUniversalTime(),
            EvidenceType: "NotChecked", Classification: DataClassification.Restricted));
        rows.Add(new(Entity, "declarationSnapshotStatus", declared.Status.ToString(), Source, at.ToUniversalTime(),
            EvidenceType: "Inferred", Classification: DataClassification.Restricted));
        foreach (var row in declared.Observations)
        {
            if (row.Entity != "container.approved" || !IsConfigurationField(row.Field) ||
                !IsCategorical(row.Field, row.Value))
                continue;
            rows.Add(row with { Entity = Entity, Source = Source, Classification = DataClassification.Restricted });
        }
        return observed with
        {
            Status = observed.Status == RunStatus.Success ? RunStatus.Partial : observed.Status,
            Observations = rows.AsReadOnly(),
            Coverage = observed.Coverage + " Supplied limits and logging declarations are shown separately and are not matched to observed workloads."
        };
    }

    private static bool IsConfigurationField(string field) => field is
        "containerMetadataCoverage" or "observedMetadataCount" or "cpuLimitEvidenceCount" or "memoryLimitEvidenceCount" or
        "approvedDefaultLoggingCoverage" or "approvedDefaultLoggingCategory" or "perContainerLoggingCoverage" or
        "approvedLoggingMemberCount" or "observedLoggingMemberCount" or "loggingMemberDeniedCount" or
        "loggingMemberUnsupportedCount" or "loggingMemberUncollectedCount" or "loggingMemberAmbiguousCount" or
        "loggingMemberDeclaredOverrideCount" or "loggingMemberCorroboratedInheritanceCount" or
        "loggingMemberUnresolvedDeclarationCount" or "loggingMemberContradictoryDeclarationCount" or "loggingDeclarationCoverage";

    private static bool IsCategorical(string field, object? value)
    {
        if (field.EndsWith("Count", StringComparison.Ordinal)) return value is int count && count >= 0;
        if (field == "approvedDefaultLoggingCategory") return value is "File" or "System" or "Disabled" or "Other";
        return value is "Observed" or "ObservedEmpty" or "NotCollected" or "AccessDenied" or "Unsupported" or
            "InvalidEvidence" or "CompleteSourceSample" or "PartialEvidence" or "OutsideSourceBudget" or "ScopeMismatch" or "OutsideCaptureWindow";
    }
}
