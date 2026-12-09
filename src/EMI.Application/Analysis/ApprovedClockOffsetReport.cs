using EMI.Domain;

namespace EMI.Application.Analysis;

public sealed record ApprovedClockOffsetScope(Guid Scope, Guid Reference, TimeSpan MaximumAge);
public sealed record SuppliedClockOffsetEvidence(Guid Scope, Guid Reference, ClockOffsetCoverage Coverage, ClockOffsetSample? Sample);

/// <summary>Reports previously observed reference-clock offset for one explicit scope without querying clocks or peers.</summary>
public static class ApprovedClockOffsetReport
{
    private const string CoverageText = "Previously recorded local-minus-reference clock evidence, not a time-zone offset. No synchronization or clock change was performed.";

    public static Collection Project(ApprovedClockOffsetScope approval, SuppliedClockOffsetEvidence? evidence,
        DateTimeOffset assessedAt)
    {
        ArgumentNullException.ThrowIfNull(approval);
        if (approval.Scope == Guid.Empty || approval.Reference == Guid.Empty || assessedAt == default ||
            approval.MaximumAge < TimeSpan.Zero || approval.MaximumAge > TimeSpan.FromDays(7) ||
            (evidence is not null && (evidence.Scope != approval.Scope || evidence.Reference != approval.Reference)))
            return new(RunStatus.Partial, CoverageText, [], "ClockOffsetScopeOrLimit");

        var projected = ClockOffsetEvidence.Project(evidence?.Coverage ?? ClockOffsetCoverage.NotCollected,
            assessedAt, approval.MaximumAge, evidence?.Sample);
        const string entity = "clock.referenceOffset";
        var extra = new Observation(entity, "offsetBasis", "RecordedLocalMinusReference", "Approved supplied clock evidence",
            assessedAt.ToUniversalTime(), EvidenceType: "Inferred", Classification: DataClassification.Restricted);
        return projected with { Coverage = CoverageText, Observations = [.. projected.Observations, extra] };
    }
}
