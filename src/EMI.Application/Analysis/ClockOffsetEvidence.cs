using EMI.Domain;

namespace EMI.Application.Analysis;

public enum ClockOffsetUnit { Milliseconds, Seconds, Ticks }
public enum ClockOffsetCoverage { NotCollected, Unavailable, AccessDenied, Cancelled, Observed }

public sealed record ClockOffsetSample(
    DateTimeOffset ObservedAt, decimal LocalMinusReference, ClockOffsetUnit OffsetUnit,
    decimal? Uncertainty = null, ClockOffsetUnit? UncertaintyUnit = null);

public sealed record ClockOffsetSummary(
    ClockOffsetCoverage Coverage, DateTimeOffset AssessedAtUtc, DateTimeOffset? ObservedAtUtc = null,
    decimal? LocalMinusReferenceMilliseconds = null, decimal? UncertaintyMilliseconds = null,
    TimeSpan? EvidenceAge = null);

/// <summary>Normalizes an already-observed clock measurement, not a local time-zone offset.</summary>
public static class ClockOffsetEvidence
{
    public const decimal MaxInputMagnitudeSeconds = 86400m;

    /// <summary>No query or clock adjustment is performed. Unknown uncertainty stays absent.</summary>
    public static ClockOffsetSummary Normalize(ClockOffsetCoverage coverage, DateTimeOffset assessedAt,
        ClockOffsetSample? sample = null)
    {
        if (!Enum.IsDefined(coverage) || assessedAt == default ||
            (coverage == ClockOffsetCoverage.Observed) != (sample is not null))
            throw new ArgumentException("Measurement coverage, timestamp and payload must agree.", nameof(coverage));
        if (sample is null)
            return new(coverage, assessedAt.ToUniversalTime());

        if (sample.ObservedAt == default || sample.ObservedAt > assessedAt ||
            (sample.Uncertainty is null) != (sample.UncertaintyUnit is null) || sample.Uncertainty < 0 ||
            !Enum.IsDefined(sample.OffsetUnit) ||
            (sample.UncertaintyUnit is { } unit && !Enum.IsDefined(unit)))
            throw new ArgumentException("The supplied clock measurement has invalid timing or units.", nameof(sample));

        decimal offset = ToMilliseconds(sample.LocalMinusReference, sample.OffsetUnit);
        decimal? uncertainty = sample.Uncertainty is { } value && sample.UncertaintyUnit is { } uncertaintyUnit
            ? ToMilliseconds(value, uncertaintyUnit)
            : null;
        return new(coverage, assessedAt.ToUniversalTime(), sample.ObservedAt.ToUniversalTime(),
            offset, uncertainty, assessedAt - sample.ObservedAt);
    }

    /// <summary>Projects existing evidence and its freshness without discovering reference peers or changing the clock.</summary>
    public static Collection Project(ClockOffsetCoverage coverage, DateTimeOffset assessedAt,
        TimeSpan maximumAge, ClockOffsetSample? sample = null)
    {
        if (maximumAge < TimeSpan.Zero)
            throw new ArgumentOutOfRangeException(nameof(maximumAge));

        const string entity = "clock.referenceOffset";
        const string source = "Supplied clock measurement (local minus reference)";
        var at = assessedAt.ToUniversalTime();
        ClockOffsetSummary? summary;
        try
        {
            summary = Normalize(coverage, assessedAt, sample);
        }
        catch (ArgumentException) when (assessedAt != default)
        {
            summary = null;
        }

        string outcome = summary is null ? "Invalid" :
            summary.EvidenceAge > maximumAge ? "Stale" : summary.Coverage.ToString();
        string status = outcome switch
        {
            "Observed" => "Present",
            "Stale" => "Stale",
            "NotCollected" => "NotCollected",
            "AccessDenied" => "NotAccessible",
            "Cancelled" => "Cancelled",
            _ => "Unresolved"
        };
        DateTimeOffset evidenceAt = summary?.ObservedAtUtc ?? at;
        Observation Field(string field, object? value, string? unit, string fieldStatus) =>
            new(entity, field, value, source, evidenceAt, unit, fieldStatus, EvidenceType: "Inferred",
                Classification: DataClassification.Restricted);

        return new(outcome == "Observed" ? RunStatus.Success : RunStatus.Partial,
            "Existing clock measurements only. This is not a time-zone offset or a synchronization action.",
            [
                Field("measurementCoverage", outcome, null, "Present"),
                Field("localMinusReference", summary?.LocalMinusReferenceMilliseconds, "milliseconds", status),
                Field("measurementUncertainty", summary?.UncertaintyMilliseconds, "milliseconds",
                    status == "Present" && summary?.UncertaintyMilliseconds is null ? "NotCollected" : status),
                Field("measurementObservedAtUtc", summary?.ObservedAtUtc, null, status),
                Field("measurementAge", summary?.EvidenceAge is TimeSpan age ? (decimal)age.Ticks / TimeSpan.TicksPerSecond : null,
                    "seconds", status)
            ]);
    }

    private static decimal ToMilliseconds(decimal value, ClockOffsetUnit unit)
    {
        decimal unitLimit = unit switch
        {
            ClockOffsetUnit.Seconds => MaxInputMagnitudeSeconds,
            ClockOffsetUnit.Milliseconds => MaxInputMagnitudeSeconds * 1000m,
            _ => MaxInputMagnitudeSeconds * TimeSpan.TicksPerSecond
        };
        if (Math.Abs(value) > unitLimit)
            throw new ArgumentOutOfRangeException(nameof(value), "Measurement exceeds the bounded offset contract.");
        return unit switch
        {
            ClockOffsetUnit.Seconds => value * 1000m,
            ClockOffsetUnit.Milliseconds => value,
            _ => value / TimeSpan.TicksPerMillisecond
        };
    }
}
