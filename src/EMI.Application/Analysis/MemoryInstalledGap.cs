using EMI.Domain;

namespace EMI.Application.Analysis;

public enum MemoryInstalledGapStatus
{
    Measured,
    MissingEvidence,
    InvalidEvidence,
    InconsistentEvidence,
    ObservationLimitExceeded,
}

public readonly record struct MemoryInstalledGapResult(MemoryInstalledGapStatus Status, ulong? GapBytes);

public static class MemoryInstalledGap
{
    public const int MaximumObservations = 4096;

    /// <summary>
    /// Compares the module 03 installed and OS-usable RAM measurements supplied from one snapshot.
    /// The difference describes capacity only; it is not usage, available RAM, or a cause attribution.
    /// </summary>
    public static MemoryInstalledGapResult Assess(IReadOnlyList<Observation> observations)
    {
        ArgumentNullException.ThrowIfNull(observations);
        if (observations.Count > MaximumObservations)
            return new(MemoryInstalledGapStatus.ObservationLimitExceeded, null);

        Observation? installed = null, usable = null;
        foreach (Observation observation in observations)
        {
            if (observation.Entity != "memory")
                continue;

            switch (observation.Field)
            {
                case "installedPhysical":
                    if (installed is not null || !HasMetadata(observation, "GetPhysicallyInstalledSystemMemory"))
                        return new(MemoryInstalledGapStatus.InvalidEvidence, null);
                    installed = observation;
                    break;
                case "usablePhysical":
                    if (usable is not null || !HasMetadata(observation, "GlobalMemoryStatusEx"))
                        return new(MemoryInstalledGapStatus.InvalidEvidence, null);
                    usable = observation;
                    break;
            }
        }

        if (installed is not null && usable is not null && installed.ObservedAtUtc != usable.ObservedAtUtc)
            return new(MemoryInstalledGapStatus.InvalidEvidence, null);

        if (installed?.Value is 0UL || usable?.Value is 0UL)
            return new(MemoryInstalledGapStatus.InconsistentEvidence, null);

        if (installed?.Value is not ulong installedBytes || usable?.Value is not ulong usableBytes)
            return new(MemoryInstalledGapStatus.MissingEvidence, null);

        if (usableBytes > installedBytes)
            return new(MemoryInstalledGapStatus.InconsistentEvidence, null);
        return new(MemoryInstalledGapStatus.Measured, installedBytes - usableBytes);
    }

    private static bool HasMetadata(Observation observation, string source) =>
        observation.Source == source && observation.Unit == "bytes" &&
        observation.EvidenceType == "Observed" && observation.ObservedAtUtc != default &&
        (observation.ValueStatus switch
        {
            "Present" => observation.Value is ulong,
            "NotAccessible" or "NotCollected" or "Missing" or "Unresolved" or "Unavailable"
                or "AccessDenied" or "Denied" or "NotApplicable" => observation.Value is null,
            _ => false,
        });
}
