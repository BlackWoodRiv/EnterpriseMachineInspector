namespace EMI.Application.Analysis;

public enum IisAutoStartDeclaration { Unknown, Enabled, Disabled }
public enum IisWorkerSample { NotSampled, RunningObserved, NoWorkerObserved, Unavailable }

public readonly record struct IisPoolWorkerClaim(
    Guid PoolKey, IisAutoStartDeclaration AutoStart, IisWorkerSample Workers);

public readonly record struct IisPoolWorkerCounts(
    int Pools, int AutoStartEnabled, int AutoStartDisabled, int AutoStartUnknown, int AutoStartAmbiguous,
    int RunningWorkerObserved, int NoWorkerObserved, int WorkerNotSampled, int WorkerUnavailable, int WorkerAmbiguous,
    bool InvalidEvidence = false, bool LimitExceeded = false);

/// <summary>Summarizes caller-supplied, opaque pool claims. It does not inspect a live IIS server.</summary>
public static class IisPoolWorkerEvidence
{
    public const int MaximumClaims = 4096;

    /// <summary>
    /// Configuration and worker samples are independent axes. NoWorkerObserved requires an explicit
    /// caller claim; unsampled and unavailable inputs do not establish worker absence. Identical
    /// repetitions are harmless, but conflicting claims in one axis leave only that axis ambiguous.
    /// </summary>
    public static IisPoolWorkerCounts Summarize(IReadOnlyList<IisPoolWorkerClaim> claims)
    {
        ArgumentNullException.ThrowIfNull(claims);
        if (claims.Count > MaximumClaims)
            return default(IisPoolWorkerCounts) with { LimitExceeded = true };
        if (claims.Any(claim => claim.PoolKey == Guid.Empty || !Enum.IsDefined(claim.AutoStart) ||
                               !Enum.IsDefined(claim.Workers)))
            return default(IisPoolWorkerCounts) with { InvalidEvidence = true };

        int pools = 0, enabled = 0, disabled = 0, unknown = 0, configAmbiguous = 0;
        int running = 0, noWorker = 0, unsampled = 0, unavailable = 0, workerAmbiguous = 0;
        foreach (var group in claims.GroupBy(claim => claim.PoolKey))
        {
            pools++;
            var configuration = group.Select(claim => claim.AutoStart).Distinct().Take(2).ToArray();
            if (configuration.Length > 1) configAmbiguous++;
            else if (configuration[0] == IisAutoStartDeclaration.Enabled) enabled++;
            else if (configuration[0] == IisAutoStartDeclaration.Disabled) disabled++;
            else unknown++;

            var workers = group.Select(claim => claim.Workers).Distinct().Take(2).ToArray();
            if (workers.Length > 1) workerAmbiguous++;
            else if (workers[0] == IisWorkerSample.RunningObserved) running++;
            else if (workers[0] == IisWorkerSample.NoWorkerObserved) noWorker++;
            else if (workers[0] == IisWorkerSample.Unavailable) unavailable++;
            else unsampled++;
        }

        return new(pools, enabled, disabled, unknown, configAmbiguous,
            running, noWorker, unsampled, unavailable, workerAmbiguous);
    }
}
