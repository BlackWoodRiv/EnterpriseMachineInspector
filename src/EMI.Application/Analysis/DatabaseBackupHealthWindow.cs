namespace EMI.Application.Analysis;

public enum DatabaseMeasurementCoverage { Unavailable, Cancelled, Partial, Observed }

public sealed record BackupWindowEvidence(
    DatabaseMeasurementCoverage Coverage, int? SuccessfulBackups = null, DateTimeOffset? LatestSuccess = null);

public sealed record HealthWindowEvidence(
    DatabaseMeasurementCoverage Coverage, int? CompletedChecks = null, int? FailedChecks = null);

public sealed record DatabaseBackupHealthWindowResult(
    DateTimeOffset WindowStartUtc, DateTimeOffset WindowEndUtc,
    BackupWindowEvidence Backup, HealthWindowEvidence Health, TimeSpan? LatestObservedBackupAgeAtEnd);

/// <summary>Validates supplied measurement evidence without contacting or certifying a database.</summary>
public static class DatabaseBackupHealthWindow
{
    public const int MaxWindowDays = 366;
    public const int MaxObservations = 10_000_000;

    /// <summary>
    /// Summarizes one bounded, inclusive evidence window. A zero is an observed count, never a
    /// replacement for missing or cancelled coverage. Partial counts describe observations only,
    /// not totals for the window. Age is relative to the window end, not the current time.
    /// </summary>
    public static DatabaseBackupHealthWindowResult Evaluate(
        DateTimeOffset start, DateTimeOffset end, BackupWindowEvidence backup, HealthWindowEvidence health)
    {
        ArgumentNullException.ThrowIfNull(backup);
        ArgumentNullException.ThrowIfNull(health);
        if (start == default || end <= start || end - start > TimeSpan.FromDays(MaxWindowDays))
            throw new ArgumentException("Expected a bounded, nonempty measurement window.", nameof(end));

        if (!Enum.IsDefined(backup.Coverage) ||
            !ValidCount(backup.Coverage, backup.SuccessfulBackups) ||
            (backup.SuccessfulBackups is > 0) != (backup.LatestSuccess is not null) ||
            (backup.LatestSuccess is { } latest && (latest < start || latest > end)))
            throw new ArgumentException("Inconsistent backup evidence for the supplied window.", nameof(backup));

        if (!Enum.IsDefined(health.Coverage) ||
            !ValidCount(health.Coverage, health.CompletedChecks) ||
            !ValidCount(health.Coverage, health.FailedChecks) ||
            (health.CompletedChecks is null) != (health.FailedChecks is null) ||
            health.FailedChecks > health.CompletedChecks)
            throw new ArgumentException("Inconsistent health checks for the supplied window.", nameof(health));

        return new(start.ToUniversalTime(), end.ToUniversalTime(),
            backup with { LatestSuccess = backup.LatestSuccess?.ToUniversalTime() }, health,
            backup.LatestSuccess is { } success ? end - success : null);
    }

    private static bool ValidCount(DatabaseMeasurementCoverage coverage, int? count) => coverage switch
    {
        DatabaseMeasurementCoverage.Cancelled or DatabaseMeasurementCoverage.Unavailable => count is null,
        DatabaseMeasurementCoverage.Partial => count is null or (>= 0 and <= MaxObservations),
        DatabaseMeasurementCoverage.Observed => count is >= 0 and <= MaxObservations,
        _ => false
    };
}
