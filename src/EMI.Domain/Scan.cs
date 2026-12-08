namespace EMI.Domain;

public enum RunStatus { Success, Partial, Skipped, NotSupported, AccessDenied, Failed, Cancelled }

public sealed record CollectorDescriptor(string Id, string Name, string Version = "0.1.0");

public sealed record Observation(
    string Entity, string Field, object? Value, string Source, DateTimeOffset ObservedAtUtc,
    string? Unit = null, string ValueStatus = "Present", string EvidenceType = "Observed",
    string Confidence = "High", string Classification = "Internal");

public sealed record Collection(
    RunStatus Status, string Coverage, IReadOnlyList<Observation> Observations, string? ErrorCode = null);

public sealed record CollectorRun(
    Guid RunId, CollectorDescriptor Collector, DateTimeOffset StartedAtUtc, DateTimeOffset CompletedAtUtc,
    double DurationMilliseconds, Collection Result);

public sealed record ScanReport(
    string SchemaVersion, string ToolVersion, Guid ScanId, string MachineId, string Profile,
    DateTimeOffset StartedAtUtc, DateTimeOffset CompletedAtUtc, RunStatus Status,
    IReadOnlyList<CollectorRun> Runs);
