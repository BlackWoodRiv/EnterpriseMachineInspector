namespace EMI.Application.Analysis;

/// <summary>Opaque state submitted by an approved evidence producer, not resolved by EMI.</summary>
public readonly record struct SuppliedFileHashStamp(Guid Version, long SizeBytes, DateTimeOffset ObservedAt);

/// <summary>Supplied assessment only. The digest is never copied into report observations.</summary>
public readonly record struct SuppliedFileHashSample(SuppliedFileHashStamp Before, SuppliedFileHashStamp After,
    string? Sha256);

internal static class SuppliedFileHashAssessment
{
    internal const long MaximumSupportedBytes = 16 * 1024 * 1024;

    internal static string Coverage(SuppliedFileMetadataFact<SuppliedFileHashSample>? fact, Guid entry,
        ApprovedFileIdentityScope scope, DateTimeOffset now, long limit)
    {
        if (fact is null)
            return "NotCollected";
        if (fact.Scope != scope.Scope || fact.Snapshot != scope.Snapshot || fact.Root != scope.Root ||
            fact.Entry != entry)
            return "ScopeMismatch";
        if (fact.CapturedAt < scope.StartsAt || fact.CapturedAt > now)
            return "OutsideCaptureWindow";
        if (fact.Coverage != SuppliedFileMetadataCoverage.Observed || fact.Value is not { } sample)
            return fact switch
            {
                { Coverage: SuppliedFileMetadataCoverage.AccessDenied, Value: null } => "NotAccessible",
                { Coverage: SuppliedFileMetadataCoverage.Unsupported, Value: null } => "NotSupported",
                { Coverage: SuppliedFileMetadataCoverage.NotCollected, Value: null } => "NotCollected",
                _ => "InvalidEvidence"
            };

        var (before, after, digest) = sample;
        if (before.Version == Guid.Empty || after.Version == Guid.Empty || before.SizeBytes < 0 ||
            after.SizeBytes < 0 || before.ObservedAt < scope.StartsAt || before.ObservedAt > after.ObservedAt ||
            after.ObservedAt > fact.CapturedAt)
            return "InvalidEvidence";
        if (before.Version != after.Version || before.SizeBytes != after.SizeBytes)
            return "ObservedChange";
        if (before.SizeBytes > limit)
            return "OutsideByteBudget";
        return digest is { Length: 64 } && digest.All(Uri.IsHexDigit) ? "StableSuppliedDigest" : "InvalidEvidence";
    }
}
