using System.Security.Cryptography;

namespace EMI.Application.Analysis;

/// <summary>A caller-owned stream and version observer bound to one previously approved entry.
/// The producer must change the version on replacement or modification, including same-size writes.</summary>
public sealed record ApprovedStreamInput(Guid Scope, Guid Snapshot, Guid Root, Guid Entry,
    Stream Content, Func<SuppliedFileHashStamp> Observe);

/// <summary>Produces scoped evidence for ScopedFileIdentityCollector without resolving paths.
/// The caller retains stream ownership. A successful read consumes the stream from position zero.</summary>
public static class ApprovedStreamHash
{
    public static async ValueTask<SuppliedFileMetadataFact<SuppliedFileHashSample>> ReadAsync(
        ApprovedFileIdentityScope approval, ApprovedStreamInput input, TimeProvider clock, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        var started = clock.GetUtcNow();
        SuppliedFileMetadataFact<SuppliedFileHashSample> Fact(SuppliedFileMetadataCoverage coverage,
            SuppliedFileHashSample? value = null) =>
            new(input.Scope, input.Snapshot, input.Root, input.Entry, clock.GetUtcNow(), coverage, value);
        SuppliedFileMetadataFact<SuppliedFileHashSample> Missing() =>
            Fact(SuppliedFileMetadataCoverage.NotCollected);
        bool Active()
        {
            token.ThrowIfCancellationRequested();
            var now = clock.GetUtcNow();
            return now >= started && now < approval.ExpiresAt;
        }

        if (approval.Scope == Guid.Empty || approval.Snapshot == Guid.Empty || approval.Root == Guid.Empty ||
            approval.FirstEntry == Guid.Empty || approval.SecondEntry == Guid.Empty ||
            approval.FirstEntry == approval.SecondEntry || input.Scope != approval.Scope ||
            input.Snapshot != approval.Snapshot || input.Root != approval.Root ||
            (input.Entry != approval.FirstEntry && input.Entry != approval.SecondEntry) ||
            approval.StartsAt == default || started < approval.StartsAt || started >= approval.ExpiresAt ||
            approval.SuppliedHashByteLimit is not long limit || limit is <= 0 or > SuppliedFileHashAssessment.MaximumSupportedBytes)
            return Missing();

        try
        {
            if (!input.Content.CanRead || !input.Content.CanSeek)
                return Fact(SuppliedFileMetadataCoverage.Unsupported);
            if (input.Content.Position != 0 || !Active()) return Missing();
            var before = input.Observe();
            if (before.Version == Guid.Empty || before.SizeBytes < 0 || before.SizeBytes > limit ||
                before.ObservedAt < approval.StartsAt || before.ObservedAt > clock.GetUtcNow() ||
                before.SizeBytes != input.Content.Length || !Active()) return Missing();

            using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            byte[] buffer = new byte[(int)Math.Min(65536, before.SizeBytes)];
            long remaining = before.SizeBytes;
            try
            {
                while (remaining > 0)
                {
                    if (!Active()) return Missing();
                    int request = (int)Math.Min(buffer.Length, remaining);
                    int n = await input.Content.ReadAsync(buffer.AsMemory(0, request), token).ConfigureAwait(false);
                    if (!Active() || n <= 0 || n > request) return Missing();
                    hash.AppendData(buffer, 0, n);
                    remaining -= n;
                }
                if (!Active()) return Missing();
                long length = input.Content.Length;
                long position = input.Content.Position;
                var after = input.Observe();
                if (!Active() || after.ObservedAt < before.ObservedAt || after.ObservedAt > clock.GetUtcNow() ||
                    after.Version == Guid.Empty || after.SizeBytes < 0) return Missing();
                if (before.Version != after.Version || before.SizeBytes != after.SizeBytes)
                    return Fact(SuppliedFileMetadataCoverage.Observed, new SuppliedFileHashSample(before, after, null));
                if (length != before.SizeBytes || position != length) return Missing();
                byte[] digest = hash.GetHashAndReset();
                try
                {
                    return Fact(SuppliedFileMetadataCoverage.Observed,
                        new SuppliedFileHashSample(before, after, Convert.ToHexString(digest)));
                }
                finally { CryptographicOperations.ZeroMemory(digest); }
            }
            finally { CryptographicOperations.ZeroMemory(buffer); }
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or System.Security.SecurityException)
        {
            return Fact(SuppliedFileMetadataCoverage.AccessDenied);
        }
        catch (NotSupportedException) { return Fact(SuppliedFileMetadataCoverage.Unsupported); }
        catch (Exception ex) when (ex is IOException or ObjectDisposedException) { return Missing(); }
    }
}
