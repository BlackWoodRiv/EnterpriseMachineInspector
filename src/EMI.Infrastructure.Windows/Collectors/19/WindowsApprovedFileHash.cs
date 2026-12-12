using System.Security;
using System.Security.Cryptography;
using EMI.Abstractions;
using EMI.Domain;
using EMI.Infrastructure.Windows.Security;

namespace EMI.Infrastructure.Windows.Collectors;

/// <summary>Exact-file, read-only SHA-256 comparison. No digest or file contents are exported.
/// Two bounded reads and handle metadata checks detect observed changes; they do not prove
/// that a mutable file was unchanged at every instant.</summary>
public static class WindowsApprovedFileHash
{
    public const int MaximumBytes = ExplicitTextSelectionLimits.MaximumFileBytes;
    public const int MaximumSeconds = 30;
    private const string Source = "Approved pinned file SHA-256 double-read comparison";
    internal readonly record struct Stamp(long Length, DateTime Created, DateTime Modified);
    internal sealed record Sample(string Coverage, byte[]? Digest = null);

    public static OperationRequest Request(Guid operation, WindowsExplicitDataText.Selection selected)
    {
        ArgumentNullException.ThrowIfNull(selected);
        if (operation == Guid.Empty || !WindowsExplicitDataText.TrySelect(
            selected.Root + "\\" + selected.Name, [selected.Root], out var verified) || verified != selected)
            throw new ArgumentException("Expected an exact validated file selection.", nameof(selected));
        return new(new(operation, "19", ScopedOperation.FileContent,
            selected.Root + "\\" + selected.Name + "|sha256-double|seconds=30"),
            new(OperationBudgetUnit.Bytes, 2L * (MaximumBytes + 1)));
    }

    public static Collection ReadPair(IScopedOperationAuthorizer authorizer, Guid operation,
        WindowsExplicitDataText.Selection first, WindowsExplicitDataText.Selection second, CancellationToken token) =>
        ReadPairCore(authorizer, operation, first, second, token, ReadNative);

    internal static Collection ReadPairCore(IScopedOperationAuthorizer authorizer, Guid operation,
        WindowsExplicitDataText.Selection first, WindowsExplicitDataText.Selection second, CancellationToken token,
        Func<WindowsExplicitDataText.Selection, CancellationToken, Sample> provider)
    {
        ArgumentNullException.ThrowIfNull(authorizer);
        ArgumentNullException.ThrowIfNull(provider);
        _ = WindowsApprovedFileIdentity.Request(operation, first, second);
        token.ThrowIfCancellationRequested();
        Sample? a = null, b = null;
        try
        {
            a = Read(first);
            token.ThrowIfCancellationRequested();
            b = Read(second);
            token.ThrowIfCancellationRequested();
            bool comparable = Known(a) && Known(b);
            string comparison = comparable
                ? CryptographicOperations.FixedTimeEquals(a.Digest!, b.Digest!)
                    ? "MatchingObservedDigests" : "DifferentObservedDigests"
                : "NotComparable";
            var at = DateTimeOffset.UtcNow;
            return new(RunStatus.Partial, "Exact-file digest comparison; no digest, path or content exported.",
                [Row("filesystem:approvedHash:1", "hashCoverage", Coverage(a), at),
                 Row("filesystem:approvedHash:2", "hashCoverage", Coverage(b), at),
                 Row("filesystem:approvedHash", "hashComparison", comparison, at)]);
        }
        finally
        {
            if (a?.Digest is { } firstDigest) CryptographicOperations.ZeroMemory(firstDigest);
            if (b?.Digest is { } secondDigest) CryptographicOperations.ZeroMemory(secondDigest);
        }

        Sample Read(WindowsExplicitDataText.Selection selected)
        {
            token.ThrowIfCancellationRequested();
            var decision = authorizer.TryCharge(Request(operation, selected)).Decision;
            if (decision != OperationConsentResult.Approved) return new("HashConsent" + decision);
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(token);
            deadline.CancelAfter(TimeSpan.FromSeconds(MaximumSeconds));
            Sample? sample = null;
            bool handedOff = false;
            try
            {
                sample = provider(selected, deadline.Token);
                token.ThrowIfCancellationRequested();
                if (deadline.IsCancellationRequested) return new("TimeLimitExceeded");
                handedOff = true;
                return sample;
            }
            catch (OperationCanceledException) when (!token.IsCancellationRequested && deadline.IsCancellationRequested)
            { return new("TimeLimitExceeded"); }
            catch (UnauthorizedAccessException) { return new("NotAccessible"); }
            catch (SecurityException) { return new("NotAccessible"); }
            catch (FileNotFoundException) { return new("Missing"); }
            catch (DirectoryNotFoundException) { return new("Missing"); }
            catch (NotSupportedException) { return new("NotSupported"); }
            catch (IOException) { return new("UnavailableOrExcluded"); }
            finally
            {
                if (!handedOff && sample?.Digest is { } digest)
                    CryptographicOperations.ZeroMemory(digest);
            }
        }
    }

    private static bool Known(Sample value) => value is { Coverage: "StableDoubleRead", Digest.Length: 32 };
    private static string Coverage(Sample value) => Known(value) ? value.Coverage :
        value.Digest is not null || value.Coverage == "StableDoubleRead" ? "InvalidEvidence" : value.Coverage;

    private static Observation Row(string entity, string field, string value, DateTimeOffset at) =>
        new(entity, field, value, Source, at.ToUniversalTime(),
            EvidenceType: "Inferred", Classification: DataClassification.Restricted);

    private static Sample ReadNative(WindowsExplicitDataText.Selection selected, CancellationToken token)
    {
        if (!OperatingSystem.IsWindows()) return new("NotSupported");
        using var root = WindowsDirectoryBoundary.OpenApprovedDataRoot(selected.Root);
        if (root is null) return new("ScopeRejected");
        token.ThrowIfCancellationRequested();
        using var handle = root.OpenExplicitDataText(selected.Name);
        // ScopedIisConfigLength also refuses multi-link, directory and delete-pending objects.
        Stamp Metadata() => new(WindowsDirectoryBoundary.ScopedIisConfigLength(handle),
            File.GetCreationTimeUtc(handle), File.GetLastWriteTimeUtc(handle));
        using var input = new FileStream(handle, FileAccess.Read, bufferSize: 1);
        return Capture(input, Metadata, token);
    }

    internal static Sample Capture(Stream input, Func<Stamp> metadata, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        var before = metadata();
        if (before.Length < 0) return new("InvalidEvidence");
        if (before.Length > MaximumBytes) return new("OutsideByteBudget");
        byte[] buffer = new byte[8192];
        byte[]? first = null, second = null;
        try
        {
            first = Pass(before.Length);
            if (first is null || metadata() != before) return new("ObservedChange");
            second = Pass(before.Length);
            if (second is null || metadata() != before ||
                !CryptographicOperations.FixedTimeEquals(first, second))
                return new("ObservedChange");
            token.ThrowIfCancellationRequested();
            var result = new Sample("StableDoubleRead", first);
            first = null; // ownership transfers to the comparison; its finally clears the digest.
            return result;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(buffer);
            if (first is not null) CryptographicOperations.ZeroMemory(first);
            if (second is not null) CryptographicOperations.ZeroMemory(second);
        }

        byte[]? Pass(long expected)
        {
            token.ThrowIfCancellationRequested();
            input.Position = 0;
            using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            long count = 0;
            while (count <= expected)
            {
                token.ThrowIfCancellationRequested();
                int requested = (int)Math.Min(buffer.Length, expected + 1 - count);
                int read = input.Read(buffer, 0, requested);
                if (read == 0) break;
                count += read;
                if (count > expected) return null;
                hash.AppendData(buffer, 0, read);
            }
            token.ThrowIfCancellationRequested();
            return count == expected ? hash.GetHashAndReset() : null;
        }
    }
}
