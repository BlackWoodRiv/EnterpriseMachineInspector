using System.Formats.Asn1;
using System.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using EMI.Abstractions;
using EMI.Domain;

namespace EMI.Infrastructure.Windows.Collectors;

public sealed class WindowsCertificateCollector : ICollector
{
    internal const int MaximumCertificatesPerStore = 1024;
    private static readonly string[] DefaultStores = ["My", "CertificateAuthority", "Root"];
    private static readonly string[] AllowedStores = [.. DefaultStores, "WebHosting", "TrustedPeople"];
    private readonly string[] stores;
    private readonly DateTimeOffset? startsAt;
    private readonly DateTimeOffset? expiresAt;

    private readonly Func<bool> isSupported;
    private readonly Func<string, CancellationToken, StoreSnapshot> readStore;
    private readonly TimeProvider clock;

    public WindowsCertificateCollector() : this(OperatingSystem.IsWindows, ReadStore, TimeProvider.System,
        DefaultStores, null, null)
    {
    }

    /// <summary>Creates a read-only collector for the exact explicitly approved LocalMachine store set.
    /// The caller must establish the approval through its trusted workflow before invoking this factory.</summary>
    public static WindowsCertificateCollector ForApprovedStores(IReadOnlyCollection<string> approvedStores,
        DateTimeOffset approvedAt, DateTimeOffset expiresAt) =>
        new(OperatingSystem.IsWindows, ReadStore, TimeProvider.System, approvedStores, approvedAt, expiresAt);

    internal WindowsCertificateCollector(Func<bool> isSupported,
        Func<StoreName, CancellationToken, StoreSnapshot> readStore, TimeProvider clock)
        : this(isSupported, (name, token) => readStore(Enum.Parse<StoreName>(name), token),
            clock, DefaultStores, null, null)
    {
    }

    internal WindowsCertificateCollector(Func<bool> isSupported,
        Func<string, CancellationToken, StoreSnapshot> readStore, TimeProvider clock,
        IReadOnlyCollection<string> approvedStores, DateTimeOffset? approvedAt, DateTimeOffset? expiry)
    {
        ArgumentNullException.ThrowIfNull(approvedStores);
        if (approvedStores.Count is < 1 or > 5)
            throw new ArgumentException("Expected one to five approved machine stores.", nameof(approvedStores));
        var selection = approvedStores.Take(6).ToArray();
        if (selection.Length != approvedStores.Count ||
            selection.Any(name => !AllowedStores.Contains(name, StringComparer.Ordinal)) ||
            selection.Distinct(StringComparer.Ordinal).Count() != selection.Length)
            throw new ArgumentException("Expected distinct allowlisted machine stores.", nameof(approvedStores));
        if (approvedAt.HasValue != expiry.HasValue ||
            (approvedAt.HasValue && (approvedAt == default(DateTimeOffset) || expiry <= approvedAt)))
            throw new ArgumentException("Expected a valid approval window.");
        if (!approvedAt.HasValue && !selection.SequenceEqual(DefaultStores))
            throw new ArgumentException("Additional stores require an explicit approval window.");
        this.isSupported = isSupported;
        this.readStore = readStore;
        this.clock = clock;
        stores = selection;
        startsAt = approvedAt;
        expiresAt = expiry;
    }

    private bool WithinApproval(DateTimeOffset at) => !startsAt.HasValue ||
        (at >= startsAt.Value && at < expiresAt!.Value);

    private static Collection ExpiredApproval() => new(RunStatus.Skipped,
        "An active approval is required for the selected machine certificate stores.",
        [], "CertificateStoreScopeNotApproved");

    public CollectorDescriptor Descriptor { get; } = new("17", "Certificates and PKI");

    public Task<Collection> CollectAsync(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (!isSupported())
            return Task.FromResult(new Collection(RunStatus.NotSupported, "Live collection requires Windows.", []));

        if (!WithinApproval(clock.GetUtcNow()))
            return Task.FromResult(ExpiredApproval());
        var observations = new List<Observation>();
        bool truncated = false;
        bool associationEvidenceIncomplete = false;
        int readableStores = 0;
        var certificateStores = new Dictionary<string, HashSet<string>>(StringComparer.OrdinalIgnoreCase);
        foreach (var name in stores)
        {
            cancellationToken.ThrowIfCancellationRequested();
            string source = $"X509Store:LocalMachine/{name}";
            var observedAt = clock.GetUtcNow();
            if (!WithinApproval(observedAt))
                return Task.FromResult(ExpiredApproval());
            const string offlineScope = "EMI offline public-certificate inventory policy";
            observations.Add(new Observation(source, "chainTrustEvaluation", null, offlineScope, observedAt,
                ValueStatus: "NotCollected", EvidenceType: "Configured"));
            observations.Add(new Observation(source, "revocationEvaluation", null, offlineScope, observedAt,
                ValueStatus: "NotCollected", EvidenceType: "Configured"));
            StoreSnapshot snapshot;
            try
            {
                snapshot = readStore(name, cancellationToken);
            }
            catch (Exception ex) when (ex is CryptographicException or UnauthorizedAccessException or SecurityException)
            {
                observations.Add(new Observation(source, "storeReadable", null, source, observedAt,
                    ValueStatus: "NotAccessible"));
                continue;
            }

            cancellationToken.ThrowIfCancellationRequested();
            if (!WithinApproval(clock.GetUtcNow()))
                return Task.FromResult(ExpiredApproval());
            readableStores++;
            var entries = snapshot.Entries.Take(MaximumCertificatesPerStore).ToArray();
            bool limited = snapshot.Truncated || snapshot.Entries.Count > entries.Length;
            truncated |= limited;
            associationEvidenceIncomplete |= limited || snapshot.UnreadableEntries > 0;
            observations.Add(new Observation(source, "storeReadable", true, source, observedAt));
            observations.Add(new Observation(source, "readableCertificateCount", entries.Length, source, observedAt, "count"));
            observations.Add(new Observation(source, "entryLimitReached", limited, source, observedAt));
            if (snapshot.UnreadableEntries > 0)
                observations.Add(new Observation(source, "unreadableCertificateCount", snapshot.UnreadableEntries,
                    source, observedAt, "count"));

            int expired = 0, notYetValid = 0, inconsistent = 0, withinSeven = 0, withinThirty = 0, beyondThirty = 0;
            int durationAtMostNinety = 0, durationThroughYear = 0, durationAboveYear = 0;
            var extensionCounts = new Dictionary<(string Extension, string Coverage), int>();
            int[] versionCounts = new int[4];
            foreach (var entry in entries)
            {
                cancellationToken.ThrowIfCancellationRequested();
                if (entry.Fingerprint is { Length: 64 } fingerprint && fingerprint.All(char.IsAsciiHexDigit))
                {
                    if (!certificateStores.TryGetValue(fingerprint, out var associatedStores))
                        certificateStores.Add(fingerprint, associatedStores = []);
                    associatedStores.Add(name);
                }
                else
                    associationEvidenceIncomplete = true;
                string entity = $"{source}/{entry.Fingerprint}";
                int index = entry.PublicVersion is >= 1 and <= 3 ? entry.PublicVersion.Value : 0;
                versionCounts[index]++;
                observations.Add(new Observation(entity, "sha256", entry.Fingerprint, source, observedAt));
                observations.Add(new Observation(entity, "notBeforeUtc", entry.NotBeforeUtc, source, observedAt));
                observations.Add(new Observation(entity, "notAfterUtc", entry.NotAfterUtc, source, observedAt));
                observations.Add(new Observation(entity, "signatureAlgorithmOid", entry.SignatureAlgorithmOid,
                    source, observedAt, ValueStatus: entry.SignatureAlgorithmOid is null ? "Missing" : "Present"));
                observations.Add(new Observation(entity, "publicKeyAlgorithmOid", entry.PublicKeyAlgorithmOid,
                    source, observedAt, ValueStatus: entry.PublicKeyAlgorithmOid is null ? "Missing" : "Present"));
                observations.Add(new Observation(entity, "keyUsageFlags", entry.KeyUsage?.Flags,
                    $"{source}; X.509 Key Usage (2.5.29.15)", observedAt,
                    ValueStatus: entry.KeyUsage?.Status ?? "Missing"));
                observations.Add(new Observation(entity, "extendedKeyUsageOids", entry.ExtendedKeyUsage?.Oids,
                    $"{source}; X.509 Extended Key Usage (2.5.29.37)", observedAt,
                    ValueStatus: entry.ExtendedKeyUsage?.Status ?? "Missing"));
                string constraintsSource = $"{source}; X.509 Basic Constraints (2.5.29.19)";
                string constraintsStatus = entry.BasicConstraints?.Status ?? "Missing";
                TrackExtension("keyUsage", entry.KeyUsage?.Status);
                TrackExtension("extendedKeyUsage", entry.ExtendedKeyUsage?.Status);
                TrackExtension("basicConstraints", constraintsStatus);
                observations.Add(new Observation(entity, "basicConstraintsCa", entry.BasicConstraints?.CertificateAuthority,
                    constraintsSource, observedAt, ValueStatus: constraintsStatus));
                observations.Add(new Observation(entity, "basicConstraintsPathLength", entry.BasicConstraints?.PathLength,
                    constraintsSource, observedAt, "count",
                    ValueStatus: constraintsStatus == "Present" && entry.BasicConstraints?.PathLength is null
                        ? "Missing" : constraintsStatus));
                TimeSpan? interval = entry.NotBeforeUtc <= entry.NotAfterUtc
                    ? entry.NotAfterUtc - entry.NotBeforeUtc : null;
                observations.Add(new Observation(entity, "declaredValidityDuration", interval?.TotalSeconds,
                    $"{source}; certificate date interval", observedAt, "seconds",
                    interval.HasValue ? "Present" : "Unresolved", EvidenceType: "Inferred"));
                if (interval is TimeSpan declaredDuration)
                {
                    if (declaredDuration <= TimeSpan.FromDays(90)) durationAtMostNinety++;
                    else if (declaredDuration <= TimeSpan.FromDays(365)) durationThroughYear++;
                    else durationAboveYear++;
                }
                string validity = entry.NotBeforeUtc > entry.NotAfterUtc ? "InconsistentDates"
                    : observedAt < entry.NotBeforeUtc ? "NotYetValid"
                    : observedAt > entry.NotAfterUtc ? "Expired"
                    : "WithinValidityPeriod";
                observations.Add(new Observation(entity, "timeValidity", validity,
                    $"{source}; compared certificate dates with the scan clock", observedAt, EvidenceType: "Inferred"));
                switch (validity)
                {
                    case "InconsistentDates": inconsistent++; break;
                    case "NotYetValid": notYetValid++; break;
                    case "Expired": expired++; break;
                    default:
                        var remaining = entry.NotAfterUtc - observedAt;
                        if (remaining <= TimeSpan.FromDays(7)) withinSeven++;
                        else if (remaining <= TimeSpan.FromDays(30)) withinThirty++;
                        else beyondThirty++;
                        break;
                }
            }

            // Counts describe the bounded set read from this store, never overall trust or completeness.
            AddLifetimeCount("sampleExpired", expired);
            AddLifetimeCount("sampleNotYetValid", notYetValid);
            AddLifetimeCount("sampleInconsistentDates", inconsistent);
            AddLifetimeCount("sampleExpiresWithinSevenDays", withinSeven);
            AddLifetimeCount("sampleExpiresAfterSevenWithinThirtyDays", withinThirty);
            AddLifetimeCount("sampleExpiresAfterThirtyDays", beyondThirty);

            foreach (var (field, count) in new (string, int)[]
            {
                ("sampleValidityDurationAtMostNinetyDays", durationAtMostNinety),
                ("sampleValidityDurationAfterNinetyThrough365Days", durationThroughYear),
                ("sampleValidityDurationAbove365Days", durationAboveYear),
                ("sampleValidityDurationUnavailable", inconsistent)
            })
                observations.Add(new Observation(source, field, count, $"{source}; certificate date interval",
                    observedAt, "count", EvidenceType: "Inferred"));

            string[] versionFields = ["x509VersionUnavailableCount", "x509Version1Count", "x509Version2Count", "x509Version3Count"];
            for (int i = 0; i < versionFields.Length; i++)
                observations.Add(new Observation(source, versionFields[i], versionCounts[i],
                    $"{source}; X509Certificate2.Version", observedAt, "count", EvidenceType: "Inferred"));

            foreach (var extension in new[] { "keyUsage", "extendedKeyUsage", "basicConstraints" })
            foreach (var category in new[] { "Present", "Missing", "Unavailable" })
                observations.Add(new Observation(source, extension + category + "Count",
                    extensionCounts.GetValueOrDefault((extension, category)), source, observedAt, "count",
                    EvidenceType: "Inferred"));

            void TrackExtension(string extension, string? status)
            {
                var category = status switch { "Present" => "Present", null or "Missing" => "Missing", _ => "Unavailable" };
                var bucket = (extension, category);
                extensionCounts[bucket] = extensionCounts.GetValueOrDefault(bucket) + 1;
            }

            void AddLifetimeCount(string field, int count) =>
                observations.Add(new Observation(source, field, count, $"{source}; compared certificate dates with the scan clock",
                    observedAt, "count", EvidenceType: "Inferred"));
        }

        const string associationScope = "certificateStoreAssociations";
        const string associationSource = "Selected LocalMachine stores; SHA-256 identity comparison";
        var associationAt = clock.GetUtcNow();
        if (!WithinApproval(associationAt))
            return Task.FromResult(ExpiredApproval());
        string associationCoverage = readableStores < 2 ? "InsufficientReadableStores" :
            readableStores != stores.Length || associationEvidenceIncomplete ? "ObservedSubset" : "CompleteSelectedStores";
        observations.Add(new(associationScope, "associationCoverage", associationCoverage, associationSource,
            associationAt, EvidenceType: "Inferred"));
        observations.Add(new(associationScope, "readableStoresCompared", readableStores, associationSource,
            associationAt, "count", EvidenceType: "Inferred"));
        observations.Add(new(associationScope, "certificateIdentitiesInMultipleObservedStores",
            readableStores >= 2 ? certificateStores.Count(pair => pair.Value.Count > 1) : null,
            associationSource, associationAt, "count", readableStores >= 2 ? "Present" : "Unresolved",
            EvidenceType: "Inferred"));

        return Task.FromResult(new Collection(RunStatus.Partial,
            "Public fingerprints, validity dates, algorithm identifiers and declared key usage and basic constraints from selected machine stores. Certificate trust was not evaluated. Revocation was not checked.",
            observations, truncated ? "CertificateInventoryLimit" : null));
    }

    private static StoreSnapshot ReadStore(string name, CancellationToken token)
    {
        // The enum overload maps CertificateAuthority to the native CA store name.
        using var store = name == "WebHosting" ? new X509Store(name, StoreLocation.LocalMachine)
            : new X509Store(Enum.Parse<StoreName>(name), StoreLocation.LocalMachine);
        store.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);
        var certificates = store.Certificates;
        try
        {
            var entries = new List<CertificateEntry>();
            int unreadable = 0;
            foreach (var certificate in certificates.Cast<X509Certificate2>().Take(MaximumCertificatesPerStore))
            {
                token.ThrowIfCancellationRequested();
                try
                {
                    entries.Add(new CertificateEntry(certificate.GetCertHashString(HashAlgorithmName.SHA256),
                        new DateTimeOffset(certificate.NotBefore).ToUniversalTime(),
                        new DateTimeOffset(certificate.NotAfter).ToUniversalTime(),
                        certificate.SignatureAlgorithm.Value, certificate.GetKeyAlgorithm(),
                        ReadKeyUsage(certificate.Extensions), ReadExtendedKeyUsage(certificate.Extensions),
                        ReadBasicConstraints(certificate.Extensions), ReadPublicVersion(certificate)));
                }
                catch (CryptographicException)
                {
                    unreadable++;
                }
            }

            return new StoreSnapshot(entries, certificates.Count > MaximumCertificatesPerStore, unreadable);
        }
        finally
        {
            foreach (var certificate in certificates)
                certificate.Dispose();
        }
    }

    // Read only the public certificate format version. Failure does not erase the other entry evidence.
    private static int? ReadPublicVersion(X509Certificate2 certificate)
    {
        try { return certificate.Version; }
        catch (CryptographicException) { return null; }
    }

    internal static KeyUsageEvidence ReadKeyUsage(IEnumerable<X509Extension> extensions)
    {
        const string keyUsageOid = "2.5.29.15";
        var matches = extensions.Where(extension => extension.Oid?.Value == keyUsageOid).Take(2).ToArray();
        if (matches.Length == 0)
            return new(null, "Missing");
        if (matches.Length > 1)
            return new(null, "Unresolved");

        try
        {
            var usage = new X509KeyUsageExtension(matches[0], matches[0].Critical);
            return new((int)usage.KeyUsages, "Present");
        }
        catch (CryptographicException)
        {
            return new(null, "Unresolved");
        }
    }

    internal static ExtendedKeyUsageEvidence ReadExtendedKeyUsage(IEnumerable<X509Extension> extensions)
    {
        const string extendedKeyUsageOid = "2.5.29.37";
        const int maximumEncodedBytes = 16 * 1024;
        const int maximumOids = 256;
        var matches = extensions.Where(extension => extension.Oid?.Value == extendedKeyUsageOid).Take(2).ToArray();
        if (matches.Length == 0)
            return new(null, "Missing");
        if (matches.Length > 1)
            return new(null, "Unresolved");
        if (matches[0].RawData.Length > maximumEncodedBytes)
            return new(null, "Truncated");

        try
        {
            var usage = new X509EnhancedKeyUsageExtension(matches[0], matches[0].Critical);
            var oids = usage.EnhancedKeyUsages.Cast<Oid>().Select(oid => oid.Value).ToArray();
            if (oids.Length > maximumOids)
                return new(null, "Truncated");
            if (oids.Length == 0 || oids.Any(string.IsNullOrEmpty))
                return new(null, "Unresolved");

            return new(string.Join(",", oids), "Present");
        }
        catch (CryptographicException)
        {
            return new(null, "Unresolved");
        }
    }

    internal static BasicConstraintsEvidence ReadBasicConstraints(IEnumerable<X509Extension> extensions)
    {
        const string oid = "2.5.29.19";
        const int maximumEncodedBytes = 64;
        var matches = extensions.Where(extension => extension.Oid?.Value == oid).Take(2).ToArray();
        if (matches.Length == 0)
            return new(null, null, "Missing");
        if (matches.Length > 1)
            return new(null, null, "Duplicate");

        var raw = matches[0].RawData;
        if (raw.Length > maximumEncodedBytes)
            return new(null, null, "Malformed");
        try
        {
            var reader = new AsnReader(raw, AsnEncodingRules.DER);
            var sequence = reader.ReadSequence();
            // The CA flag defaults to false when omitted from a present extension.
            bool ca = sequence.HasData && sequence.PeekTag().HasSameClassAndValue(Asn1Tag.Boolean) &&
                sequence.ReadBoolean();
            int? pathLength = null;
            if (sequence.HasData)
            {
                if (!ca || !sequence.TryReadInt32(out int length) || length < 0)
                    return new(null, null, "Malformed");
                pathLength = length;
            }
            sequence.ThrowIfNotEmpty();
            reader.ThrowIfNotEmpty();
            return new(ca, pathLength, "Present");
        }
        catch (AsnContentException)
        {
            return new(null, null, "Malformed");
        }
    }

    internal sealed record BasicConstraintsEvidence(bool? CertificateAuthority, int? PathLength, string Status);
    internal sealed record ExtendedKeyUsageEvidence(string? Oids, string Status);
    internal sealed record KeyUsageEvidence(int? Flags, string Status);
    internal sealed record CertificateEntry(string Fingerprint, DateTimeOffset NotBeforeUtc, DateTimeOffset NotAfterUtc,
        string? SignatureAlgorithmOid = null, string? PublicKeyAlgorithmOid = null, KeyUsageEvidence? KeyUsage = null,
        ExtendedKeyUsageEvidence? ExtendedKeyUsage = null, BasicConstraintsEvidence? BasicConstraints = null,
        int? PublicVersion = null);
    internal sealed record StoreSnapshot(IReadOnlyList<CertificateEntry> Entries, bool Truncated = false,
        int UnreadableEntries = 0);
}
