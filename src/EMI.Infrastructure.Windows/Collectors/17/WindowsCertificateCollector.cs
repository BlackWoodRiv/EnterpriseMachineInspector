using System.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using EMI.Abstractions;
using EMI.Domain;

namespace EMI.Infrastructure.Windows.Collectors;

public sealed class WindowsCertificateCollector : ICollector
{
    internal const int MaximumCertificatesPerStore = 1024;
    private static readonly StoreName[] Stores = [StoreName.My, StoreName.CertificateAuthority, StoreName.Root];

    private readonly Func<bool> isSupported;
    private readonly Func<StoreName, CancellationToken, StoreSnapshot> readStore;
    private readonly TimeProvider clock;

    public WindowsCertificateCollector() : this(OperatingSystem.IsWindows, ReadStore, TimeProvider.System)
    {
    }

    internal WindowsCertificateCollector(Func<bool> isSupported,
        Func<StoreName, CancellationToken, StoreSnapshot> readStore, TimeProvider clock)
    {
        this.isSupported = isSupported;
        this.readStore = readStore;
        this.clock = clock;
    }

    public CollectorDescriptor Descriptor { get; } = new("17", "Certificates and PKI");

    public Task<Collection> CollectAsync(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (!isSupported())
            return Task.FromResult(new Collection(RunStatus.NotSupported, "Live collection requires Windows.", []));

        var observations = new List<Observation>();
        bool truncated = false;
        foreach (var name in Stores)
        {
            cancellationToken.ThrowIfCancellationRequested();
            string source = $"X509Store:LocalMachine/{name}";
            var observedAt = clock.GetUtcNow();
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

            var entries = snapshot.Entries.Take(MaximumCertificatesPerStore).ToArray();
            bool limited = snapshot.Truncated || snapshot.Entries.Count > entries.Length;
            truncated |= limited;
            observations.Add(new Observation(source, "storeReadable", true, source, observedAt));
            observations.Add(new Observation(source, "readableCertificateCount", entries.Length, source, observedAt, "count"));
            observations.Add(new Observation(source, "entryLimitReached", limited, source, observedAt));
            if (snapshot.UnreadableEntries > 0)
                observations.Add(new Observation(source, "unreadableCertificateCount", snapshot.UnreadableEntries,
                    source, observedAt, "count"));

            foreach (var entry in entries)
            {
                cancellationToken.ThrowIfCancellationRequested();
                string entity = $"{source}/{entry.Fingerprint}";
                observations.Add(new Observation(entity, "sha256", entry.Fingerprint, source, observedAt));
                observations.Add(new Observation(entity, "notBeforeUtc", entry.NotBeforeUtc, source, observedAt));
                observations.Add(new Observation(entity, "notAfterUtc", entry.NotAfterUtc, source, observedAt));
                observations.Add(new Observation(entity, "signatureAlgorithmOid", entry.SignatureAlgorithmOid,
                    source, observedAt, ValueStatus: entry.SignatureAlgorithmOid is null ? "Missing" : "Present"));
                observations.Add(new Observation(entity, "publicKeyAlgorithmOid", entry.PublicKeyAlgorithmOid,
                    source, observedAt, ValueStatus: entry.PublicKeyAlgorithmOid is null ? "Missing" : "Present"));
                string validity = entry.NotBeforeUtc > entry.NotAfterUtc ? "InconsistentDates"
                    : observedAt < entry.NotBeforeUtc ? "NotYetValid"
                    : observedAt > entry.NotAfterUtc ? "Expired"
                    : "WithinValidityPeriod";
                observations.Add(new Observation(entity, "timeValidity", validity,
                    $"{source}; compared certificate dates with the scan clock", observedAt, EvidenceType: "Inferred"));
            }
        }

        return Task.FromResult(new Collection(RunStatus.Partial,
            "Public fingerprints, validity dates and algorithm identifiers from selected machine stores. Certificate trust was not evaluated.",
            observations, truncated ? "CertificateInventoryLimit" : null));
    }

    private static StoreSnapshot ReadStore(StoreName name, CancellationToken token)
    {
        using var store = new X509Store(name, StoreLocation.LocalMachine);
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
                        certificate.SignatureAlgorithm.Value, certificate.GetKeyAlgorithm()));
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

    internal sealed record CertificateEntry(string Fingerprint, DateTimeOffset NotBeforeUtc, DateTimeOffset NotAfterUtc,
        string? SignatureAlgorithmOid = null, string? PublicKeyAlgorithmOid = null);
    internal sealed record StoreSnapshot(IReadOnlyList<CertificateEntry> Entries, bool Truncated = false,
        int UnreadableEntries = 0);
}
