using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using EMI.Domain;
using EMI.Infrastructure.Windows;
using EMI.Infrastructure.Windows.Collectors;
using Entry = EMI.Infrastructure.Windows.Collectors.WindowsCertificateCollector.CertificateEntry;
using Snapshot = EMI.Infrastructure.Windows.Collectors.WindowsCertificateCollector.StoreSnapshot;

internal static class WindowsCertificateTests
{
    internal static async Task RunAsync(Action<bool, string> check)
    {
        var clock = new FixtureClock();
        var now = clock.GetUtcNow();
        var fingerprint = new string('A', 64);
        var flags = X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment;
        var extension = new X509KeyUsageExtension(flags, critical: true);
        var keyUsage = WindowsCertificateCollector.ReadKeyUsage([extension]);
        var malformed = new X509Extension("2.5.29.15", [0x05, 0x00], critical: false);
        check(keyUsage is { Status: "Present" } && keyUsage.Flags == (int)flags,
            "The public Key Usage extension preserves its declared flags");
        check(WindowsCertificateCollector.ReadKeyUsage([]) is { Flags: null, Status: "Missing" } &&
            WindowsCertificateCollector.ReadKeyUsage([malformed]) is { Flags: null, Status: "Unresolved" } &&
            WindowsCertificateCollector.ReadKeyUsage([extension, extension]) is { Flags: null, Status: "Unresolved" },
            "Missing, malformed and duplicate Key Usage extensions preserve coverage");

        var purposes = new OidCollection { new("1.3.6.1.5.5.7.3.1"), new("1.3.6.1.5.5.7.3.2") };
        var extended = new X509EnhancedKeyUsageExtension(purposes, critical: false);
        var extendedUsage = WindowsCertificateCollector.ReadExtendedKeyUsage([extended]);
        var malformedExtended = new X509Extension("2.5.29.37", [0x05, 0x00], critical: false);
        var largeExtended = new X509Extension("2.5.29.37", new byte[16 * 1024 + 1], critical: false);
        check(extendedUsage is { Oids: "1.3.6.1.5.5.7.3.1,1.3.6.1.5.5.7.3.2", Status: "Present" },
            "Extended Key Usage preserves the declared purpose OIDs");
        check(WindowsCertificateCollector.ReadExtendedKeyUsage([]) is { Oids: null, Status: "Missing" } &&
            WindowsCertificateCollector.ReadExtendedKeyUsage([malformedExtended]) is { Oids: null, Status: "Unresolved" } &&
            WindowsCertificateCollector.ReadExtendedKeyUsage([extended, extended]) is { Oids: null, Status: "Unresolved" },
            "Missing, malformed and duplicate Extended Key Usage remain distinct");
        check(WindowsCertificateCollector.ReadExtendedKeyUsage([largeExtended]) is { Oids: null, Status: "Truncated" },
            "Oversize Extended Key Usage does not enter the report or decoder");

        var cert = new Entry(fingerprint, now.AddDays(-3), now, "1.2.840.113549.1.1.11", "1.2.840.113549.1.1.1", keyUsage, extendedUsage);
        var collector = new WindowsCertificateCollector(() => true, (name, _) => name switch
        {
            StoreName.My => new Snapshot([cert, new Entry("future", now.AddDays(1), now.AddDays(2))]),
            StoreName.CertificateAuthority => throw new CryptographicException("fixture"),
            _ => new Snapshot([cert with { NotAfterUtc = now.AddTicks(-1) }], Truncated: true, UnreadableEntries: 1)
        }, clock);
        var result = await collector.CollectAsync(default);
        Observation Find(string entity, string field) =>
            result.Observations.Single(item => item.Entity == entity && item.Field == field);

        string machine = "X509Store:LocalMachine/";
        check(result.Status == RunStatus.Partial && result.ErrorCode == "CertificateInventoryLimit",
            "A truncated store is visible in the report result");
        check(Find(machine + "My/" + fingerprint, "sha256").Value is string hash && hash == fingerprint &&
            Find(machine + "Root/" + fingerprint, "notBeforeUtc").Value is DateTimeOffset issueDate && issueDate == cert.NotBeforeUtc,
            "The same fingerprint in two stores retains separate provenance");
        check(Find(machine + "My/" + fingerprint, "timeValidity") is
            { Value: "WithinValidityPeriod", EvidenceType: "Inferred" } &&
            Find(machine + "My/future", "timeValidity").Value is "NotYetValid" &&
            Find(machine + "Root/" + fingerprint, "timeValidity").Value is "Expired",
            "Date validity uses the scan clock with inclusive validity bounds");
        check(Find(machine + "CertificateAuthority", "storeReadable") is { Value: null, ValueStatus: "NotAccessible" } &&
            Find(machine + "Root", "unreadableCertificateCount").Value is 1,
            "Store and certificate read failures remain distinct");

        check(Find(machine + "My/" + fingerprint, "signatureAlgorithmOid").Value is "1.2.840.113549.1.1.11" &&
            Find(machine + "My/" + fingerprint, "publicKeyAlgorithmOid").Value is "1.2.840.113549.1.1.1" &&
            Find(machine + "My/future", "publicKeyAlgorithmOid") is { Value: null, ValueStatus: "Missing" },
            "Signature and public-key OIDs remain distinct and missing OIDs are explicit");

        check(Find(machine + "My/" + fingerprint, "keyUsageFlags") is { Value: int observedFlags, ValueStatus: "Present" }
            && observedFlags == (int)flags &&
            Find(machine + "My/future", "keyUsageFlags") is { Value: null, ValueStatus: "Missing" },
            "The report preserves declared key usage and distinguishes an absent extension");

        check(Equals(Find(machine + "My/" + fingerprint, "extendedKeyUsageOids").Value, extendedUsage.Oids) &&
            Find(machine + "My/future", "extendedKeyUsageOids") is { Value: null, ValueStatus: "Missing" },
            "Report distinguishes declared Extended Key Usage from an absent extension");

        var unsupported = new WindowsCertificateCollector(() => false, (_, _) =>
            throw new InvalidOperationException(), clock);
        check((await unsupported.CollectAsync(default)).Status == RunStatus.NotSupported &&
            WindowsInventory.CreateCollectors().Single(module => module.Descriptor.Id == "17") is WindowsCertificateCollector,
            "Module 17 is independently registered and platform-guarded");
    }

    private sealed class FixtureClock : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => new(2026, 12, 8, 12, 0, 0, TimeSpan.Zero);
    }
}
