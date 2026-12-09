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
        var cert = new Entry(fingerprint, now.AddDays(-3), now, "1.2.840.113549.1.1.11", "1.2.840.113549.1.1.1");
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
