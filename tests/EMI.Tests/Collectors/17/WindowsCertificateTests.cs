using EMI.Application.Analysis;
using EMI.Application;
using System.Text.Json;
using EMI.Reporting;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using EMI.Domain;
using EMI.Infrastructure.Windows;
using EMI.Infrastructure.Windows.Collectors;
using Entry = EMI.Infrastructure.Windows.Collectors.WindowsCertificateCollector.CertificateEntry;
using Snapshot = EMI.Infrastructure.Windows.Collectors.WindowsCertificateCollector.StoreSnapshot;

internal static class WindowsCertificateTests
{
    private static async Task CheckScopedStoreMembershipAsync(Action<bool, string> check)
    {
        var now = new DateTimeOffset(2026, 12, 10, 5, 0, 0, TimeSpan.Zero);
        var clock = new CertificateStoreFixtureClock(now);
        var a = ApprovedCertificateStore.WebHosting;
        var b = ApprovedCertificateStore.Intermediate;
        var denied = ApprovedCertificateStore.TrustedPeople;
        var excluded = ApprovedCertificateStore.LocalMachineRoot;
        var selectedStores = new[] {a, b, denied};
        var approval = new ApprovedCertificateStoreScope(Guid.NewGuid(), Guid.NewGuid(), now.AddMinutes(-1),
            now.AddMinutes(1), selectedStores);
        var shared = Guid.NewGuid();
        var unrelated = Guid.NewGuid();
        var input = new SuppliedCertificateStoreSnapshot(approval.Scope, approval.Snapshot, now,
            [new(a, CertificateStoreCoverage.Complete, [shared]), new(b, CertificateStoreCoverage.Complete, [shared]),
             new(denied, CertificateStoreCoverage.AccessDenied, []), new(excluded, CertificateStoreCoverage.Complete, [unrelated]),
             new(a, CertificateStoreCoverage.Complete, [shared, shared]) { CapturedAt = now.ToOffset(TimeSpan.FromHours(1)) }]);
        int reads = 0;
        ValueTask<SuppliedCertificateStoreSnapshot?> Supply(ApprovedCertificateStoreScope _, CancellationToken token)
        {
            token.ThrowIfCancellationRequested();
            reads++;
            return ValueTask.FromResult<SuppliedCertificateStoreSnapshot?>(input);
        }

        var blank = new ScopedCertificateStoreCollector(approval with { Stores = [] }, Supply, clock);
        check((await blank.CollectAsync(default)).Status == RunStatus.Skipped && reads == 0,
            "An absent explicit store selection never calls the supplied provider.");
        var collector = new ScopedCertificateStoreCollector(approval, Supply, clock);
        selectedStores[0] = excluded;
        var scan = await new Scanner(new CollectorRegistry([collector]), clock)
            .ScanAsync("fixture-machine", "custom", [collector.Descriptor], default);
        var rows = scan.Runs.Single().Result.Observations;
        check(rows.Any(row => row is { Entity: "pki.reportMember.1", Field: "observedStoreCount", Value: 2 }) &&
              rows.Any(row => row is { Entity: "pki.reportMember.1", Field: "seenIn.WebHosting", Value: true }) &&
              rows.Any(row => row is { Entity: "pki.reportMember.1", Field: "seenIn.Intermediate", Value: true }) &&
              rows.Any(row => row is { Entity: "pki.store.TrustedPeople", Field: "storeCoverage", Value: "AccessDenied" }) &&
              rows.Any(row => row is { Entity: "pki.store.WebHosting", Field: "identicalStoreRowsCollapsed", Value: 1 }) &&
              rows.Any(row => row is { Entity: "pki.store.WebHosting", Field: "observedPublicCertificateCount", Value: 1 }) &&
              rows.Any(row => row is { Field: "excludedStoreRows", Value: 1 }) &&
              rows.All(row => !row.Entity.Contains("LocalMachineRoot", StringComparison.Ordinal) &&
                  !row.Field.Contains("LocalMachineRoot", StringComparison.Ordinal)),
            "Equivalent same-store rows collapse without losing either cross-store membership or admitting off-scope evidence.");

        var folder = Directory.CreateTempSubdirectory("emi-approved-cert-membership-");
        try
        {
            ReportWriter.Write(scan, folder);
            var report = ReportValidator.LoadSnapshot(folder);
            string html = File.ReadAllText(Path.Combine(folder.FullName, "index.html"));
            string json = File.ReadAllText(Path.Combine(folder.FullName, "summary.json"));
            check(report is { Validation.Valid: true, Classification: DataClassification.Restricted } &&
                html.Contains("pki.reportMember.1", StringComparison.Ordinal) &&
                json.Contains("pki.reportMember.1", StringComparison.Ordinal) &&
                html.Contains("identicalStoreRowsCollapsed", StringComparison.Ordinal) &&
                json.Contains("identicalStoreRowsCollapsed", StringComparison.Ordinal) &&
                html.Contains("No private-key access or trust conclusion", StringComparison.Ordinal) &&
                new[] {approval.Scope, approval.Snapshot, shared, unrelated}.SelectMany(id => new[] {id.ToString(), id.ToString("N")})
                    .All(token => !html.Contains(token, StringComparison.OrdinalIgnoreCase) && !json.Contains(token, StringComparison.OrdinalIgnoreCase)),
                "Standard restricted HTML/JSON retain memberships without raw cross-store or authorization references.");
        }
        finally { folder.Delete(recursive: true); }

        var original = input;
        input = original with { Snapshot = Guid.NewGuid() };
        check((await collector.CollectAsync(default)) is { ErrorCode: "CertificateStoreSnapshotMismatch", Observations.Count: 0 },
            "A foreign certificate snapshot cannot produce report values.");
        var web = new CertificateStoreObservation(a, CertificateStoreCoverage.Complete, [shared]);
        var intermediate = new CertificateStoreObservation(b, CertificateStoreCoverage.Complete, [shared]);
        foreach (var conflicting in new[]
        {
            web with { OpaquePublicCertificateKeys = [unrelated] },
            web with { Coverage = CertificateStoreCoverage.Partial },
            web with { CapturedAt = now.AddTicks(-1) }
        })
        {
            input = original with { StoreEvidence = [conflicting, intermediate, web] };
            CheckWebLimited(await collector.CollectAsync(default), "Ambiguous");
        }

        // Raw entries consume the budget even when they repeat the same key.
        var oversized = web with { OpaquePublicCertificateKeys = Enumerable.Repeat(shared, 257).ToArray() };
        input = original with { StoreEvidence = [web, oversized, intermediate] };
        CheckWebLimited(await collector.CollectAsync(default), "StoreKeyLimitExceeded");
        input = original with { StoreEvidence = [web, web, intermediate, web] };
        CheckWebLimited(await collector.CollectAsync(default), "StoreRowLimitExceeded");
        input = original with { StoreEvidence =
            [web with { OpaquePublicCertificateKeys = Enumerable.Repeat(shared, 256).ToArray() }, intermediate] };
        check((await collector.CollectAsync(default)).Observations.Any(row =>
                row is { Field: "observedMultipleStoreReferences", Value: 1 }),
            "The exact per-row key ceiling accepts and deduplicates all supplied entries.");

        void CheckWebLimited(Collection result, string state) =>
            check(result is { Status: RunStatus.Partial, ErrorCode: null } &&
                result.Observations.Any(row => row is { Entity: "pki.store.WebHosting", Field: "storeCoverage" } &&
                    Equals(row.Value, state)) &&
                result.Observations.Any(row => row is
                    { Entity: "pki.store.WebHosting", Field: "observedPublicCertificateCount", Value: null }) &&
                result.Observations.Any(row => row is { Field: "seenIn.Intermediate", Value: true }) &&
                result.Observations.Any(row => row is { Field: "observedStoreCount", Value: 1 }) &&
                result.Observations.All(row => row.Field != "seenIn.WebHosting"),
                $"Only the affected store is unresolved for {state}; independent membership survives.");

        var freshAt = approval.StartsAt.ToOffset(TimeSpan.FromHours(1));
        foreach (DateTimeOffset outside in new[] { approval.StartsAt.AddTicks(-1), now.AddTicks(1), default })
        {
            input = original with { StoreEvidence = [
                new(a, CertificateStoreCoverage.Complete, [shared]) { CapturedAt = outside },
                new(b, CertificateStoreCoverage.Complete, [shared]) { CapturedAt = freshAt },
                new(denied, CertificateStoreCoverage.AccessDenied, [])
            ] };
            var localized = await collector.CollectAsync(default);
            check(localized.Observations.Any(row => row is
                    { Entity: "pki.store.WebHosting", Field: "storeCoverage", Value: "OutsideCaptureWindow" }) &&
                localized.Observations.Any(row => row is
                    { Entity: "pki.store.WebHosting", Field: "observedPublicCertificateCount", Value: null }) &&
                localized.Observations.Any(row => row is { Field: "seenIn.Intermediate", Value: true }) &&
                localized.Observations.Any(row => row is { Field: "observedMultipleStoreReferences", Value: 0 }) &&
                localized.Observations.All(row => row.Field != "seenIn.WebHosting"),
                "Early, future and default capture times are not counted as empty or as cross-store matches.");
        }

        input = original with { StoreEvidence = [
            new(a, CertificateStoreCoverage.Complete, [shared]) { CapturedAt = freshAt },
            new(b, CertificateStoreCoverage.Complete, [shared]) { CapturedAt = now }
        ] };
        var accepted = await collector.CollectAsync(default);
        check(accepted.Observations.Any(row => row is { Field: "observedMultipleStoreReferences", Value: 1 }),
            "The inclusive scope-start and snapshot time accept precise UTC-equivalent observations.");

        var late = new ScopedCertificateStoreCollector(approval with { Stores = [a, b] }, (request, token) =>
        {
            clock.Utc = approval.ExpiresAt;
            return Supply(request, token);
        }, clock);
        check((await late.CollectAsync(default)) is { ErrorCode: "CertificateStoreScopeExpired", Observations.Count: 0 },
            "Scope expiry during collection prevents exporting supplied certificate memberships.");
    }

    private sealed class CertificateStoreFixtureClock(DateTimeOffset utc) : TimeProvider
    {
        public DateTimeOffset Utc { get; set; } = utc;
        public override DateTimeOffset GetUtcNow() => Utc;
    }

    internal static async Task RunAsync(Action<bool, string> check)
    {
        await CheckScopedStoreMembershipAsync(check);
        var clock = new FixtureClock();
        var now = clock.GetUtcNow();
        var fingerprint = new string('A', 64);

        var firstMember = new Entry(fingerprint, now.AddDays(-1), now.AddDays(10));
        var repeatedMember = firstMember with { Fingerprint = fingerprint.ToLowerInvariant() };
        var otherMember = firstMember with { Fingerprint = new string('B', 64) };
        async Task<Collection> SampleAssociations(bool inaccessibleCa, bool inaccessibleRoot) =>
            await new WindowsCertificateCollector(() => true, (name, _) => name switch
            {
                StoreName.My => new Snapshot([firstMember, firstMember, otherMember, otherMember]),
                StoreName.Root when !inaccessibleRoot => new Snapshot([repeatedMember]),
                StoreName.CertificateAuthority when !inaccessibleCa => new Snapshot([]),
                _ => throw new UnauthorizedAccessException()
            }, clock).CollectAsync(default);
        static Observation Association(Collection report, string field) => report.Observations.Single(item =>
            item.Entity == "certificateStoreAssociations" && item.Field == field);

        var associations = await SampleAssociations(false, false);
        check(Association(associations, "certificateIdentitiesInMultipleObservedStores") is { Value: 1 } &&
            Association(associations, "associationCoverage").Value is "CompleteSelectedStores" &&
            associations.Observations.Count(item => item.Field == "sha256" &&
                string.Equals(item.Value as string, fingerprint, StringComparison.OrdinalIgnoreCase)) == 3,
            "Case-insensitive identity matches across stores without losing existing store evidence or counting single-store duplicates");
        var subset = await SampleAssociations(true, false);
        var insufficient = await SampleAssociations(true, true);
        check(Association(subset, "certificateIdentitiesInMultipleObservedStores") is { Value: 1 } &&
            Association(subset, "associationCoverage").Value is "ObservedSubset" &&
            Association(insufficient, "associationCoverage").Value is "InsufficientReadableStores" &&
            Association(insufficient, "certificateIdentitiesInMultipleObservedStores") is
                { Value: null, ValueStatus: "Unresolved" },
            "Denied store access limits association coverage rather than certifying a zero match");

        var approvedClock = new CertificateStoreFixtureClock(now);
        var chosen = new[] { "WebHosting", "TrustedPeople", "CertificateAuthority" };
        var accessed = new List<string>();
        var scoped = new WindowsCertificateCollector(() => true, (string name, CancellationToken token) =>
        {
            token.ThrowIfCancellationRequested();
            accessed.Add(name);
            return name == "TrustedPeople" ? throw new UnauthorizedAccessException() : new Snapshot([firstMember]);
        }, approvedClock, chosen, now.AddMinutes(-1), now.AddMinutes(1));
        chosen[0] = "Root";
        var expanded = await scoped.CollectAsync(default);
        check(accessed.SequenceEqual(new[] { "WebHosting", "TrustedPeople", "CertificateAuthority" }) &&
            Association(expanded, "certificateIdentitiesInMultipleObservedStores").Value is 1 &&
            Association(expanded, "associationCoverage").Value is "ObservedSubset" &&
            expanded.Observations.Any(item => item.Entity == "X509Store:LocalMachine/WebHosting/" + fingerprint) &&
            expanded.Observations.Any(item => item.Entity == "X509Store:LocalMachine/CertificateAuthority/" + fingerprint) &&
            expanded.Observations.Any(item => item is { Entity: "X509Store:LocalMachine/TrustedPeople",
                Field: "storeReadable", ValueStatus: "NotAccessible" }),
            "The exact frozen approved store selection preserves separate public memberships and denial.");
        approvedClock.Utc = now.AddMinutes(1);
        accessed.Clear();
        check((await scoped.CollectAsync(default)) is { Status: RunStatus.Skipped, Observations.Count: 0 } &&
            accessed.Count == 0, "Expired additional-store approval prevents all native reads.");
        approvedClock.Utc = now;
        var expiring = new WindowsCertificateCollector(() => true, (string name, CancellationToken _) =>
        {
            accessed.Add(name);
            approvedClock.Utc = now.AddMinutes(1);
            return new Snapshot([firstMember]);
        }, approvedClock, new[] { "WebHosting", "TrustedPeople" }, now, now.AddMinutes(1));
        check((await expiring.CollectAsync(default)) is { Status: RunStatus.Skipped, Observations.Count: 0 } &&
            accessed.SequenceEqual(new[] { "WebHosting" }), "Approval expiry during reading suppresses output and further reads.");
        foreach (var rejected in new[] { new[] { "UnknownStore" }, new[] { "WebHosting", "WebHosting" }, Array.Empty<string>() })
        {
            bool refused = false;
            try { _ = WindowsCertificateCollector.ForApprovedStores(rejected, now, now.AddMinutes(1)); }
            catch (ArgumentException) { refused = true; }
            check(refused, "Unknown, duplicate and empty store selections cannot establish approval.");
        }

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

        var caExtension = new X509BasicConstraintsExtension(true, true, 0, critical: true);
        var constraints = WindowsCertificateCollector.ReadBasicConstraints([caExtension]);
        check(constraints is { CertificateAuthority: true, PathLength: 0, Status: "Present" },
            "Basic Constraints preserves a declared zero path length rather than omitting it");
        var caWithNoLimit = new X509BasicConstraintsExtension(true, false, 0, critical: true);
        var endEntity = new X509BasicConstraintsExtension(false, false, 0, critical: false);
        check(WindowsCertificateCollector.ReadBasicConstraints([caWithNoLimit]) is
                { CertificateAuthority: true, PathLength: null, Status: "Present" } &&
            WindowsCertificateCollector.ReadBasicConstraints([endEntity]) is
                { CertificateAuthority: false, PathLength: null, Status: "Present" },
            "Declared CA and end-entity constraints keep optional path length undeclared");
        check(WindowsCertificateCollector.ReadBasicConstraints([]) is
                { CertificateAuthority: null, PathLength: null, Status: "Missing" } &&
            WindowsCertificateCollector.ReadBasicConstraints([caExtension, endEntity]) is
                { CertificateAuthority: null, PathLength: null, Status: "Duplicate" },
            "Missing and duplicate Basic Constraints remain distinct without guessing a CA flag");
        var malformedConstraints = new X509Extension("2.5.29.19", [0x05, 0x00], critical: false);
        var negativePathLength = new X509Extension("2.5.29.19",
            [0x30, 0x06, 0x01, 0x01, 0xFF, 0x02, 0x01, 0xFF], critical: true);
        var pathLengthWithoutCa = new X509Extension("2.5.29.19",
            [0x30, 0x03, 0x02, 0x01, 0x00], critical: false);
        var trailingDer = new X509Extension("2.5.29.19", [0x30, 0x00, 0x05, 0x00], critical: false);
        var oversizedConstraints = new X509Extension("2.5.29.19", new byte[65], critical: false);
        check(new[] { malformedConstraints, negativePathLength, pathLengthWithoutCa, trailingDer, oversizedConstraints }
            .All(item => WindowsCertificateCollector.ReadBasicConstraints([item]) is
                { CertificateAuthority: null, PathLength: null, Status: "Malformed" }),
            "Malformed or oversized Basic Constraints cannot emit a CA or path-length value");

        var cert = new Entry(fingerprint, now.AddDays(-3), now, "1.2.840.113549.1.1.11", "1.2.840.113549.1.1.1",
            keyUsage, extendedUsage, constraints);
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

        check(Find(machine + "My/" + fingerprint, "basicConstraintsCa") is { Value: true, ValueStatus: "Present" } &&
            Find(machine + "My/" + fingerprint, "basicConstraintsPathLength") is
                { Value: 0, ValueStatus: "Present", Unit: "count" } &&
            Find(machine + "My/future", "basicConstraintsCa") is { Value: null, ValueStatus: "Missing" } &&
            Find(machine + "My/future", "basicConstraintsPathLength") is { Value: null, ValueStatus: "Missing" } &&
            result.Coverage.Contains("Certificate trust was not evaluated.", StringComparison.Ordinal),
            "Basic Constraints observations report only declaration, never certificate trust");

        foreach (var storeName in new[] { "My", "CertificateAuthority", "Root" })
        {
            check(Find(machine + storeName, "chainTrustEvaluation") is
                { Value: null, ValueStatus: "NotCollected", EvidenceType: "Configured" } &&
                Find(machine + storeName, "revocationEvaluation") is
                { Value: null, ValueStatus: "NotCollected", Source: "EMI offline public-certificate inventory policy" },
                "Offline chain trust and revocation are explicitly not evaluated regardless of store accessibility");
        }
        check(result.Coverage.Contains("Revocation was not checked.", StringComparison.Ordinal) &&
            result.Observations.Any(item => item.Field == "timeValidity" && item.Value is string),
            "Time validity is observable without implying chain trust or revocation status");

        var onlyEndEntity = new X509Extension("2.5.29.19", [0x30, 0x00], critical: false);
        var leafFixture = cert with
        {
            Fingerprint = "fixture-end-entity",
            BasicConstraints = WindowsCertificateCollector.ReadBasicConstraints([onlyEndEntity])
        };
        var withoutExtension = leafFixture with
        {
            Fingerprint = "fixture-no-constraints",
            BasicConstraints = WindowsCertificateCollector.ReadBasicConstraints([])
        };
        var observed = await new WindowsCertificateCollector(() => true, (name, _) => name == StoreName.My
            ? new Snapshot([leafFixture, withoutExtension]) : new Snapshot([]), clock).CollectAsync(default);
        var serialized = JsonSerializer.SerializeToElement(observed, ReportWriter.Json)
            .GetProperty("observations").EnumerateArray().ToArray();
        JsonElement Constraint(string fixture, string field) => serialized.Single(row =>
            row.GetProperty("field").GetString() == field &&
            row.GetProperty("entity").GetString() == machine + "My/" + fixture);
        var leafCa = Constraint("fixture-end-entity", "basicConstraintsCa");
        var absentCa = Constraint("fixture-no-constraints", "basicConstraintsCa");
        check(leafCa.GetProperty("value").ValueKind == JsonValueKind.False &&
            leafCa.GetProperty("valueStatus").GetString() == "Present" &&
            absentCa.GetProperty("value").ValueKind == JsonValueKind.Null &&
            absentCa.GetProperty("valueStatus").GetString() == "Missing",
            "A DER end-entity declaration persists as JSON false rather than the missing-extension null");
        check(new[] { "fixture-end-entity", "fixture-no-constraints" }.All(fixture =>
        {
            var pathLength = Constraint(fixture, "basicConstraintsPathLength");
            return pathLength.GetProperty("value").ValueKind == JsonValueKind.Null &&
                pathLength.GetProperty("valueStatus").GetString() == "Missing" &&
                pathLength.GetProperty("unit").GetString() == "count";
        }), "Absent path length stays missing and never becomes a synthetic zero");
        check(Find(machine + "My", "sampleExpiresWithinSevenDays") is { Value: 1, Unit: "count", EvidenceType: "Inferred" } &&
            Find(machine + "My", "sampleNotYetValid").Value is 1 &&
            Find(machine + "Root", "sampleExpired").Value is 1 &&
            !result.Observations.Any(item => item.Entity == machine + "CertificateAuthority" &&
                item.Field == "sampleExpired"),
            "Lifetime coverage keeps unreadable stores distinct and only counts their sampled certificates");
        var expiryRows = await new WindowsCertificateCollector(() => true, (name, _) => name == StoreName.Root
            ? new Snapshot([
                cert with { Fingerprint = "exact-seven", NotAfterUtc = now.AddDays(7) },
                cert with { Fingerprint = "after-seven", NotAfterUtc = now.AddDays(7).AddTicks(1) },
                cert with { Fingerprint = "exact-thirty", NotAfterUtc = now.AddDays(30) },
                cert with { Fingerprint = "after-thirty", NotAfterUtc = now.AddDays(30).AddTicks(1) }
            ]) : new Snapshot([]), clock).CollectAsync(default);
        int LifetimeCount(string field) => (int)expiryRows.Observations.Single(item =>
            item.Entity == machine + "Root" && item.Field == field).Value!;
        check(LifetimeCount("sampleExpiresWithinSevenDays") == 1 &&
            LifetimeCount("sampleExpiresAfterSevenWithinThirtyDays") == 2 &&
            LifetimeCount("sampleExpiresAfterThirtyDays") == 1,
            "The seven- and thirty-day certificate expiry windows are inclusive and nonoverlapping");

        check(Find(machine + "My", "keyUsagePresentCount") is { Value: 1, Unit: "count", EvidenceType: "Inferred" } &&
            Find(machine + "My", "extendedKeyUsageMissingCount").Value is 1 &&
            Find(machine + "My", "basicConstraintsPresentCount").Value is 1 &&
            Find(machine + "My", "basicConstraintsMissingCount").Value is 1 &&
            !result.Observations.Any(item => item.Entity == machine + "CertificateAuthority" &&
                item.Field == "basicConstraintsMissingCount"),
            "Store extension totals distinguish omitted declarations from unreadable stores");
        var extensionFixture = await new WindowsCertificateCollector(() => true, (name, _) => name == StoreName.Root
            ? new Snapshot([cert with { BasicConstraints = WindowsCertificateCollector.ReadBasicConstraints([malformedConstraints]) },
                leafFixture with { BasicConstraints = WindowsCertificateCollector.ReadBasicConstraints([caExtension, endEntity]) }])
            : new Snapshot([]), clock).CollectAsync(default);
        check(extensionFixture.Observations.Single(item => item.Entity == machine + "Root" &&
                item.Field == "basicConstraintsUnavailableCount").Value is 2 &&
            extensionFixture.Observations.Single(item => item.Entity == machine + "Root" &&
                item.Field == "basicConstraintsMissingCount").Value is 0,
            "Malformed and duplicate constraints count as unavailable rather than missing or trusted");

        var durations = await new WindowsCertificateCollector(() => true, (name, _) => name switch
        {
            StoreName.Root => new Snapshot([
                cert with { Fingerprint = "ninety", NotBeforeUtc = now, NotAfterUtc = now.AddDays(90) },
                cert with { Fingerprint = "above-ninety", NotBeforeUtc = now, NotAfterUtc = now.AddDays(90).AddTicks(1) },
                cert with { Fingerprint = "exact-year", NotBeforeUtc = now, NotAfterUtc = now.AddDays(365) },
                cert with { Fingerprint = "above-year", NotBeforeUtc = now, NotAfterUtc = now.AddDays(365).AddTicks(1) },
                cert with { Fingerprint = "inverted", NotBeforeUtc = now, NotAfterUtc = now.AddTicks(-1) }
            ]),
            StoreName.CertificateAuthority => throw new UnauthorizedAccessException(),
            _ => new Snapshot([])
        }, clock).CollectAsync(default);
        int DurationCount(StoreName store, string field) => (int)durations.Observations.Single(item =>
            item.Entity == machine + store && item.Field == field).Value!;
        check(DurationCount(StoreName.Root, "sampleValidityDurationAtMostNinetyDays") == 1 &&
            DurationCount(StoreName.Root, "sampleValidityDurationAfterNinetyThrough365Days") == 2 &&
            DurationCount(StoreName.Root, "sampleValidityDurationAbove365Days") == 1 &&
            DurationCount(StoreName.Root, "sampleValidityDurationUnavailable") == 1 &&
            DurationCount(StoreName.My, "sampleValidityDurationAtMostNinetyDays") == 0 &&
            durations.Observations.All(item => item.Entity != machine + StoreName.CertificateAuthority ||
                !item.Field.StartsWith("sampleValidityDuration", StringComparison.Ordinal)),
            "Declared durations use inclusive boundaries and distinguish inverted, empty, and unreadable evidence");

        Observation RootDuration(string fingerprint, string field) => durations.Observations.Single(item =>
            item.Entity == machine + StoreName.Root + "/" + fingerprint && item.Field == field);
        check(RootDuration("ninety", "declaredValidityDuration") is
                { Value: double seconds, Unit: "seconds", ValueStatus: "Present", EvidenceType: "Inferred" } &&
            seconds == TimeSpan.FromDays(90).TotalSeconds &&
            RootDuration("inverted", "declaredValidityDuration") is { Value: null, ValueStatus: "Unresolved" } &&
            RootDuration("inverted", "timeValidity").Value is "InconsistentDates" &&
            durations.Observations.All(item => !item.Entity.StartsWith(machine + StoreName.CertificateAuthority + "/",
                StringComparison.Ordinal) || item.Field != "declaredValidityDuration"),
            "Duration is derived only from coherent sampled dates; inverted dates and inaccessible stores stay distinct");

        var versions = await new WindowsCertificateCollector(() => true, (name, _) => name switch
        {
            StoreName.Root => new Snapshot([
                cert with { Fingerprint = "version-one", PublicVersion = 1 },
                cert with { Fingerprint = "version-two", PublicVersion = 2 },
                cert with { Fingerprint = "version-three", PublicVersion = 3 },
                cert with { Fingerprint = "version-future", PublicVersion = 4 },
                cert with { Fingerprint = "version-unavailable", PublicVersion = null }
            ]),
            StoreName.CertificateAuthority => throw new UnauthorizedAccessException(),
            _ => new Snapshot([])
        }, clock).CollectAsync(default);
        int VersionCount(StoreName store, string field) => (int)versions.Observations.Single(item =>
            item.Entity == machine + store && item.Field == field).Value!;
        check(new[] { "x509Version1Count", "x509Version2Count", "x509Version3Count" }
                .All(field => VersionCount(StoreName.Root, field) == 1) &&
            VersionCount(StoreName.Root, "x509VersionUnavailableCount") == 2 &&
            VersionCount(StoreName.My, "x509VersionUnavailableCount") == 0 &&
            versions.Observations.Where(item => item.Field.StartsWith("x509Version", StringComparison.Ordinal))
                .All(item => item.Entity is "X509Store:LocalMachine/My" or "X509Store:LocalMachine/Root"),
            "Public certificate versions stay aggregate-only and distinguish unreadable stores from empty samples");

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
