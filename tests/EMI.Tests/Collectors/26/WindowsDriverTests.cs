using EMI.Application;
using EMI.Domain;
using EMI.Application.Analysis;
using EMI.Reporting;
using EMI.Infrastructure.Windows;
using EMI.Infrastructure.Windows.Collectors;
using Entry = EMI.Infrastructure.Windows.Collectors.WindowsServiceCollector.ServiceEntry;
using Snapshot = EMI.Infrastructure.Windows.Collectors.WindowsServiceCollector.ServiceSnapshot;
using PackageCoverage = EMI.Infrastructure.Windows.Collectors.WindowsDriverCollector.DriverPackageCoverage;
using PackageEvidence = EMI.Infrastructure.Windows.Collectors.WindowsDriverCollector.DriverPackageEvidence;
using SignedObservation = EMI.Infrastructure.Windows.Collectors.WindowsDriverCollector.SignedDriverObservation;
using SignedMetadata = EMI.Infrastructure.Windows.Collectors.WindowsDriverCollector.SignedDriverMetadata;

internal static class WindowsDriverTests
{
    private static void CheckPresentPackages(Action<bool, string> check)
    {
        var category = Guid.NewGuid();
        var at = DateTimeOffset.UnixEpoch;
        var row = WindowsDriverCollector.DeviceFields(7, category, " Example ", "4.5.6.7", "12/9/2026", at);
        check(row.All(x => x.Entity == "presentDriver:7" && x.ObservedAtUtc == at) &&
            row.Select(x => x.Value).SequenceEqual(new object[] {
                category.ToString("D"), "Observed", "Example", "4.5.6.7", "2026-12-09" }),
            "The same device row carries its class and all three fixture package values.");
        var other = WindowsDriverCollector.DeviceFields(8, category, "Other", null, "invalid", at);
        check(other[0].Entity != row[0].Entity && other[1].Value is "Partial" && other[2].Value is "Other" &&
            other.Skip(3).All(x => x.Value is null && x.ValueStatus == "Unresolved"),
            "Two devices of one class cannot borrow each other's version or date.");
        foreach (var reason in new[] { "NotAccessible", "MissingKey", "ReadFailed" })
        {
            var failed = WindowsDriverCollector.DeviceFields(9, category, "stale", "1.0", "1/1/2020", at, reason);
            check(Equals(failed[1].Value, reason) && failed.Skip(2).All(x => x.Value is null),
                "A failed device read discards stale fields and retains its reason.");
        }
        var absent = WindowsDriverCollector.DeviceFields(10, Guid.Empty, null, null, null, at);
        check(absent[0].Value is null && absent[1].Value is "NoMetadata",
            "Empty device metadata cannot establish package coverage.");

        var id = WindowsDriverCollector.DeviceIdentityField(7, @"ROOT\EMI_FIXTURE\0001", 0, at);
        check(id is { Entity: "presentDriver:7", Field: "deviceInstanceId", Value: @"ROOT\EMI_FIXTURE\0001",
                ValueStatus: "Present", Classification: DataClassification.Restricted } &&
            row.All(x => x.Entity == id.Entity) && id.ObservedAtUtc == at,
            "A restricted approved device identity associates with the same class and package row");
        foreach (var (identifier, error, expected) in new (string?, int, string)[]
        {
            (@"ROOT\EMI_FIXTURE\0001", 5, "NotAccessible"), (null, 2, "Missing"),
            (null, 122, "LimitExceeded"), ("ROOT", 0, "Unresolved"),
            (@"ROOT\EMI_FIXTURE\" + new string('X', 256), 0, "Unresolved"),
            ("ROOT\\EMI_FIXTURE\\bad\nvalue", 0, "Unresolved"),
            (null, 0, "Unresolved")
        })
        {
            var invalid = WindowsDriverCollector.DeviceIdentityField(7, identifier, error, at);
            check(invalid.Value is null && invalid.ValueStatus == expected,
                "Invalid or inaccessible identity never publishes a stale or truncated identifier");
        }
        bool refused = false;
        try { _ = new WindowsDriverCollector(at, false, true); }
        catch (ArgumentException) { refused = true; }
        check(refused && row.All(x => x.Field != "deviceInstanceId"),
            "Identity requires a separate present-device approval; the prior projection does not add it");
    }

    private static void CheckNativeSignerSample(Action<bool, string> check)
    {
        var at = new DateTimeOffset(2026, 12, 12, 0, 0, 0, TimeSpan.Zero);
        var clock = new DriverFixtureClock(at);
        var good = new WindowsDriverCollector.NativeSignerRecord("oem42.inf", "Example Vendor",
            "1.2.3.4", true, "Example Signer");
        var fields = WindowsDriverCollector.NativeSignerFields(0, good, at);
        check(fields.Any(r => r is { Field: "reportedInfName", Value: "oem42.inf" }) &&
            fields.Any(r => r is { Field: "wmiReportedSigner", Value: "Example Signer" }) &&
            fields.Any(r => r is { Field: "wmiReportedSigned", Value: true }) &&
            fields.Any(r => r is { Field: "signatureVerification", Value: "NotPerformed" }) &&
            fields.All(r => r.Classification == DataClassification.Restricted),
            "Native signer reports package and declaration, not cryptographic trust");
        fields = WindowsDriverCollector.NativeSignerFields(0, good with
            { InfName = @"C:\private\bad.inf", IsSigned = false, Version = "invalid" }, at);
        check(fields.Where(r => r.Field is "reportedInfName" or "wmiReportedSigned" or "wmiReportedSigner" or
                "reportedPackageVersion").All(r => r.Value is null) &&
            fields.Any(r => r is { Field: "reportedPackageProvider", Value: "Example Vendor" }),
            "Contradictory signing fields, path-like INF and invalid versions are rejected independently");
        fields = WindowsDriverCollector.NativeSignerFields(1, good with { IsSigned = false, Signer = null }, at);
        check(fields.Any(r => r is { Field: "wmiReportedSigned", Value: false, ValueStatus: "Present" }) &&
            fields.Any(r => r is { Field: "wmiReportedSigner", Value: null, ValueStatus: "Missing" }),
            "Reported unsigned state is distinct from an absent signer");

        List<Observation> Run(Func<CancellationToken, IEnumerable<WindowsDriverCollector.NativeSignerRecord>> read)
        {
            var rows = new List<Observation>();
            WindowsDriverCollector.AppendNativeSignerSample(rows, at, clock, default, read);
            return rows;
        }
        bool Coverage(List<Observation> rows, string state, int count) =>
            rows.Any(r => r.Field == "nativeSignerSampleCoverage" && Equals(r.Value, state)) &&
            rows.Any(r => r.Field == "nativeSignerSampleRows" && Equals(r.Value, count));
        check(Coverage(Run(_ => [good]), "Observed", 1) &&
            Coverage(Run(_ => []), "NoRecords", 0), "Complete native rows and empty sources stay distinct");
        check(Coverage(Run(_ => throw new UnauthorizedAccessException()), "NotAccessible", 0) &&
            Coverage(Run(_ => throw new PlatformNotSupportedException()), "NotSupported", 0),
            "Native permission and platform failures are explicit");
        check(Coverage(Run(_ => Enumerable.Repeat(good, WindowsDriverCollector.NativeSignerRowLimit + 1)),
            "LimitExceeded", WindowsDriverCollector.NativeSignerRowLimit), "Native signer enumeration is bounded");
        int calls = 0;
        clock.Utc = at.AddMinutes(2);
        check(Coverage(Run(_ => { calls++; return [good]; }), "ApprovalExpired", 0) && calls == 0,
            "Expired approval prevents a native provider call");
        clock.Utc = at;
        IEnumerable<WindowsDriverCollector.NativeSignerRecord> Expiring()
        {
            yield return good;
            clock.Utc = at.AddMinutes(2);
            yield return good;
        }
        check(Coverage(Run(_ => Expiring()), "ApprovalExpired", 1),
            "A record arriving after approval expiry is not published");
    }

    private static async Task CheckScopedSignatureAsync(Action<bool, string> check)
    {
        var now = new DateTimeOffset(2026, 12, 10, 4, 0, 0, TimeSpan.Zero);
        var scope = new ApprovedDriverSignatureScope(Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(),
            now.AddHours(-1), now.AddMinutes(1));
        var clock = new DriverFixtureClock(now);
        const DriverSignatureSourceCoverage observed = DriverSignatureSourceCoverage.Observed;
        var declaration = new SuppliedDriverSignatureFact<bool>(scope.Scope, scope.Snapshot, scope.Driver, now, observed, true);
        var binding = new SuppliedDriverSignatureFact<SuppliedSignatureBinding>(scope.Scope, scope.Snapshot, scope.Driver,
            now, observed, SuppliedSignatureBinding.MatchesPackage);
        var supplied = new SuppliedDriverSignatureInputs(declaration, binding);
        int reads = 0;
        ValueTask<SuppliedDriverSignatureInputs> Supply(ApprovedDriverSignatureScope _, CancellationToken ct)
        {
            ct.ThrowIfCancellationRequested();
            reads++;
            return ValueTask.FromResult(supplied);
        }
        var invalid = new ScopedDriverSignatureCollector(scope with { Driver = Guid.Empty }, Supply, clock);
        check((await invalid.CollectAsync(default)).Status == RunStatus.Skipped && reads == 0,
            "A missing explicit driver scope cannot invoke a provider.");

        var collector = new ScopedDriverSignatureCollector(scope, Supply, clock);
        foreach (var (declared, assessed, expected) in new (bool, SuppliedSignatureBinding, string)[]
        {
            (true, SuppliedSignatureBinding.MatchesPackage, "DeclaredAndBindingMatches"),
            (true, SuppliedSignatureBinding.DoesNotMatchPackage, "DeclaredButBindingDoesNotMatch"),
            (true, SuppliedSignatureBinding.NoSignatureFound, "DeclaredButNoSignatureFound"),
            (false, SuppliedSignatureBinding.MatchesPackage, "NotDeclaredButSignatureFound"),
            (false, SuppliedSignatureBinding.DoesNotMatchPackage, "NotDeclaredButSignatureFound"),
            (false, SuppliedSignatureBinding.NoSignatureFound, "NotDeclaredAndNoSignatureFound")
        })
        {
            supplied = new(declaration with { Value = declared }, binding with { Value = assessed });
            var result = await collector.CollectAsync(default);
            check(result.Status == RunStatus.Partial && result.Observations.Any(row =>
                row.Field == "declarationBindingComparison" && Equals(row.Value, expected)) &&
                result.Observations.Any(row => row.Field == "suppliedBindingAssessment" && Equals(row.Value, assessed.ToString())),
                "The assessed outcome and independent declaration remain distinct; no result proves driver trust.");
        }

        foreach (var (sample, expected) in new (SuppliedDriverSignatureFact<SuppliedSignatureBinding>?, string)[]
        {
            (null, "NotCollected"),
            (binding with { Coverage = DriverSignatureSourceCoverage.AccessDenied, Value = null }, "NotAccessible"),
            (binding with { Coverage = DriverSignatureSourceCoverage.Unsupported, Value = null }, "NotSupported"),
            (binding with { Driver = Guid.NewGuid() }, "ScopeMismatch"),
            (binding with { CapturedAt = now.AddTicks(1) }, "OutsideCaptureWindow"),
            (binding with { Value = (SuppliedSignatureBinding)99 }, "InvalidEvidence")
        })
        {
            supplied = new(declaration, sample);
            var result = await collector.CollectAsync(default);
            check(result.Observations.Any(row => row is { Field: "signatureDeclared", Value: true }) &&
                  result.Observations.Any(row => row.Field == "suppliedBindingAssessment" && row.Value is null && row.ValueStatus == expected) &&
                  result.Observations.Any(row => row is { Field: "declarationBindingComparison", Value: "NotComparable" }),
                "An unusable binding assessment never removes the declaration or implies an unsigned driver.");
        }

        var signer = new SuppliedDriverSignatureFact<SuppliedSignerBinding>(scope.Scope, scope.Snapshot, scope.Driver,
            now, observed, SuppliedSignerBinding.MatchesSuppliedSignature);
        supplied = new(declaration with { Value = false },
            binding with { Value = SuppliedSignatureBinding.NoSignatureFound }) { SignerBindingEvidence = signer };
        var independent = await collector.CollectAsync(default);
        check(independent is { Status: RunStatus.Partial } &&
              independent.Coverage.Contains("No driver trust or signer identity", StringComparison.Ordinal) &&
              independent.Observations.Any(row => row is { Field: "signatureDeclarationCoverage", Value: "Present" }) &&
              independent.Observations.Any(row => row is { Field: "suppliedBindingAssessment", Value: "NoSignatureFound" }) &&
              independent.Observations.Any(row => row is { Field: "suppliedSignerBindingAssessment", Value: "MatchesSuppliedSignature" }),
            "The supplied signer source does not establish identity, trust, or resolve competing package evidence.");
        supplied = supplied with { SignerBindingEvidence = signer with { Scope = Guid.NewGuid() } };
        var excludedSigner = await collector.CollectAsync(default);
        check(excludedSigner.Observations.Any(row => row is { Field: "signerBindingCoverage", Value: "ScopeMismatch" }) &&
              excludedSigner.Observations.Any(row => row is { Field: "suppliedSignerBindingAssessment", Value: null }) &&
              excludedSigner.Observations.Any(row => row is { Field: "packageBindingCoverage", Value: "Present" }),
            "Foreign signer evidence is excluded without changing package binding coverage.");
        supplied = new(declaration, binding with { CapturedAt = now.AddMinutes(-11) });
        check((await collector.CollectAsync(default)).Observations.Any(row => row is
            { Field: "declarationBindingComparison", Value: "OutsideComparisonWindow" }),
            "The snapshot alone does not permit combining observations outside the skew window.");

        var installed = new SuppliedDriverProvenance(scope.Scope, scope.Snapshot, scope.Driver, now,
            DriverProvenanceSource.InstalledRecord, DriverProvenanceCoverage.Observed,
            "EMI_PRIVATE_DRIVER_PROVIDER", new Version(1, 0), new DateOnly(2026, 12, 8));
        var package = installed with { Source = DriverProvenanceSource.PackageDeclaration, Version = new Version(2, 0) };
        supplied = new(declaration, binding with { Value = SuppliedSignatureBinding.DoesNotMatchPackage }, [installed, package]);
        check((await collector.CollectAsync(default)).Observations.All(row => row.Field != "metadataComparisonCoverage"),
            "Supplying driver metadata cannot activate an unapproved comparison.");
        var expanded = new ScopedDriverSignatureCollector(scope with { IncludeProvenance = true }, Supply, clock);
        var scan = await new Scanner(new CollectorRegistry([expanded]), clock)
            .ScanAsync("fixture-machine", "custom", [expanded.Descriptor], default);
        var rows = scan.Runs.Single().Result.Observations;
        check(rows.Any(row => row is { Field: "providerComparison", Value: "Agrees" }) &&
              rows.Any(row => row is { Field: "versionComparison", Value: "Differs" }) &&
              rows.Any(row => row is { Field: "declaredDateComparison", Value: "Agrees" }) &&
              rows.Any(row => row is { Field: "suppliedBindingAssessment", Value: "DoesNotMatchPackage" }),
            "Independent metadata comparisons and package binding coexist without implying trust.");
        var valid = supplied;
        foreach (var (bad, expected) in new (IReadOnlyList<SuppliedDriverProvenance>, string)[]
        {
            ([installed, package with { Driver = Guid.NewGuid() }], "Partial"),
            (Enumerable.Repeat(installed, 257).ToArray(), "DriverProvenanceLimit")
        })
        {
            supplied = valid with { Provenance = bad };
            var partial = await expanded.CollectAsync(default);
            check(partial.Observations.Any(row => row.Field == "metadataComparisonCoverage" && Equals(row.Value, expected)) &&
                  partial.Observations.Any(row => row is { Field: "suppliedBindingAssessment", Value: "DoesNotMatchPackage" }) &&
                  partial.Observations.All(row => row.Field != "providerComparison" || !Equals(row.Value, "Agrees")),
                "Out-of-scope or oversized metadata cannot erase binding evidence or assert a match.");
        }
        supplied = valid with
        {
            ProvenanceSources = new([installed with { InstalledDate = new DateOnly(2026, 12, 9) }],
                Enumerable.Repeat(package, 257).ToArray())
        };
        var boundedSources = await expanded.CollectAsync(default);
        check(boundedSources.Observations.Any(row => row is { Field: "installedVersionCoverage", Value: "Present" }) &&
              boundedSources.Observations.Any(row => row is { Field: "installedDate", Value: "2026-12-09" }) &&
              boundedSources.Observations.Any(row => row is { Field: "packageSourceCoverage", Value: "SourceLimitExceeded" }) &&
              boundedSources.Observations.Any(row => row is { Field: "metadataComparisonCoverage", Value: "DriverProvenanceLimit" }) &&
              boundedSources.Observations.Any(row => row is { Field: "suppliedBindingAssessment", Value: "DoesNotMatchPackage" }),
            "The separate package budget cannot erase the installed fields or supplied package binding.");
        supplied = valid;
        var folder = Directory.CreateTempSubdirectory("emi-approved-driver-signature-");
        try
        {
            ReportWriter.Write(scan, folder);
            var report = ReportValidator.LoadSnapshot(folder);
            string html = File.ReadAllText(Path.Combine(folder.FullName, "index.html"));
            string json = File.ReadAllText(Path.Combine(folder.FullName, "summary.json"));
            check(report is { Validation.Valid: true, Classification: DataClassification.Restricted } &&
                html.Contains("DeclaredButBindingDoesNotMatch", StringComparison.Ordinal) &&
                json.Contains("DeclaredButBindingDoesNotMatch", StringComparison.Ordinal) &&
                html.Contains("versionComparison", StringComparison.Ordinal) &&
                !html.Contains("EMI_PRIVATE_DRIVER_PROVIDER", StringComparison.Ordinal) &&
                !json.Contains("EMI_PRIVATE_DRIVER_PROVIDER", StringComparison.Ordinal) &&
                new[] {scope.Scope, scope.Snapshot, scope.Driver}.All(token =>
                    !html.Contains(token.ToString(), StringComparison.OrdinalIgnoreCase) &&
                    !json.Contains(token.ToString(), StringComparison.OrdinalIgnoreCase)),
                "Standard restricted HTML/JSON summarize the assessment and exclude all scope and driver identifiers.");
        }
        finally { folder.Delete(recursive: true); }

        var late = new ScopedDriverSignatureCollector(scope, (request, ct) =>
        {
            clock.Utc = scope.ExpiresAt;
            return Supply(request, ct);
        }, clock);
        check((await late.CollectAsync(default)) is { ErrorCode: "DriverSignatureWindowClosed", Observations.Count: 0 },
            "An expiration during evidence delivery prevents exporting the observations.");
    }

    private sealed class DriverFixtureClock(DateTimeOffset utc) : TimeProvider
    {
        public DateTimeOffset Utc { get; set; } = utc;
        public override DateTimeOffset GetUtcNow() => Utc;
    }

    internal static async Task RunAsync(Action<bool, string> check)
    {
        var installedFields = WindowsDriverCollector.PackageFields(0, " Vendor ", "10.0.2.3", "2/29/2024", DateTimeOffset.UnixEpoch);
        check(installedFields.Select(x => x.Value).SequenceEqual(new object[] { "Vendor", "10.0.2.3", "2024-02-29" }),
            "Normalize installed class fields independently of the current culture.");
        var malformedFields = WindowsDriverCollector.PackageFields(1, "bad\nname", "unknown", "2/29/2023", DateTimeOffset.UnixEpoch);
        check(malformedFields.All(x => x.Value is null && x.ValueStatus == "Unresolved"),
            "Invalid package values are not reported as present.");
        var partialFields = WindowsDriverCollector.PackageFields(2, null, "1.2", null, DateTimeOffset.UnixEpoch);
        check(partialFields.Count(x => x.Value is not null) == 1 && partialFields[1].Value is "1.2",
            "A missing provider and date preserve independent version evidence.");
        CheckPresentPackages(check);
        CheckNativeSignerSample(check);
        CheckApprovedDeviceReport(check);
        CheckApprovedDriverProvenance(check);
        await CheckScopedSignatureAsync(check);
        var clock = new DateTimeOffset(2026, 12, 9, 0, 0, 0, TimeSpan.Zero);
        var collector = new WindowsDriverCollector(() => true, _ => new Snapshot(
            [new Entry("KernelFixture", "Kernel", 4, 0, ServiceType: 1),
             new Entry("FileSystemFixture", "File System", 1, 0, ServiceType: 2),
             new Entry("UnknownFixture", "Unknown", 99, 0, ServiceType: 71)], clock, true));
        var result = await collector.CollectAsync(default);
        Observation Find(string entity, string field) =>
            result.Observations.Single(item => item.Entity == entity && item.Field == field);

        check(result.Status == RunStatus.Partial && result.ErrorCode == "DriverEnumerationLimit" &&
            Find("localDrivers", "observedDriverCount").Value is 3, "Truncated driver snapshots report observed coverage");
        check(Find("driver:KernelFixture", "state").Value is "Running" &&
            Find("driver:KernelFixture", "type").Value is "Kernel" &&
            Find("driver:FileSystemFixture", "type").Value is "FileSystem" &&
            Find("driver:FileSystemFixture", "state").Value is "Stopped",
            "Driver type and runtime state remain separate");
        check(Find("driver:UnknownFixture", "typeCode").Value is 71u &&
            Find("driver:UnknownFixture", "state").ValueStatus == "Unresolved" &&
            result.Observations.All(item => item.Field != "processId"),
            "Unknown codes are retained and drivers are not assigned process IDs");

        check(Find("localDrivers:coverage", "sampledDriverTypesKnown") is { Value: 2, Unit: "count" } &&
            Find("localDrivers:coverage", "sampledDriverTypesUnresolved").Value is 1 &&
            Find("localDrivers:coverage", "driverSampleTruncated").Value is true,
            "Unsupported driver type bits stay unresolved in the bounded sample summary");
        var combined = await new WindowsDriverCollector(() => true, _ => new Snapshot(
            [new Entry("CombinedFixture", "Combined", 1, 0, ServiceType: 3)], clock, false)).CollectAsync(default);
        check(combined.Observations.Single(item => item.Field == "type") is { Value: null, ValueStatus: "Unresolved" } &&
            combined.Observations.Single(item => item.Field == "sampledDriverTypesKnown").Value is 0 &&
            combined.Observations.Single(item => item.Field == "sampledDriverTypesUnresolved").Value is 1 &&
            combined.Observations.Single(item => item.Field == "driverSampleTruncated").Value is false,
            "Combined type bits do not become a supported single discriminator even in a complete bounded sample");

        var packageDate = new DateOnly(2026, 12, 1);
        var packageReport = await new WindowsDriverCollector(() => true, _ => new Snapshot([
            new Entry("Known", "Known", 4, 0, ServiceType: 1),
            new Entry("Denied", "Denied", 1, 0, ServiceType: 1),
            new Entry("Invalid", "Invalid", 1, 0, ServiceType: 1)
        ], clock, false), new Dictionary<string, PackageEvidence>
        {
            ["Known"] = new(PackageCoverage.Observed, new Version(2, 4, 1), "Approved Fixture & Co.", packageDate),
            ["Denied"] = new(PackageCoverage.AccessDenied),
            ["Invalid"] = new(PackageCoverage.Observed, Provider: "private/path", DeclaredDate: DateOnly.MinValue),
            ["Unmatched"] = new(PackageCoverage.Observed, Provider: "Unapproved fixture")
        }).CollectAsync(default);
        Observation Package(string name, string field) => packageReport.Observations.Single(item =>
            item.Entity == $"driver:{name}" && item.Field == field);
        check(Package("Known", "driverPackageVersion") is { Value: "2.4.1", EvidenceType: "Configured" } &&
            Package("Known", "driverPackageProvider") is { Value: "Approved Fixture & Co." } &&
            Equals(Package("Known", "driverPackageDeclaredDate").Value, packageDate) &&
            Package("Known", "state").Value is "Running",
            "A declared package version, provider and date remain separate from observed driver runtime state");
        check(Package("Denied", "driverPackageVersion") is { Value: null, ValueStatus: "NotAccessible" } &&
            Package("Invalid", "driverPackageProvider") is { Value: null, ValueStatus: "Unresolved" } &&
            Package("Invalid", "driverPackageDeclaredDate") is { Value: null, ValueStatus: "Unresolved" } &&
            Package("Invalid", "driverPackageVersion") is { Value: null, ValueStatus: "Missing" } &&
            packageReport.Observations.All(item => item.Entity != "driver:Unmatched") &&
            result.Observations.All(item => !item.Field.StartsWith("driverPackage", StringComparison.Ordinal)),
            "Denied, malformed, missing and out-of-sample package metadata are not fabricated");

        var suppliedSnapshot = new Snapshot([
            new Entry("Known", "Known", 4, 0, ServiceType: 1),
            new Entry("Independent", "Independent", 1, 0, ServiceType: 1)
        ], clock, false);
        var conflict = await new WindowsDriverCollector(() => true, _ => suppliedSnapshot,
            new Dictionary<string, PackageEvidence>(StringComparer.Ordinal)
            {
                ["Known"] = new(PackageCoverage.Observed, new Version(1, 0)),
                ["known"] = new(PackageCoverage.Observed, new Version(2, 0)),
                ["independent"] = new(PackageCoverage.Observed, new Version(3, 0))
            }).CollectAsync(default);
        check(conflict.Observations.Any(r => r is { Entity: "driver:Known", Field: "driverPackageMatch", Value: "Conflicting" }) &&
            conflict.Observations.All(r => r.Entity != "driver:Known" || r.Field != "driverPackageVersion") &&
            conflict.Observations.Any(r => r is { Entity: "driver:Independent", Field: "driverPackageVersion", Value: "3.0" }),
            "Case-insensitive conflicting package records do not erase independent matched metadata");
        var oversized = Enumerable.Range(0, WindowsDriverCollector.MaximumPackageRows + 1)
            .ToDictionary(i => $"fixture-{i}", _ => new PackageEvidence(PackageCoverage.Observed));
        var limitedPackages = await new WindowsDriverCollector(() => true, _ => suppliedSnapshot, oversized).CollectAsync(default);
        check(limitedPackages.Observations.Any(r => r is { Field: "driverPackageSampleStatus", Value: "LimitExceeded" }) &&
            limitedPackages.Observations.Any(r => r is { Field: "observedDriverCount", Value: 2 }) &&
            limitedPackages.Observations.All(r => r.Field != "driverPackageVersion"),
            "Oversized package evidence leaves independent SCM observations intact");
        var invalidPackages = await new WindowsDriverCollector(() => true, _ => suppliedSnapshot,
            new Dictionary<string, PackageEvidence> { ["invalid/path"] = new(PackageCoverage.Observed) }).CollectAsync(default);
        check(invalidPackages.Observations.Any(r => r is { Field: "driverPackageSampleStatus", Value: "InvalidEvidence" }) &&
            invalidPackages.Observations.All(r => r.Entity != "driver:invalid/path"),
            "Invalid package identities are rejected without exporting them");

        await CheckSignedDriverEvidenceAsync(clock, check);
        var unsupported = new WindowsDriverCollector(() => false, _ => throw new InvalidOperationException());
        check((await unsupported.CollectAsync(default)).Status == RunStatus.NotSupported &&
            WindowsInventory.CreateCollectors().Single(module => module.Descriptor.Id == "26") is WindowsDriverCollector,
            "Module 26 is independently registered and platform-guarded");
    }

    private static async Task CheckSignedDriverEvidenceAsync(DateTimeOffset clock, Action<bool, string> check)
    {
        string[] names = ["Known", "Missing", "Denied", "Conflicting", "Contradictory", "Other"];
        var records = new Snapshot(names.Select(name => new Entry(name, name, 4, 0, ServiceType: 1)).ToArray(), clock, false);
        Task<Collection> Sample(IReadOnlyList<SignedObservation> rows) =>
            new WindowsDriverCollector(() => true, _ => records, signedDriverEvidence: rows).CollectAsync(default);
        var date = new DateOnly(2026, 11, 6);
        var known = new SignedMetadata(PackageCoverage.Observed, new Version(1, 2, 3, 4),
            "Fixture Provider", date, true, "Fixture Signer");
        var report = await Sample([
            new("known", known), new("KNOWN", known),
            new("Missing", new(PackageCoverage.Observed, new Version(2, 0), ReportedSigned: true)),
            new("Denied", new(PackageCoverage.AccessDenied)),
            new("Conflicting", known), new("conflicting", known with { Version = new Version(3, 1) }),
            new("Contradictory", known with { ReportedSigned = false, Provider = "invalid/path" }),
            new("UnmatchedFixture", known with { Signer = "RAW PRIVATE LABEL" })
        ]);
        Observation Driver(string name, string field) =>
            report.Observations.Single(item => item.Entity == $"driver:{name}" && item.Field == field);
        check(Driver("Known", "signedDriverMatch") is { Value: "Matched" } &&
            Driver("Known", "signedDriverVersion") is { Value: "1.2.3.4" } &&
            Driver("Known", "signedDriverProvider") is { Value: "Fixture Provider" } &&
            Equals(Driver("Known", "signedDriverDeclaredDate").Value, date) &&
            Driver("Known", "driverReportedSigned") is { Value: true } &&
            Driver("Known", "driverReportedSigner") is { Value: "Fixture Signer", Classification: DataClassification.Restricted },
            "Case-insensitive matches and exact duplicate evidence retain independent signed-driver declarations");
        check(Driver("Missing", "driverReportedSigner") is { Value: null, ValueStatus: "Missing" } &&
            Driver("Missing", "signedDriverDeclaredDate") is { Value: null, ValueStatus: "Missing" } &&
            Driver("Missing", "driverReportedSigned") is { Value: true } &&
            Driver("Denied", "signedDriverProvider") is { Value: null, ValueStatus: "NotAccessible" },
            "A declared signed flag does not supply a missing signer, date or denied provider");
        check(report.Observations.Single(item => item.Field == "signedDriverSampleStatus").Value is "Conflicting" &&
            Driver("Conflicting", "signedDriverMatch") is { Value: "Conflicting" } &&
            Driver("Conflicting", "signedDriverVersion") is { Value: null, ValueStatus: "Unresolved" } &&
            Driver("Conflicting", "state") is { Value: "Running" },
            "Conflicting records suppress their metadata without changing independent SCM runtime evidence");
        check(Driver("Contradictory", "driverReportedSigned") is { Value: null, ValueStatus: "Unresolved" } &&
            Driver("Contradictory", "driverReportedSigner") is { Value: null, ValueStatus: "Unresolved" } &&
            Driver("Contradictory", "signedDriverProvider") is { Value: null, ValueStatus: "Unresolved" } &&
            Driver("Contradictory", "signedDriverVersion") is { Value: "1.2.3.4" },
            "Invalid labels and contradictory signature data do not erase independently valid versions");
        check(Driver("Other", "signedDriverMatch") is { Value: "Unmatched" } &&
            Driver("Other", "driverReportedSigned") is { Value: null, ValueStatus: "NotCollected" } &&
            report.Observations.All(item => item.Entity != "driver:UnmatchedFixture" && item.Value is not "RAW PRIVATE LABEL"),
            "Unmatched records cannot contribute evidence to the sampled driver report");
        var excessive = await Sample(Enumerable.Repeat(new SignedObservation("Known", known),
            WindowsDriverCollector.MaximumSignedDriverRows + 1).ToArray());
        var invalid = await Sample([new("Known", known), new("invalid/path", known)]);
        check(excessive.Observations.Single(item => item.Field == "signedDriverSampleStatus").Value is "LimitExceeded" &&
            invalid.Observations.Single(item => item.Field == "signedDriverSampleStatus").Value is "InvalidEvidence" &&
            new[] { excessive, invalid }.All(result => result.Observations.All(item => item.Field != "signedDriverVersion")),
            "Invalid and excessive inputs lose only their signed-driver evidence");

        var inconsistent = await Sample(new MiscountedSignedRows(0, [new("Known", known)]));
        var underreported = await Sample(new MiscountedSignedRows(1,
            Enumerable.Repeat(new SignedObservation("Known", known),
                WindowsDriverCollector.MaximumSignedDriverRows + 1).ToArray()));
        var overreported = await Sample(new MiscountedSignedRows(2, [new("Known", known)]));
        var negative = await Sample(new MiscountedSignedRows(-1, []));
        check(inconsistent.Observations.Single(item => item.Field == "signedDriverSampleStatus").Value is "InvalidEvidence" &&
            overreported.Observations.Single(item => item.Field == "signedDriverSampleStatus").Value is "InvalidEvidence" &&
            negative.Observations.Single(item => item.Field == "signedDriverSampleStatus").Value is "InvalidEvidence" &&
            underreported.Observations.Single(item => item.Field == "signedDriverSampleStatus").Value is "LimitExceeded",
            "Actual enumeration limits and declared row counts are independently enforced");
        check(new[] { inconsistent, underreported, overreported, negative }.All(result =>
            result.Observations.All(item => item.Field != "signedDriverVersion") &&
            result.Observations.Any(item => item is { Entity: "driver:Known", Field: "state", Value: "Running" })),
            "Rejected signed-driver batches preserve independent SCM observations");
        var duplicate = await Sample([new("Known", known), new("KNOWN", known)]);
        check(duplicate.Observations.Single(item => item.Field == "signedDriverSampleStatus").Value is "Supplied",
            "Identical duplicate declarations do not imply conflicting coverage");
    }

    private sealed class MiscountedSignedRows(int count, SignedObservation[] rows) : IReadOnlyList<SignedObservation>
    {
        public int Count => count;
        public SignedObservation this[int index] => rows[index];
        public IEnumerator<SignedObservation> GetEnumerator() =>
            ((IEnumerable<SignedObservation>)rows).GetEnumerator();
        System.Collections.IEnumerator System.Collections.IEnumerable.GetEnumerator() => GetEnumerator();
    }

    private static void CheckApprovedDriverProvenance(Action<bool, string> check)
    {
        var scope = Guid.NewGuid();
        var snapshot = Guid.NewGuid();
        var driver = Guid.NewGuid();
        var otherDriver = Guid.NewGuid();
        var asOf = DateTimeOffset.Parse("2026-12-10T00:30:00Z");
        var installed = new SuppliedDriverProvenance(scope, snapshot, driver, asOf,
            DriverProvenanceSource.InstalledRecord, DriverProvenanceCoverage.Observed,
            "Fixture Publisher", new Version(1, 2, 3, 4), new DateOnly(2026, 12, 8));
        var declared = installed with { Source = DriverProvenanceSource.PackageDeclaration,
            Provider = "FIXTURE PUBLISHER", Version = new Version(1, 2, 3, 5) };
        Collection Project(params SuppliedDriverProvenance[] rows) =>
            ApprovedDriverProvenanceReport.Project(scope, snapshot, asOf.AddHours(-1), asOf, [driver], rows);
        static object? Value(Collection report, string field) => report.Observations.Single(item => item.Field == field).Value;

        var compared = Project(declared, installed, declared);
        check(compared.Status == RunStatus.Success && Value(compared, "providerComparison") is "Agrees" &&
            Value(compared, "versionComparison") is "Differs" && Value(compared, "declaredDateComparison") is "Agrees",
            "The same approved record yields independent provider, version and date comparisons with exact deduplication.");
        var partial = Project(installed, declared with { Provider = null, DeclaredDate = new DateOnly(2026, 12, 11) });
        check(partial.Status == RunStatus.Partial && Value(partial, "providerComparison") is "MissingField" &&
            Value(partial, "versionComparison") is "Differs" && Value(partial, "declaredDateComparison") is "InvalidField",
            "Missing provider and invalid date do not erase independently comparable version evidence.");
        var unavailable = Project(installed, declared with { Coverage = DriverProvenanceCoverage.AccessDenied,
            Provider = null, Version = null, DeclaredDate = null });
        var conflict = Project(installed, declared, declared with { Provider = "Conflicting publisher" });
        var foreign = Project(installed, declared with { Driver = otherDriver });
        check(Value(unavailable, "packageSourceCoverage") is "AccessDenied" &&
            Value(unavailable, "declaredDateComparison") is "NotComparable" &&
            Value(conflict, "packageSourceCoverage") is "Ambiguous" &&
            Value(foreign, "packageSourceCoverage") is "NotCollected",
            "Denied, conflicting and unrelated driver claims do not create package comparisons.");

        check(Value(conflict, "providerComparison") is "AmbiguousField" &&
            Value(conflict, "versionComparison") is "Differs" &&
            Value(conflict, "declaredDateComparison") is "Agrees",
            "A provider disagreement cannot erase comparable version or declaration date evidence.");
        var dated = Project(installed with { InstalledDate = new DateOnly(2026, 12, 9) },
            declared with { InstalledDate = new DateOnly(2026, 12, 7), Provider = "Invalid/field" });
        check(Value(dated, "installedDate") is "2026-12-09" &&
            Value(dated, "packageProviderCoverage") is "InvalidField" &&
            Value(dated, "declaredDateComparison") is "Agrees",
            "Actual supplied installed date is independent of declaration date, improper package install date and invalid provider.");
        var datedConflict = Project(installed with { InstalledDate = new DateOnly(2026, 12, 9) },
            installed with { InstalledDate = new DateOnly(2026, 12, 8) }, declared);
        check(Value(datedConflict, "installedDateCoverage") is "Ambiguous" &&
            datedConflict.Observations.All(item => item.Field != "installedDate") &&
            Value(datedConflict, "declaredDateComparison") is "Agrees",
            "Conflicting install dates cannot be reduced to the package declaration date.");
        var contaminated = Project(installed, declared, declared with { CapturedAt = asOf.AddHours(-2), Provider = "Stale" },
            declared with { Snapshot = Guid.NewGuid(), Version = new Version(3, 0) });
        check(contaminated.Status == RunStatus.Partial && Value(contaminated, "providerComparison") is "Agrees" &&
            Value(contaminated, "versionComparison") is "Differs",
            "Stale and foreign rows affect coverage without displacing good comparisons.");
        var separatelyBounded = ApprovedDriverProvenanceReport.ProjectSources(scope, snapshot, asOf.AddHours(-1), asOf, [driver],
            new(Enumerable.Repeat(installed, 257).ToArray(), [declared, installed]));
        check(separatelyBounded.ErrorCode == "DriverProvenanceLimit" &&
            Value(separatelyBounded, "installedSourceCoverage") is "SourceLimitExceeded" &&
            Value(separatelyBounded, "packageVersionCoverage") is "Present" &&
            Value(separatelyBounded, "versionComparison") is "NotComparable",
            "An oversized installed source and an injected wrong-source package row cannot erase the valid package field.");
        var outside = Project(installed, declared with { CapturedAt = asOf.AddMinutes(-11) });
        var stale = Project(installed, declared with { CapturedAt = asOf.AddHours(-2) });
        var oversize = Project(Enumerable.Repeat(declared, 257).ToArray());
        var invalidScope = ApprovedDriverProvenanceReport.Project(scope, snapshot, asOf, asOf, [driver, driver], []);
        string json = System.Text.Json.JsonSerializer.Serialize(compared);
        check(Value(outside, "providerComparison") is "OutsideComparisonWindow" &&
            Value(stale, "packageSourceCoverage") is "OutsideCaptureWindow" &&
            oversize.ErrorCode == "DriverProvenanceLimit" && invalidScope.Status == RunStatus.Skipped &&
            !json.Contains("Fixture Publisher", StringComparison.OrdinalIgnoreCase) &&
            new[] {scope, snapshot, driver}.All(id => !json.Contains(id.ToString(), StringComparison.OrdinalIgnoreCase)),
            "Time and row budgets fail closed and the comparison omits supplied values and internal identifiers.");
    }

    private static void CheckApprovedDeviceReport(Action<bool, string> check)
    {
        Guid scope = Guid.NewGuid(), snapshot = Guid.NewGuid(), device = Guid.NewGuid(), driver = Guid.NewGuid(), foreign = Guid.NewGuid();
        var now = new DateTimeOffset(2026, 12, 9, 20, 0, 0, TimeSpan.FromHours(3.5));
        var pair = new DriverDevicePair(device, driver);
        var deviceClass = new SuppliedDeviceClassSample(scope, snapshot, device, now,
            SuppliedDeviceEvidenceCoverage.Observed, SuppliedDeviceClass.StorageController);
        var link = new SuppliedDeviceDriverSample(scope, snapshot, pair, now.AddMinutes(-1),
            SuppliedDeviceEvidenceCoverage.Observed, true);
        Collection Project(SuppliedDeviceClassSample[] knownClasses, params SuppliedDeviceDriverSample[] knownLinks) =>
            ApprovedDriverDeviceReport.Project(scope, snapshot, now, [pair], knownClasses, knownLinks);
        Observation Get(Collection report, string field) => report.Observations.Single(item => item.Field == field);

        var valid = Project([deviceClass, deviceClass, deviceClass with { Device = foreign }],
            link, link, link with { Scope = foreign }, link with { Snapshot = foreign }, link with { Pair = new(device, foreign) });
        check(valid.Status == RunStatus.Success && Get(valid, "deviceClass").Value is "StorageController" &&
            Get(valid, "observedAssociation").Value is true && Get(valid, "comparisonStatus").Value is "ReportedLinked" &&
            valid.Observations.All(item => item.ObservedAtUtc.Offset == TimeSpan.Zero),
            "Only the approved exact device and driver association within one snapshot can correlate.");
        var limited = Project([deviceClass], link with { Coverage = SuppliedDeviceEvidenceCoverage.AccessDenied, Linked = null });
        var absent = Project([deviceClass], link with { Linked = false });
        check(limited.Status == RunStatus.Partial && Get(limited, "deviceClass").Value is "StorageController" &&
            Get(limited, "driverLinkCoverage").Value is "AccessDenied" &&
            !limited.Observations.Any(item => item.Field == "observedAssociation") &&
            absent.Status == RunStatus.Success && Get(absent, "comparisonStatus").Value is "ReportedNoAssociationForPair",
            "A denied association does not erase the class or become a negative observation.");
        var conflict = Project([deviceClass, deviceClass with { Class = SuppliedDeviceClass.Network }],
            link with { Coverage = SuppliedDeviceEvidenceCoverage.Unavailable });
        check(Get(conflict, "deviceClassCoverage").Value is "Ambiguous" &&
            Get(conflict, "driverLinkCoverage").Value is "InvalidEvidence" &&
            Get(Project([deviceClass], link with { ObservedAt = now.AddMinutes(-11) }), "comparisonStatus").Value is "OutsideComparisonWindow" &&
            Get(Project([deviceClass], link with { Pair = new(device, foreign) }), "driverLinkCoverage").Value is "NotCollected",
            "Conflicting class, malformed claim, stale evidence and foreign pair remain distinct.");
        var associationConflict = Project([deviceClass, deviceClass with { ObservedAt = now.AddTicks(1), Class = SuppliedDeviceClass.Network }],
            link, link with { Linked = false });
        check(Get(associationConflict, "deviceClass").Value is "StorageController" &&
            Get(associationConflict, "driverLinkCoverage").Value is "Ambiguous" &&
            associationConflict.Observations.All(item => item.Field != "observedAssociation"),
            "A valid class survives both a future conflicting class row and an ambiguous eligible association.");
        var sourceLimited = Project([deviceClass], Enumerable.Repeat(link, 257).ToArray());
        var validRepeat = Project([deviceClass, deviceClass with { ObservedAt = now.AddMinutes(-1) }],
            link, link with { ObservedAt = now.AddTicks(1), Linked = false },
            link with { Coverage = SuppliedDeviceEvidenceCoverage.AccessDenied });
        check(Get(sourceLimited, "driverLinkCoverage").Value is "SourceLimitExceeded" &&
            Get(sourceLimited, "deviceClass").Value is "StorageController" &&
            Get(validRepeat, "observedAssociation").Value is true &&
            Get(validRepeat, "deviceClass").ObservedAtUtc == now.ToUniversalTime(),
            "Oversize is isolated, while malformed and future repeats cannot shadow valid associations.");
        check(ApprovedDriverDeviceReport.Project(scope, snapshot, now, [pair, pair], [], []).Observations.Count == 0,
            "Duplicate pair approval is rejected before fixture projection.");

        var destination = Directory.CreateTempSubdirectory("emi-approved-device-driver-");
        try
        {
            var scan = new ScanReport("0.1.0", "0.1.0", Guid.NewGuid(), "fixture", "custom", now, now, valid.Status,
                [new(Guid.NewGuid(), new("26", "Drivers"), now, now, 0, valid)]);
            ReportWriter.Write(scan, destination);
            var validation = ReportValidator.LoadSnapshot(destination);
            string html = File.ReadAllText(Path.Combine(destination.FullName, "index.html"));
            string json = File.ReadAllText(Path.Combine(destination.FullName, "summary.json"));
            check(validation is { Validation.Valid: true, Classification: DataClassification.Restricted } &&
                html.Contains("driverLinkCoverage", StringComparison.Ordinal) && json.Contains("StorageController", StringComparison.Ordinal) &&
                new[] {scope, snapshot, device, driver, foreign}.All(id =>
                    !html.Contains(id.ToString("D"), StringComparison.OrdinalIgnoreCase) &&
                    !json.Contains(id.ToString("D"), StringComparison.OrdinalIgnoreCase)),
                "Standard reports preserve scoped class and association metadata without exposing input identities.");
        }
        finally { destination.Delete(recursive: true); }
    }
}
