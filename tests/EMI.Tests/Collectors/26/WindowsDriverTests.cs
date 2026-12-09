using EMI.Domain;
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
    internal static async Task RunAsync(Action<bool, string> check)
    {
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
        check(Driver("Conflicting", "signedDriverMatch") is { Value: "Conflicting" } &&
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
    }
}
