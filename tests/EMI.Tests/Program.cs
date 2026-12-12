using System.Security.Cryptography;
using System.Text.Json;
using EMI.Abstractions;
using EMI.Application;
using EMI.Domain;
using EMI.Reporting;

if (args is ["--verify-windows-time-zones"])
{
    await WindowsTimeTests.RunNativeWindowsZonesAsync((condition, message) =>
    {
        if (!condition)
            throw new InvalidOperationException(message);
    });
    Console.WriteLine("Windows named zones and daylight-saving transition fixtures verified.");
    return;
}


bool emitSummary = args is ["--emit-summary"];
bool reviewHtml = args is ["--emit-review-html"];
bool emitHtml = reviewHtml || args is ["--emit-html"];
bool emitFixture = emitSummary || emitHtml;
if (args.Length != 0 && !emitFixture)
    throw new ArgumentException("Expected no arguments, --emit-summary, or --emit-html.");

string? summaryFixture = null;
byte[]? htmlFixture = null;
const string unsafeText = "<script>alert(1)</script>";
const string providerSecret = "synthetic-provider-secret";
var descriptors = Catalog.ForProfile("quick");
var success = new Fixture(descriptors[0] with { Version = "fixture-version" }, _ => new Collection(RunStatus.Success, "Fixture scope",
[
    new Observation("fixture", "value", unsafeText, "Synthetic", DateTimeOffset.UtcNow),
    new Observation("fixture", "unknown", null, "Synthetic", DateTimeOffset.UtcNow, ValueStatus: "NotAccessible"),
    new Observation("fixture", "byteCount", 100L, "Synthetic", DateTimeOffset.UtcNow, "bytes"),
    new Observation("fixture", "available", false, "Synthetic", DateTimeOffset.UtcNow)
]));
var failure = new Fixture(descriptors[1], _ => throw new IOException(providerSecret));
var denied = new Fixture(descriptors[2], _ => throw new UnauthorizedAccessException(providerSecret));
var registry = new CollectorRegistry([denied, success, failure]);
var scanner = new Scanner(registry, TimeProvider.System);
Check(ReferenceEquals(registry.Find(success.Descriptor.Id), success), "Registry resolves a registered collector");
Check(registry.Find("40") is null, "A catalog entry alone does not register a collector");
RejectRegistration([success, success], "already registered");
RejectRegistration([new Fixture(new CollectorDescriptor("99", "Unknown"), _ =>
    throw new InvalidOperationException("Registration must not run a collector."))], "absent");

var report = await scanner.ScanAsync("fixture", "quick", descriptors, default);
Check(report.Status == RunStatus.Partial, "Incomplete plan reports Partial");
Check(report.Runs.Count == descriptors.Count && Catalog.All.Count == 40, "Every selected module is represented");
Check(report.Runs.Select(run => run.Collector.Id).SequenceEqual(descriptors.Select(module => module.Id)),
    "Scan order follows the plan regardless of registration order");
Check(report.Runs[0].Collector.Version == "fixture-version", "Report records the version of the executed collector");
Check(report.Runs[0].Result.Status == RunStatus.Success, "Fixture result preserved");
Check(report.Runs[1].Result is { Status: RunStatus.Failed, ErrorCode: "CollectorFailure" }, "Provider failure isolated");
Check(report.Runs[2].Result.Status == RunStatus.AccessDenied, "Read denial classified");
Check(report.Runs.Skip(3).All(run => run.Result.Status == RunStatus.NotSupported), "Pending coverage explicit");

var progressEvents = new List<ScanProgress>();
var progressPlan = descriptors.Take(2).ToArray();
var progressFixture = await scanner.ScanAsync("fixture", "custom", progressPlan, default, progressEvents.Add);
Check(progressEvents.SequenceEqual([
        new ScanProgress(0, 2, progressPlan[0].Name),
        new ScanProgress(1, 2, progressPlan[1].Name),
        new ScanProgress(2, 2, null)
    ]) && progressFixture.Runs[1].Result.Status == RunStatus.Failed,
    "Scan progress reports actual processed results, including unsuccessful collectors, without claiming success.");
var complete = await scanner.ScanAsync("fixture", "custom", [success.Descriptor], default);
Check(complete.Status == RunStatus.Success, "Successful plan reports Success");
var cancelled = await scanner.ScanAsync("fixture", "quick", descriptors, new CancellationToken(true));
Check(cancelled.Status == RunStatus.Cancelled &&
    cancelled.Runs.All(run => run.Result.Status == RunStatus.Cancelled), "Pre-cancelled plan does not collect");

var directory = Directory.CreateTempSubdirectory("emi-test-");
try
{
    Observation Finding(string id, string category, string status, string description) =>
        new("synthetic-config", "inference." + id, description, "Bounded configuration inference",
            report.CompletedAtUtc, Unit: category, ValueStatus: status, EvidenceType: "Inferred",
            Classification: DataClassification.Restricted);
    var dashboardFixture = emitHtml ? ReportDashboardTests.InventoryFixture(report with
    {
        Runs = [report.Runs[0] with
        {
            Result = report.Runs[0].Result with
            {
                Observations = [.. report.Runs[0].Result.Observations,
                    new Observation("synthetic-layout", "fixtureBidiText",
                        "گزارش آزمایشی " + new string('A', 360) + " v10.0 پایان",
                        "Synthetic fixture", report.CompletedAtUtc),
                    .. Enumerable.Range(1, 125).Select(i => new Observation("synthetic-large",
                        "fixtureRow", $"fixture large row {i:D3}", "Synthetic fixture",
                        report.CompletedAtUtc))]
            }
        }, .. report.Runs.Skip(1),
            .. Catalog.All.Where(module => !report.Runs.Any(run => run.Collector.Id == module.Id))
                .Select(module => new CollectorRun(Guid.NewGuid(), module, report.StartedAtUtc,
                    report.CompletedAtUtc, 0,
                    module.Id == "13" ? new Collection(RunStatus.Partial, "Synthetic configuration inference fixture",
                        [
                            Finding("T15", "Data handling", "HashLikeNotVerified", "Hash-like envelope"),
                            Finding("J20", "Data handling", "DeclaredHashedUnverified", "Hashing declaration"),
                            Finding("J01", "Diagnostics", "SignalObserved", "Verbose logging")
                        ]) : new Collection(RunStatus.NotSupported, "Synthetic navigation-only module", [])))]
    }) : report;
    ProjectReview? preview = reviewHtml ? new(@"D:\Demo", "CompletedWithinScope", [
        new(@"D:\Demo\settings.json", "Evaluated", [new("J12", "Detailed errors", "Synthetic"), new("J21", "Comment", "Synthetic", "Commented")], 70),
        new(@"D:\Demo\app.config", "Evaluated", [new("VX01", "Duration", "Synthetic", "ProfileMismatch")], 400),
        new(@"D:\Demo\empty.txt", "Empty", [], 0)
    ]) : null;
    ReportWriter.Write(dashboardFixture, directory, preview);
    string Read(string name) => File.ReadAllText(Path.Combine(directory.FullName, name));
    string summaryJson = Read("summary.json");
    if (emitSummary)
        summaryFixture = summaryJson;
    using var summary = JsonDocument.Parse(summaryJson);
    var observations = summary.RootElement.GetProperty("runs")[0].GetProperty("result").GetProperty("observations");
    Check(observations[0].GetProperty("value").GetString() == unsafeText, "Canonical JSON preserves values");
    Check(observations[1].GetProperty("value").ValueKind == JsonValueKind.Null &&
        observations[1].GetProperty("valueStatus").GetString() == "NotAccessible", "Unknown value has explicit status");
    var html = Read("index.html");
    if (emitHtml)
        htmlFixture = File.ReadAllBytes(Path.Combine(directory.FullName, "index.html"));
    Check(html.Contains("&lt;script&gt;") && !html.Contains(unsafeText), "Report escapes inspected values");
    Check(html.Contains("default-src 'none'"), "Offline dashboard forbids network resources");
    using var manifest = JsonDocument.Parse(Read("manifest.json"));
    Check(manifest.RootElement.GetProperty("scanId").GetGuid() == report.ScanId, "Manifest matches scan");
    var artifacts = manifest.RootElement.GetProperty("artifacts");
    Check(artifacts.GetArrayLength() == 2, "Manifest tracks both report artifacts");
    foreach (var artifact in artifacts.EnumerateArray())
    {
        string name = artifact.GetProperty("path").GetString()!;
        var bytes = File.ReadAllBytes(Path.Combine(directory.FullName, name));
        string hash = Convert.ToHexStringLower(SHA256.HashData(bytes));
        Check(artifact.GetProperty("sha256").GetString() == hash &&
            artifact.GetProperty("sizeBytes").GetInt32() == bytes.Length &&
            Read("checksums.sha256").Contains($"{hash}  {name}"), "Manifest and checksum file match written bytes");
    }
    Check(directory.EnumerateFiles().All(file => !File.ReadAllText(file.FullName).Contains(providerSecret)),
        "Provider exception text never appears in reports");
    CheckReportValidation(directory);
    var classificationBaseline = emitHtml ? directory.CreateSubdirectory("classification-baseline") : directory;
    if (emitHtml)
        ReportWriter.Write(report, classificationBaseline);
    CheckReportClassification(report, classificationBaseline);
}
finally
{
    directory.Delete(recursive: true);
}

await WindowsTimeTests.RunAsync(Check);
await WindowsOsTests.RunAsync(Check);
await ScannerBudgetTests.RunAsync(Check);
await WindowsRuntimeTests.RunAsync(Check);
ProfileTests.Run(Check);
OperationConsentTests.Run(Check);
await DiagnosticPayloadBoundaryTests.RunAsync(Check);
SnapshotCompatibilityTests.Run(Check);
SnapshotModuleCoverageTests.Run(Check);
await WindowsVolumeTests.RunAsync(Check);
await WindowsHardwareTests.RunAsync(Check);
await WindowsSoftwareTests.RunAsync(Check);
await SqlRegistrationTests.RunAsync(Check);
DataDrivePickerTests.Run(Check);
await WindowsServiceTests.RunAsync(Check);
await WindowsNetworkTests.RunAsync(Check);
await WindowsProcessTests.RunAsync(Check);
ProcessSamplingWindowTests.Run(Check);
await WindowsCertificateTests.RunAsync(Check);
await WindowsContextTests.RunAsync(Check);
await WindowsUpdateTests.RunAsync(Check);
await WindowsLicenseTests.RunAsync(Check);
await WindowsStartupTests.RunAsync(Check);
await WindowsScheduledTaskTests.RunAsync(Check);
await WindowsLocalGroupTests.RunAsync(Check);
await WindowsShareTests.RunAsync(Check);
ApplicationEventCountTests.Run(Check);
await WindowsDriverTests.RunAsync(Check);
await WindowsRemoteAccessTests.RunAsync(Check);
await WindowsSecurityPostureTests.RunAsync(Check);
await WindowsVirtualizationTests.RunAsync(Check);

StorageCapacityHealthTests.Run(Check);
ServiceHealthEvidenceTests.Run(Check);
RequiredModuleCoverageRuleTests.Run(Check);
SnapshotDriftOverviewTests.Run(Check);
StorageObservationAssessmentTests.Run(Check);
CollectorBudgetTests.Run(Check);
EvidenceGraphTests.Run(Check);
DiagnosticSeveritySummaryTests.Run(Check);
RecordedRestoreVerificationTests.Run(Check);
BackupScheduleHistoryTests.Run(Check);
RequiredServiceHealthTests.Run(Check);
ReportCoverageReadinessTests.Run(Check);
SnapshotDriftByModuleTests.Run(Check);
StorageHealthSummaryTests.Run(Check);
MemoryCapacityHealthTests.Run(Check);
ModuleCoverageCsvTests.Run(Check);
DiagnosticTimeWindowTests.Run(Check);
SnapshotTimelineTests.Run(Check);
ReportReviewSummaryTests.Run(Check);
DiagnosticSeverityTrendTests.Run(Check);
MemoryHealthSummaryTests.Run(Check);
SnapshotCadenceTests.Run(Check);
DiagnosticSeverityBudgetTests.Run(Check);
MemoryInstalledGapTests.Run(Check);
SnapshotCadencePolicyTests.Run(Check);
VulnerabilityAdvisoryMatcherTests.Run(Check);
DiagnosticSeverityRateTests.Run(Check);
CapacityEvidenceFreshnessTests.Run(Check);
SnapshotWindowCoverageTests.Run(Check);
ModuleCoverageTextTests.Run(Check);
ApplicationHostingHintsTests.Run(Check);
ApprovedApplicationRootCoverageTests.Run(Check);
ApplicationDeploymentEvidenceTests.Run(Check);
PackageEvidenceCoverageTests.Run(Check);
SnapshotDailyCoverageTests.Run(Check);
FileSignatureEvidenceTests.Run(Check);
DatabaseProviderCatalogTests.Run(Check);
IisTopologyCoverageTests.Run(Check);
LogSourceManifestTests.Run(Check);
ScanBudgetPolicyTests.Run(Check);
ConfigurationPresencePrecedenceTests.Run(Check);
ScopedConfigurationParsingTests.Run(Check);
ConfigurationSourceOwnershipTests.Run(Check);
await ScopedFileIdentityTests.RunAsync(Check);
await ScopedFileHashTests.RunAsync(Check);
await ApprovedStreamHashTests.RunAsync(Check);
await ScopedDriverDeviceTests.RunAsync(Check);
DatabaseProviderCoverageTests.Run(Check);
EventRetentionWindowTests.Run(Check);
AclEntryEvidenceTests.Run(Check);
ClockOffsetEvidenceTests.Run(Check);
PerformanceCounterWindowTests.Run(Check);
LocalProxyModeEvidenceTests.Run(Check);
BackupSoftwareServiceEvidenceTests.Run(Check);
LocalContainerEngineEvidenceTests.Run(Check);
FirewallProfilePolicyEvidenceTests.Run(Check);
MsixManifestSummaryTests.Run(Check);
IisAppPoolReadinessTests.Run(Check);
ScanBudgetAllocationTests.Run(Check);
EvidenceRelationshipTests.Run(Check);
HardTimeoutTests.Run(Check);
ComplianceRuleSetTests.Run(Check);
DiagnosticBucketCoverageTests.Run(Check);
ApplicationHealthReadinessTests.Run(Check);
ApplicationRuntimeComponentHealthTests.Run(Check);
ModuleCoverageJsonLinesTests.Run(Check);
SnapshotDriftPriorityTests.Run(Check);
ReportDashboardTests.Run(Check);
ModuleCoverageWorkbookTests.Run(Check);
ReportDashboardFilterTests.Run(Check);
EligibleWorkbookEvidenceTests.Run(Check);
CoverageWorkbookIntegrityTests.Run(Check);
WorkbookHardwareSheetTests.Run(Check);
ModuleCoverageFormatParityTests.Run(Check);
await ModuleCoverageFormatParityTests.RunScopedAsync(Check);
MemoryThresholdCoverageTests.Run(Check);
PackageEvidenceConsistencyTests.Run(Check);
NuGetArtifactEvidenceTests.Run(Check);
WorkbookCompatibilityTests.Run(Check);
ModuleDeliveryProgressTests.Run(Check);
ModuleProgressLedgerTests.Run(Check);
OperationAuditSummaryTests.Run(Check);
SnapshotCoverageTransitionsTests.Run(Check);
var resultWriter = emitFixture ? Console.Error : Console.Out;
resultWriter.WriteLine($"Passed {CheckCount.Value} assertions (scanner, fixture reports and integrity).");
if (emitSummary)
    Console.WriteLine(summaryFixture);
else if (emitHtml)
{
    // Keep the original UTF-8 bytes independent of the platform console code page.
    using var output = Console.OpenStandardOutput();
    output.Write(htmlFixture ?? throw new InvalidOperationException("Synthetic HTML fixture was not generated."));
}

static void CheckReportClassification(ScanReport original, DirectoryInfo directory)
{
    using var baseline = JsonDocument.Parse(File.ReadAllText(Path.Combine(directory.FullName, "manifest.json")));
    Check(baseline.RootElement.GetProperty("classification").GetString() == DataClassification.Internal,
        "An internal-only bundle retains its classification");

    var first = original.Runs[0];
    const string fixtureIp = "192.0.2.10";
    var observation = new Observation("network", "address", fixtureIp, "Synthetic", DateTimeOffset.UtcNow,
        Classification: DataClassification.Restricted);
    var modified = first with { Result = first.Result with { Observations = [.. first.Result.Observations, observation] } };
    var restricted = original with { Runs = [modified, .. original.Runs.Skip(1)] };
    var output = directory.CreateSubdirectory("restricted");
    ReportWriter.Write(restricted, output);

    using var manifest = JsonDocument.Parse(File.ReadAllText(Path.Combine(output.FullName, "manifest.json")));
    Check(manifest.RootElement.GetProperty("classification").GetString() == DataClassification.Restricted &&
        manifest.RootElement.GetProperty("artifacts").EnumerateArray().All(
            artifact => artifact.GetProperty("classification").GetString() == DataClassification.Restricted),
        "A single Restricted observation classifies the entire bundle and its data artifacts");

    using var summary = JsonDocument.Parse(File.ReadAllText(Path.Combine(output.FullName, "summary.json")));
    var observations = summary.RootElement.GetProperty("runs")[0].GetProperty("result").GetProperty("observations");
    var address = observations.EnumerateArray().Single(item => item.GetProperty("field").GetString() == "address");
    Check(address.GetProperty("classification").GetString() == DataClassification.Restricted &&
        address.GetProperty("value").GetString() == fixtureIp,
        "Restricted JSON observations retain the classification and the original value");
    var html = File.ReadAllText(Path.Combine(output.FullName, "index.html"));
    Check(html.Contains("Classification: Restricted") && html.Contains(fixtureIp) && ReportValidator.Validate(output).Valid,
        "HTML discloses classification and the resulting bundle still validates");
}

static void CheckReportValidation(DirectoryInfo directory)
{
    string PathTo(string name) => Path.Combine(directory.FullName, name);
    void Expect(string code) =>
        Check(ReportValidator.Validate(directory) == new ReportValidation(code == "Valid", code),
            $"Report validator returns {code}");

    Expect("Valid");

    var htmlPath = PathTo("index.html");
    byte[] originalHtml = File.ReadAllBytes(htmlPath);
    byte[] tamperedHtml = (byte[])originalHtml.Clone();
    tamperedHtml[0] ^= 1;
    File.WriteAllBytes(htmlPath, tamperedHtml);
    Expect("ArtifactHashMismatch");
    File.AppendAllText(htmlPath, "extra");
    Expect("ArtifactSizeMismatch");
    File.Delete(htmlPath);
    Expect("ReportReadFailed");
    File.WriteAllBytes(htmlPath, originalHtml);

    var checksumsPath = PathTo("checksums.sha256");
    var originalChecksums = File.ReadAllText(checksumsPath);
    File.WriteAllText(checksumsPath, "tampered");
    Expect("ChecksumListMismatch");
    File.WriteAllText(checksumsPath, originalChecksums);

    var manifestPath = PathTo("manifest.json");
    var originalManifest = File.ReadAllText(manifestPath);
    foreach (var alternative in new[] { "../index.html", "summary.json", "INDEX.HTML" })
    {
        File.WriteAllText(manifestPath, originalManifest.Replace("index.html", alternative, StringComparison.Ordinal));
        Expect("InvalidArtifactList");
    }
    File.WriteAllText(manifestPath, originalManifest.Replace("\"schemaVersion\": \"0.1.0\"", "\"schemaVersion\": \"9.0.0\"", StringComparison.Ordinal));
    Expect("UnsupportedSchema");
    File.WriteAllText(manifestPath, "{ malformed");
    Expect("InvalidManifest");
    File.WriteAllText(manifestPath, new string(' ', 16 * 1024 * 1024 + 1));
    Expect("InvalidReportFile");
    File.WriteAllText(manifestPath, originalManifest);

    if (OperatingSystem.IsLinux())
    {
        File.Delete(htmlPath);
        File.CreateSymbolicLink(htmlPath, PathTo("summary.json"));
        Expect("InvalidReportFile");
        File.Delete(htmlPath);
        File.WriteAllBytes(htmlPath, originalHtml);
    }
    Expect("Valid");
}

static void RejectRegistration(ICollector[] registrations, string expectedMessage)
{
    try
    {
        _ = new CollectorRegistry(registrations);
    }
    catch (ArgumentException error) when (error.Message.Contains(expectedMessage, StringComparison.Ordinal))
    {
        CheckCount.Value++;
        return;
    }
    throw new InvalidOperationException("Expected invalid collector registration to be rejected.");
}

static void Check(bool condition, string description)
{
    if (!condition)
        throw new InvalidOperationException(description);
    CheckCount.Value++;
}

sealed class Fixture(CollectorDescriptor descriptor, Func<CancellationToken, Collection> collect) : ICollector
{
    public CollectorDescriptor Descriptor => descriptor;
    public Task<Collection> CollectAsync(CancellationToken cancellationToken) =>
        Task.FromResult(collect(cancellationToken));
}

static class CheckCount
{
    public static int Value { get; set; }
}
