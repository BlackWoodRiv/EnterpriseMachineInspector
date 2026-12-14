using EMI.Application.Analysis;
using EMI.Infrastructure.Windows.Collectors;
using EMI.Infrastructure.Windows.Security;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using EMI.Domain;
using EMI.Reporting;

internal static class ReportDashboardTests
{
    internal static ScanReport InventoryFixture(ScanReport value)
    {
        const long GiB = 1L << 30;
        Observation O(string entity, string field, object? datum, string status = "Present") =>
            new(entity, field, datum, "Synthetic inventory evidence", value.CompletedAtUtc, ValueStatus: status);
        Collection Fixture(string id) => id switch
        {
            "03" => new(RunStatus.Partial, "Synthetic hardware", [
                O("cpu:0", "modelName", "EMI Fixture CPU <synthetic>"),
                O("cpu", "systemPhysicalCoreCount", 8),
                O("cpu", "systemActiveLogicalProcessors", 16U),
                O("memory", "installedPhysical", (ulong)(32 * GiB)),
                O("memory", "usablePhysical", 31 * GiB),
                O("memory", "availablePhysical", 17 * GiB)
            ]),
            "04" => new(RunStatus.Partial, "Synthetic storage", [
                O("storage:driveLetters", "listedDriveLetterCount", 3),
                O("storage:fixedDriveLetters", "fixedDriveLettersSampled", 2),
                O("storage:driveLetter:C", "listedDriveLetter", "C:"), O("storage:driveLetter:C", "listedDriveType", "Fixed"),
                O("storage:driveLetter:D", "listedDriveLetter", "D:"), O("storage:driveLetter:D", "listedDriveType", "Removable"),
                O("storage:driveLetter:E", "listedDriveLetter", "E:"), O("storage:driveLetter:E", "listedDriveType", "Fixed"),
                O(@"C:\", "fileSystem", "NTFS"), O(@"C:\", "capacity", 512 * GiB), O(@"C:\", "free", 128 * GiB),
                O(@"C:\", "capacityEvidence", "Comparable"),
                O(@"E:\", "capacity", 128 * GiB), O(@"E:\", "free", null, "NotAccessible"),
                O(@"E:\", "capacityEvidence", "Incomplete")
            ]),
            "40" => new(RunStatus.AccessDenied, "Synthetic denied status for the report legend", []),
            "19" => new(RunStatus.Partial, "Synthetic scoped data inventory", [
                new("fileSystem.dataScope.1", "dataInventoryCoverage", "PartialCoverage",
                    "Scoped non-Windows volume metadata", value.CompletedAtUtc, Classification: DataClassification.Restricted),
                new("fileSystem.dataScope.1", "observedFileCount", 321,
                    "Scoped non-Windows volume metadata", value.CompletedAtUtc, Classification: DataClassification.Restricted),
                new("fileSystem.dataScope.1", "observedFolderCount", 27,
                    "Scoped non-Windows volume metadata", value.CompletedAtUtc, Classification: DataClassification.Restricted)
            ]),
            "06" => new(RunStatus.Partial, "Synthetic network", [
                O("network:coverage", "sampledAdapters", 2),
                O("network:coverage", "sampledIpv4UnicastAddresses", 28),
                O("network:coverage", "sampledIpv6UnicastAddresses", 1),
                O("adapter:synthetic", "name", "Fixture Ethernet"),
                O("adapter:synthetic", "interfaceType", "Ethernet"),
                O("adapter:no-address", "name", "Fixture disconnected"),
                O("adapter:no-address", "operationalStatus", "Down"),
                O("adapter:synthetic", "operationalStatus", "Up"),
                O("adapter:synthetic", "linkSpeed", 1_000_000_000L),
                O("adapter:synthetic", "ipv4DhcpEnabled", true),
                O("adapter:synthetic/unicast/2001:db8::1", "address", "2001:db8::1"),
                O("adapter:synthetic/unicast/2001:db8::1", "prefixLength", 64),
                .. Enumerable.Range(1, 28).SelectMany(i => new[]
                {
                    O($"adapter:synthetic/unicast/192.0.2.{i}", "address", $"192.0.2.{i}"),
                    O($"adapter:synthetic/unicast/192.0.2.{i}", "prefixLength", 24)
                })
            ]),
            _ => throw new ArgumentOutOfRangeException(nameof(id))
        };
        return value with { Runs = value.Runs.Select(run => run.Collector.Id is "03" or "04" or "06" or "19" or "40"
            ? run with { Result = Fixture(run.Collector.Id) } : run).ToArray() };
    }

    internal static void Run(Action<bool, string> check)
    {
        var time = new DateTimeOffset(2026, 12, 9, 8, 15, 0, TimeSpan.FromHours(2));
        var hostile = "<script>alert(1)</script>";
        var mixedText = "گزارش نمونه / Example " + new string('x', 180);
        var runs = new[]
        {
            Run("01", "System overview", new(RunStatus.Success, "Three observed fixture values.",
            [
                new("host", "Mixed label", mixedText, "System fixture", time,
                    Classification: DataClassification.Restricted),
                new("host", "Escaping", hostile, "Synthetic fixture", time),
                new("host", "Count", 100L, "Synthetic fixture", time, "bytes")
            ])),
            Run("02", "Application fixture", new(RunStatus.Partial, "One source is unavailable.",
            [
                new("application", "Version", null, "Synthetic fixture", time, ValueStatus: "NotAccessible")
            ])),
            Run("03", "Restricted input", new(RunStatus.AccessDenied, "Read permission missing.", [], "FixtureDenied")),
            Run("04", "Pending module", new(RunStatus.NotSupported, "No collector installed.", []))
        };
        var report = new ScanReport("0.1.0", "test", Guid.NewGuid(), "fixture-machine", "Fixture / نمونه",
            time, time, RunStatus.Partial, runs);
        var directory = Directory.CreateTempSubdirectory("emi-dashboard-");
        var empty = Directory.CreateTempSubdirectory("emi-dashboard-empty-");
        var findings = Directory.CreateTempSubdirectory("emi-dashboard-findings-");
        var data = Directory.CreateTempSubdirectory("emi-dashboard-data-");
        try
        {
            ReportWriter.Write(report, directory);
            const string logDirectory = "logs.approvedDirectory", logComparison = "logs.approvedDirectoryConfiguration";
            Observation Log(string entity, string field, object value) => new(entity, field, value, "Synthetic log fixture",
                time, Classification: DataClassification.Restricted);
            var logRows = new[]
            {
                Log(logDirectory, "directoryCoverage", "EntryLimitReached"),
                Log(logDirectory, "observedEntryCount", 256),
                Log(logDirectory, "declaredDirectoryCategory", "Rolled"),
                Log(logDirectory, "rolledCandidateCount", 2),
                Log(logDirectory, "baseLogNameInRolledDirectoryCount", 1),
                Log(logComparison, "observedFileSinkLiteralMatchCount", 3),
                Log(logComparison, "observedSerilogFileSinkLiteralMatchCount", 1),
                Log(logComparison, "observedSerilogAuditLiteralMatchCount", 0),
                Log(logComparison, "declaredNLogFileTargetCount", 7),
                Log(logComparison, "declaredNLogAsyncFileTargetCount", 3),
                Log(logComparison, "observedNLogFileTargetLiteralMatchCount", 2),
                Log(logComparison, "fileSinkRelativeNameHintCount", 4)
            };
            Observation ExactLog(string field, object value) => new("logs.approvedSources", field, value,
                "Scoped supplied log-source metadata", time, Classification: DataClassification.Restricted);
            string LogHtml(string coverage)
            {
                var target = Directory.CreateTempSubdirectory("emi-log-comparison-");
                try
                {
                    var run = Run("16", "Application logs", new(RunStatus.Partial, "Synthetic log evidence",
                        [.. logRows, Log(logComparison, "directoryConfigurationCoverage", coverage),
                            ExactLog("sourceCoverage", "Partial"), ExactLog("approvedSourceCount", 3),
                            ExactLog("metadataUnavailableSourceCount", 1), ExactLog("unobservedSourceCount", 0),
                            ExactLog("expiredSourceCount", 0), ExactLog("clockRejectedSourceCount", 2),
                            ExactLog("deniedSourceCount", 2), ExactLog("deniedSourceCount", 1)]));
                    ReportWriter.Write(report with { Runs = [run] }, target);
                    return File.ReadAllText(Path.Combine(target.FullName, "index.html"));
                }
                finally { target.Delete(recursive: true); }
            }
            var logHtml = LogHtml("ComparedWithinPartialDirectory");
            var expiredLogHtml = LogHtml("ComparisonApprovalExpired");
            check(logHtml.Contains("Approved exact log sources") &&
                logHtml.Contains("Overall source coverage</th><td>Partial</td>") &&
                logHtml.Contains("Metadata unavailable</th><td>1</td>") &&
                logHtml.Contains("Approval expired (total)</th><td>0</td>") &&
                logHtml.Contains("Clock moved backwards: evidence withheld</th><td>2</td>") &&
                logHtml.Contains("Not observed</th><td>0</td>") &&
                logHtml.Contains("Access denied</th><td>Not recorded</td>") &&
                logHtml.Contains("Approved log directory evidence") &&
                logHtml.Contains("Partial: directory entry limit reached") &&
                logHtml.Contains("Rollover filename candidates</th><td>2</td>") &&
                logHtml.Contains("Plain log names in the declared rollover directory</th><td>1</td>") &&
                logHtml.Contains("Active file declarations matched</th><td>3</td>") &&
                logHtml.Contains("Archive declarations matched</th><td>Not recorded</td>") &&
                expiredLogHtml.Contains("Not compared: approval expired") &&
                expiredLogHtml.Contains("Directory entries observed</th><td>256</td>") &&
                logHtml.Contains("Serilog regular file exact matches</th><td>1</td>") &&
                logHtml.Contains("Serilog audit file exact matches</th><td>0</td>") &&
                logHtml.Contains("NLog active file exact matches</th><td>2</td>") &&
                logHtml.Contains("log4net appender exact matches</th><td>Not recorded</td>") &&
                logHtml.Contains("Active file relative name hints</th><td>4</td>") &&
                logHtml.Contains("Archive relative name hints</th><td>Not recorded</td>") &&
                !expiredLogHtml.Contains("Active file declarations matched</th>") &&
                logHtml.Contains("NLog file declarations</th><td>7</td>") &&
                logHtml.Contains("NLog async file declarations (subset)</th><td>3</td>") &&
                logHtml.Contains("Serilog regular file declarations</th><td>Not recorded</td>") &&
                !expiredLogHtml.Contains("NLog file declarations</th>") &&
                !expiredLogHtml.Contains("NLog active file exact matches</th>") &&
                !expiredLogHtml.Contains("Active file relative name hints</th>"),
                "Dashboard separates directory observations and approved comparison; missing counts never imply zero.");
            var iisDirectory = Directory.CreateTempSubdirectory("emi-iis-correlation-");
            try
            {
                var window = new ApprovedIisLogWindow(Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(),
                    Guid.NewGuid(), time.AddMinutes(-5), time);
                var topology = new SuppliedIisTopologyLink(window.Scope, window.Snapshot, window.Site, window.Pool,
                    window.LogSource, window.Start, SuppliedIisTopologyAssociation.Declared);
                var worker = new SuppliedIisRuntimeSample(window.Scope, window.Snapshot, window.Pool,
                    window.Start, IisWorkerSample.NoWorkerObserved);
                var completeLog = new SuppliedIisLogWindow(window, new(LogAccessAttempt.Readable,
                    LogFormatEvidence.Supported, LogWindowEvidence.Complete, 0));
                Collection complete = ApprovedIisLogWindowReport.Project(window, time, topology, worker, completeLog);
                Collection partial = ApprovedIisLogWindowReport.Project(window, time, topology, worker, completeLog with
                    { Coverage = completeLog.Coverage with { Window = LogWindowEvidence.Partial, ObservedRecords = 2 } });
                ReportWriter.Write(report with { Runs = [Run("11", "IIS", complete), Run("11", "IIS", partial)] }, iisDirectory);
                string iisHtml = File.ReadAllText(Path.Combine(iisDirectory.FullName, "index.html"));
                check(iisHtml.Contains("Approved IIS log and worker evidence") &&
                    iisHtml.Contains("Complete-window records</th><td>0</td>") &&
                    iisHtml.Contains("Complete-window records</th><td>Not recorded</td>") &&
                    iisHtml.Contains("Partial-sample records (not a window total)</th><td>2</td>") &&
                    iisHtml.Contains("Correlation basis</th><td>Supplied evidence only</td>") &&
                    iisHtml.Contains("Correlation basis</th><td>Missing comparable evidence</td>") &&
                    !iisHtml.Contains(window.LogSource.ToString(), StringComparison.OrdinalIgnoreCase),
                    "The IIS dashboard keeps complete zero, positive partial coverage and corroboration separate without source identifiers.");
            }
            finally { iisDirectory.Delete(recursive: true); }
            const string softwareSource = "Bounded uninstall registrations across sampled registry views";
            var softwareDirectory = Directory.CreateTempSubdirectory("emi-software-scope-");
            try
            {
                Observation Registry(string scope, string field, int value) =>
                    new("software:" + scope, field, value, softwareSource, time);
                Observation RegistryView(string view, string field, object value, string status = "Present")
                {
                    string source = $@"Registry:{view}\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall";
                    return new(source, field, value, source, time, ValueStatus: status);
                }
                var softwareRun = Run("08", "Installed software", new(RunStatus.Partial, "Synthetic registry evidence", [
                    RegistryView("HKLM (64-bit view)", "registryViewOutcome", "ReadError"),
                    RegistryView("HKLM (64-bit view)", "registrationSampleCoverage", "Partial"),
                    RegistryView("HKLM (64-bit view)", "sampledRegistrations", 2, "Partial"),
                    RegistryView("HKLM (32-bit view)", "registryViewOutcome", "EnumerationCompleted"),
                    RegistryView("HKLM (32-bit view)", "registrationSampleCoverage", "Complete"),
                    RegistryView("HKLM (32-bit view)", "sampledRegistrations", 0),
                    RegistryView("HKCU", "registryViewOutcome", "SourceKeyNotOpened"),
                    RegistryView("HKCU", "registrationSampleCoverage", "NotCollected"),
                    RegistryView("HKCU", "sampledRegistrations", 99),
                    Registry("machine", "registryViewCount", 3),
                    Registry("machine", "registryCompleteViewCount", 1),
                    Registry("machine", "registryIncompleteViewCount", 1),
                    Registry("machine", "registryDeniedAfterEvidenceViewCount", 0),
                    Registry("machine", "registryReadErrorAfterEvidenceViewCount", 1),
                    Registry("machine", "registryDeniedBeforeEvidenceViewCount", 1),
                    Registry("currentUser", "registryViewCount", 1),
                    Registry("currentUser", "registryCompleteViewCount", 0),
                    Registry("currentUser", "registryIncompleteViewCount", 0),
                    Registry("currentUser", "registryIncompleteViewCount", 1),
                    Registry("currentUser", "registryNotOpenedViewCount", 1),
                    new("software.currentUserAppx", "packageCoverage", "Observed",
                        "Local Get-AppxPackage, current user, Main/Framework/Resource/Bundle/Optional", time),
                    new("software.currentUserAppx", "registeredPackageCount", 0,
                        "Local Get-AppxPackage, current user, Main/Framework/Resource/Bundle/Optional", time),
                    new("software.optionalFeatures", "featureCoverage", "InterruptedAccessDenied",
                        "Local Win32_OptionalFeature name and install state", time),
                    new("software.optionalFeatures", "sampledFeatureCount", 2,
                        "Local Win32_OptionalFeature name and install state", time, ValueStatus: "Partial"),
                    new("software.approvedPortableMarkers", "evidenceCoverage", "OutsideCaptureWindow",
                        "Attributes-only check of explicitly approved local executable markers", time),
                    new("software.approvedPortableMarkers", "sampledMarkerCount", 99,
                        "Attributes-only check of explicitly approved local executable markers", time)
                ]));
                const string appxEntity = "software.currentUserAppx";
                const string appxSource = "Local Get-AppxPackage, current user, Main/Framework/Resource/Bundle/Optional";
                Observation Appx(string field, object value) => new(appxEntity, field, value, appxSource, time);
                Observation[] split = [
                    Appx("packageCoverage", "Observed"), Appx("registeredPackageCount", 3),
                    Appx("registeredX86PackageCount", 0), Appx("registeredX64PackageCount", 2),
                    Appx("registeredArmPackageCount", 0), Appx("registeredArm64PackageCount", 1),
                    Appx("registeredNeutralPackageCount", 0), Appx("registeredOtherArchitecturePackageCount", 0)
                ];
                var verifiedSplit = Run("08", "Installed software", new(RunStatus.Partial, "Synthetic AppX", split));
                var inconsistentSplit = Run("08", "Installed software", new(RunStatus.Partial, "Inconsistent AppX",
                    [.. split.Where(x => x.Field != "registeredX64PackageCount"), Appx("registeredX64PackageCount", 99)]));
                ReportWriter.Write(report with { Runs = [softwareRun, verifiedSplit, inconsistentSplit] }, softwareDirectory);
                string registryHtml = File.ReadAllText(Path.Combine(softwareDirectory.FullName, "index.html"));
                check(registryHtml.Contains("Uninstall registry coverage by scope") &&
                    registryHtml.Contains("Complete views</th><td>1</td><td>0</td>") &&
                    registryHtml.Contains("Incomplete views with evidence</th><td>1</td><td>Not recorded</td>") &&
                    registryHtml.Contains("Access denied after partial evidence</th><td>0</td><td>Not recorded</td>") &&
                    registryHtml.Contains("Read error after partial evidence</th><td>1</td><td>Not recorded</td>") &&
                    registryHtml.Contains("Access denied before evidence</th><td>1</td><td>Not recorded</td>"),
                    "Software scope grid distinguishes explicit zero from missing or conflicting coverage.");
                check(registryHtml.Contains("Uninstall registry evidence by view") &&
                    registryHtml.Contains("Machine (64-bit view)</th><td>Read error after partial evidence</td><td>Partial sample</td><td>2</td>") &&
                    registryHtml.Contains("Machine (32-bit view)</th><td>Enumeration completed</td><td>Complete</td><td>0</td>") &&
                    registryHtml.Contains("Current user</th><td>Source key not opened</td><td>No usable sample</td><td>Not recorded</td>"),
                    "Per-view registry provenance retains complete zero and partial counts, but rejects a count for an unopened view.");
                check(Regex.Matches(registryHtml, "<caption>AppX / MSIX registrations by architecture").Count == 1 &&
                    Regex.Matches(registryHtml, "architecture split not verified").Count == 2 &&
                    registryHtml.Contains("x86</th><td>0</td>") &&
                    registryHtml.Contains("x64</th><td>2</td>") &&
                    !registryHtml.Contains("x64</th><td>99</td>"),
                    "AppX architecture appears only for a complete consistent partition; total-only and inconsistent evidence stays separate.");
                check(registryHtml.Contains("Optional software source coverage") &&
                    registryHtml.Contains("AppX / MSIX (current user)</th><td>Observed</td><td>0</td>") &&
                    registryHtml.Contains("Windows optional features</th><td>Partial: access denied</td><td>2</td>") &&
                    registryHtml.Contains("Approved portable markers</th><td>Outside approval window</td><td>Not recorded</td>"),
                    "Optional source coverage retains valid zero and partial counts without accepting expired counts.");
            }
            finally { softwareDirectory.Delete(recursive: true); }


            string html = File.ReadAllText(Path.Combine(directory.FullName, "index.html"));
            check(html.Contains("Classification: Restricted") &&
                html.Contains("<dt>Recorded modules</dt><dd>4</dd>") &&
                html.Contains("<dt>Success</dt><dd>1</dd>") &&
                html.Contains("<dt>Partial</dt><dd>1</dd>") &&
                html.Contains("<dt>Denied</dt><dd>1</dd>") &&
                html.Contains("<dt>Unsupported</dt><dd>1</dd>") &&
                html.Contains("<dt>Failed</dt><dd>0</dd>"), "Dashboard: canonical classification and status counts");
            check(html.Contains("class=\"skip-link\" href=\"#report-main\"") &&
                html.Contains("<main id=\"report-main\"") && html.Contains("aria-labelledby=\"navigation-heading\"") &&
                Enumerable.Range(1, runs.Length).All(i => html.Contains($"href=\"#module-{i}\"") &&
                    html.Contains($"<details class=\"module\"><summary id=\"module-{i}\" tabindex=\"0\">")) &&
                Regex.Matches(html, "<details[^>]*>").Count == runs.Length &&
                Regex.Matches(html, "Back to module navigation").Count == runs.Length + 1,
                "Dashboard: keyboard skip and native jump targets leave every disclosure initially closed");
            check(html.Contains("aria-label=\"Report sections\"") &&
                html.Contains("href=\"#execution-coverage\" aria-describedby=\"execution-coverage-scope\">Execution coverage") &&
                html.Contains("href=\"#findings-heading\" aria-describedby=\"findings-availability-note\">Findings availability") &&
                html.Contains("id=\"execution-coverage\" tabindex=\"-1\" aria-describedby=\"execution-coverage-scope\"") &&
                html.Contains("id=\"findings-heading\" tabindex=\"-1\" aria-describedby=\"findings-availability-note\"") &&
                html.Contains("Modules absent from this report are not counted. Missing, denied, or unsupported evidence is not a finding.") &&
                Regex.Matches(html, "id=\"execution-coverage-scope\"").Count == 1 &&
                Regex.Matches(html, "id=\"findings-availability-note\"").Count == 1 &&
                html.Contains("This inventory report does not evaluate findings, severity, or compliance.") &&
                html.Contains("id=\"executive-brief\"") &&
                html.Contains("1 complete · 1 partial · 2 without a successful or partial result") &&
                html.Contains("What should I review next?") &&
                html.Contains("Access was denied. The unavailable data was not assessed") &&
                html.Contains("This collection method was unavailable.") && html.Contains("class=\"report-icon\" viewBox=\"0 0 24 24\"") &&
                html.Contains("No configuration rule matches were recorded."),
                "Dashboard: findings availability is separate from execution coverage and makes no health claim");
            check(html.Contains("<bdi dir=\"auto\">") && html.Contains("Example ") &&
                html.Contains("&lt;script&gt;") && !html.Contains(hostile),
                "Dashboard: untrusted mixed-direction content is isolated and escaped, never executable");
            check(html.Contains("<caption id=\"evidence-caption-1\">Recorded observations</caption>") && html.Contains("<th scope=\"col\">Value</th>") &&
                html.Contains("tabindex=\"0\" role=\"region\" aria-labelledby=\"evidence-caption-1 module-1\"") && html.Contains("NotAccessible") &&
                html.Contains("<th scope=\"col\">Value status</th>") && html.Contains("<th scope=\"col\">Source and provenance</th>") &&
                html.Contains("FixtureDenied") && html.Contains("datetime=\"2026-12-09T06:15:00.0000000+00:00\""),
                "Dashboard: observations show provenance, UTC, and unavailable evidence explicitly");
            var style = Regex.Match(html, "<style>(?<body>.*?)</style>", RegexOptions.Singleline);
            string cssHash = Convert.ToBase64String(SHA256.HashData(Encoding.UTF8.GetBytes(style.Groups["body"].Value)));
            check(style.Success && html.Contains("default-src 'none'; base-uri 'none'; form-action 'none'") &&
                html.Contains($"style-src 'sha256-{cssHash}'") && !html.Contains("unsafe-inline") &&
                style.Groups["body"].Value.Contains("@media print"), "Dashboard: offline hashed stylesheet and print declarations");
            using var json = JsonDocument.Parse(File.ReadAllBytes(Path.Combine(directory.FullName, "summary.json")));
            using var manifest = JsonDocument.Parse(File.ReadAllBytes(Path.Combine(directory.FullName, "manifest.json")));
            check(json.RootElement.GetProperty("runs")[0].GetProperty("result").GetProperty("observations")[0]
                .GetProperty("value").GetString() == mixedText &&
                manifest.RootElement.GetProperty("artifacts").GetArrayLength() == 2 &&
                manifest.RootElement.GetProperty("classification").GetString() == "Restricted" &&
                ReportValidator.Validate(directory).Valid, "Dashboard: canonical JSON, hashes, and classification are preserved");

            check(Regex.Matches(html, "class=\"evidence-controls screen-only\" hidden role=\"group\"").Count == 2 &&
                html.Contains("Value status<select id=\"evidence-status-1\" aria-controls=\"evidence-table-1\">") &&
                html.Contains("<option value=\"NotAccessible\">NotAccessible</option>") &&
                html.Contains("<tr data-value-status=\"NotAccessible\">") &&
                html.Contains("<span class=\"value-unavailable\">Not recorded</span>") &&
                !html.Contains("<button type=\"button\" data-evidence-next>"),
                "Dashboard: compact evidence has accessible local filters and explicit null/status without paging");
            var inventory = Directory.CreateTempSubdirectory("emi-dashboard-inventory-");
            try
            {
                var synthetic = InventoryFixture(report with { Runs = [
                    Run("03", "Hardware", new(RunStatus.Partial, "Synthetic", [])),
                    Run("04", "Storage", new(RunStatus.Partial, "Synthetic", [])),
                    Run("06", "Network", new(RunStatus.Partial, "Synthetic", []))
                ] });
                ReportWriter.Write(synthetic, inventory);
                string rendered = File.ReadAllText(Path.Combine(inventory.FullName, "index.html"));
                check(rendered.Contains("EMI Fixture CPU &lt;synthetic&gt;") && rendered.Contains("32 GiB") &&
                    rendered.Contains("512 GiB") && rendered.Contains("384 GiB") &&
                    rendered.Contains("75% used") && rendered.Contains("192.0.2.28") &&
                    rendered.Contains("2001:db8::1") && !rendered.Contains("EMI Fixture CPU <synthetic>") &&
                    Regex.Matches(rendered, "Used capacity percent").Count == 1 &&
                    rendered.Contains("Not comparable") && ReportValidator.Validate(inventory).Valid,
                    "Dashboard: present typed measurements populate safe cards and grids; denied and list-only drives have no usage chart");
            }
            finally
            {
                inventory.Delete(true);
            }
            var inference = new Observation("fixture", "inference.T15", "Hash-like envelope; not verified",
                "Bounded configuration inference", time, Unit: "Data handling", ValueStatus: "HashLikeNotVerified",
                EvidenceType: "Inferred", Classification: DataClassification.Restricted);
            var unverifiedInput = inference with { Unit = "Fixture <script>", ValueStatus = "x<bad>" };
            var basis = inference with { Field = "inferenceBasis.T15", Value = "Text rule: matched a <synthetic> envelope shape.",
                ValueStatus = "Present", Unit = null };
            ReportWriter.Write(report with { Runs = [Run("13", "Inference", new(RunStatus.Partial, "Fixture",
                [inference, unverifiedInput, basis]))] }, findings);
            string findingsHtml = File.ReadAllText(Path.Combine(findings.FullName, "index.html"));
            check(!html.Contains("id=\"finding-filters\"", StringComparison.Ordinal) &&
                findingsHtml.Contains("id=\"finding-filters\" class=\"evidence-controls screen-only\" hidden") &&
                findingsHtml.Contains("id=\"finding-count\" class=\"filter-feedback\" role=\"status\" aria-live=\"polite\"") &&
                findingsHtml.Contains("data-finding-category=\"Data handling\" data-finding-evidence=\"HashLikeNotVerified\"") &&
                findingsHtml.Contains("Fixture &lt;script&gt;") && findingsHtml.Contains("x&lt;bad&gt;") &&
                findingsHtml.Contains("How it was inferred") &&
                findingsHtml.Contains("2 configuration rule matches were recorded.") &&
                findingsHtml.Contains("<a href=\"#module-1\">Module <bdi dir=\"auto\">13</bdi></a>") &&
                findingsHtml.Contains("matched a &lt;synthetic&gt; envelope shape") &&
                !findingsHtml.Contains("Fixture <script>") && !findingsHtml.Contains("x<bad>") &&
                ReportValidator.Validate(findings).Valid,
                "Finding controls are conditional, announced, escaped and remain outside the canonical report schema.");
            Observation DataRow(int index, string field, object value) => new(
                $"fileSystem.dataScope.{index}", field, value, "Scoped non-Windows volume metadata", time,
                Classification: DataClassification.Restricted);
            ReportWriter.Write(report with
            {
                Runs = [Run("19", "File system", new(RunStatus.Partial, "Synthetic approved scopes",
                [
                    DataRow(1, "dataInventoryCoverage", "PartialCoverage"), DataRow(1, "entryBudget", 20000),
                    DataRow(1, "depthBudget", 12), DataRow(1, "examinedEntryCount", 20000),
                    DataRow(1, "observedFileCount", 18000), DataRow(1, "observedFolderCount", 2000),
                    DataRow(1, "entryLimitReached", true), DataRow(1, "inferredFileBackupCount", 3),
                    DataRow(1, "selectedDriveLetter", "D:"),
                    DataRow(1, "directoryCandidateBudget", 256), DataRow(1, "directoryRetainedFileBudget", 64),
                    DataRow(1, "candidateEntriesExamined", 20000), DataRow(1, "knownOmittedFileCount", 89),
                    DataRow(1, "saturatedDirectoryCandidateWindowCount", 4), DataRow(2, "selectedDriveLetter", @"C:\PrivatePathCanary"),
                    DataRow(1, "inferredFolderConfigurationCount", 2), DataRow(1, "inferredFileUnknownCount", 1),
                    DataRow(2, "dataInventoryCoverage", "WindowsVolumeExcluded"),
                    new("other", "dataInventoryCoverage", "PHONY_INVENTORY_CANARY", "Unrelated source", time),
                    new("projectInspection", "discoveredContentNotAuthorizedCount", 3, "Scoped project metadata only", time,
                        Unit: "count", ValueStatus: "Partial", Classification: DataClassification.Restricted),
                    new("projectInspection.1", "discoveredContentNotAuthorizedCount", 3, "Scoped project metadata only", time,
                        Unit: "count", ValueStatus: "Partial", Classification: DataClassification.Restricted),
                    new("projectInspection.2", "discoveredContentNotAuthorizedCount", null, "Scoped project metadata only", time,
                        Unit: "count", ValueStatus: "Partial", Classification: DataClassification.Restricted),
                    new("projectInspection.3", "discoveredContentNotAuthorizedCount", 0, "Scoped project metadata only", time,
                        Unit: "count", ValueStatus: "Present", Classification: DataClassification.Restricted),
                    .. ScopedIisFolderScan.InferenceObservations(
                        EMI.Infrastructure.Windows.Collectors.ConfigurationInference.Check(
                            EMI.Infrastructure.Windows.Collectors.InferenceInput.Text, "password=SYNTHETIC_PRIVATE_SAMPLE"u8.ToArray()),
                        "suppliedDataConfiguration", time)
                ]))]
            }, data);
            string dataHtml = File.ReadAllText(Path.Combine(data.FullName, "index.html"));
            string dataPanel = dataHtml.Split("aria-labelledby=\"data-drive-heading\"")[1].Split("</section>")[0];
            check(html.Contains("No scoped file and folder results were recorded in this scan.") &&
                html.Contains("class=\"data-root-link\" href=\"#data-drive-heading\"") && dataPanel.Contains("Coverage by selected data root") &&
                dataPanel.Contains("Windows volume excluded") && dataPanel.Contains("Entry cap reached.") &&
                dataPanel.Contains("20000") && dataPanel.Contains("Not recorded") &&
                dataPanel.Contains("Unvisited entries are not included.") &&
                dataPanel.Contains("known files omitted:") && dataPanel.Contains("Entries outside the candidate window are unknown.") &&
                dataPanel.Contains("configuration and text metadata are prioritized") &&
                dataPanel.Contains("Supplied file content:") && dataPanel.Contains("Evaluated") &&
                dataPanel.Contains("At least 3 eligible file candidates were listed.") &&
                dataPanel.Contains("Their contents were not read or assessed by discovery.") &&
                dataPanel.Contains("Configuration candidates by selected project") &&
                dataPanel.Contains("Project 1</th><td>At least 3</td><td>Not assessed by discovery") &&
                dataPanel.Contains("Project 2</th><td>Not recorded</td>") &&
                dataPanel.Contains("Project 3</th><td>0</td>") &&
                dataHtml.Contains("<a href=\"#module-1\">Module <bdi dir=\"auto\">19</bdi></a>") &&
                !dataHtml.Contains("SYNTHETIC_PRIVATE_SAMPLE") &&
                dataPanel.Contains("Drive D:") && !dataPanel.Contains("PrivatePathCanary") &&
                dataPanel.Contains("Files and folders by inferred purpose") && dataPanel.Contains("Unclassified") &&
                dataPanel.Contains("A backup extension such as .bak") &&
                dataPanel.Contains("A configuration, config or settings name prefix.") &&
                dataHtml.Contains("Open the Files &amp; folders summary") &&
                !dataPanel.Contains("PHONY_INVENTORY_CANARY") && ReportValidator.Validate(data).Valid,
                "Module 19 coverage appears independently without confusing an excluded volume with zero observed files.");
            var many = Directory.CreateTempSubdirectory("emi-dashboard-text-batch-");
            try
            {
                var maximum = ExplicitTextSelectionLimits.MaximumFileBytes;
                var largeJson = System.Text.Encoding.UTF8.GetBytes("{}" + new string(' ', maximum - 2));
                check(EMI.Infrastructure.Windows.Collectors.ConfigurationInference.Check(
                        EMI.Infrastructure.Windows.Collectors.InferenceInput.Json, largeJson).Coverage == "LimitExceeded" &&
                    EMI.Infrastructure.Windows.Collectors.ConfigurationInference.CheckExplicitFile(
                        EMI.Infrastructure.Windows.Collectors.InferenceInput.Json, largeJson).Coverage == "Evaluated" &&
                    EMI.Infrastructure.Windows.Collectors.ConfigurationInference.CheckExplicitFile(
                        EMI.Infrastructure.Windows.Collectors.InferenceInput.Json, new byte[maximum + 1]).Coverage == "LimitExceeded",
                    "Only explicit file analysis accepts 100 KiB; the default and over-limit checks remain bounded.");
                Observation[] checks =
                [
                    .. ScopedIisFolderScan.InferenceObservations(
                        EMI.Infrastructure.Windows.Collectors.ConfigurationInference.CheckExplicitFile(
                            EMI.Infrastructure.Windows.Collectors.InferenceInput.Json, """{"DetailedErrors":true}"""u8.ToArray()),
                        "selectedDataText.1", time),
                    .. ScopedIisFolderScan.InferenceObservations(
                        EMI.Infrastructure.Windows.Collectors.ConfigurationInference.CheckExplicitFile(
                            EMI.Infrastructure.Windows.Collectors.InferenceInput.Xml,
                            """<configuration><system.web><compilation debug="true"/></system.web></configuration>"""u8.ToArray()),
                        "selectedDataText.2", time),
                    .. ScopedIisFolderScan.InferenceObservations(
                        EMI.Infrastructure.Windows.Collectors.ConfigurationInference.CheckExplicitFile(
                            EMI.Infrastructure.Windows.Collectors.InferenceInput.Text, "password=SYNTHETIC_TEXT_GRID_CANARY"u8.ToArray()),
                        "selectedDataText.3", time),
                    .. Enumerable.Range(4, ExplicitTextSelectionLimits.MaximumFiles - 3)
                        .Select(i => new Observation($"selectedDataText.{i}", "configurationInferenceCoverage",
                            i == ExplicitTextSelectionLimits.MaximumFiles ? "FileSizeLimitExceeded" : i == 4 ? "AccessDenied" : "Evaluated",
                            "Bounded configuration inference", time, Classification: DataClassification.Restricted))
                ];
                var batch = report with { Runs = [Run("19", "File system", new(RunStatus.Partial, "Explicit text files", checks))] };
                const string project = @"D:\Fixture";
                check(!ProjectInspection.InScope(@"D:\FixtureOther", [project]) &&
                    !ProjectInspection.InScope(@"D:\", [@"D:\"]) &&
                    ProjectInspection.InScope(project, [@"D:\"]), "Project boundaries respect directory separators.");
                var discovered = ProjectInspection.Select(project, (relative, _, _) => relative switch
                {
                    "" => new([new("Api", FileAttributes.Directory), new("deny", FileAttributes.Directory),
                        new("link", FileAttributes.Directory | FileAttributes.ReparsePoint),
                        new("hidden.json", FileAttributes.Hidden), new("unrelated.pdf", FileAttributes.Normal)], false),
                    "Api" => new([new("appsettings.json", FileAttributes.Normal)], false),
                    "deny" => throw new UnauthorizedAccessException(),
                    _ => throw new InvalidOperationException("Unexpected traversal")
                }, default);
                check(discovered.Coverage == "PartialCoverage" && discovered.Files is [{ Root: @"D:\Fixture\Api", Name: "appsettings.json" }],
                    "Nested project files survive a denied sibling and links are excluded.");
                var capped = ProjectInspection.Select(project, (_, _, _) => new(Enumerable.Range(0, 65)
                    .Select(n => new WindowsDirectoryEntry($"file{n}.config", FileAttributes.Normal)).ToArray(), false), default);
                check(capped.Files.Count == 65 && capped.Coverage == "CompletedWithinScope", "Eligible project discovery no longer stops at 64 files.");
                try
                {
                    ProjectInspection.Select(project, (_, _, _) => throw new InvalidOperationException(), new CancellationToken(true));
                    check(false, "Cancelled project discovery must stop.");
                }
                catch (OperationCanceledException) { check(true, "Cancelled before enumeration."); }
                var productionFinding = new ProjectFinding("J12", "Detailed errors enabled", "JSON")
                { EnvironmentHint = ProjectFinding.EnvironmentHintForFile("appsettings.Production.json") };
                var developmentFinding = productionFinding with { EnvironmentHint = ProjectFinding.EnvironmentHintForFile("appsettings.Development.json") };
                check(productionFinding.Priority == "High" && developmentFinding.Priority == "Review" &&
                    ProjectFinding.EnvironmentHintForFile("web.Release.config") == "ProductionLike" &&
                    ProjectFinding.EnvironmentHintForFile("appsettings.Staging.json") == "TestOrStagingLike" &&
                    ProjectFinding.EnvironmentHintForFile("appsettings.json") == "Unknown" &&
                    ProjectFinding.EnvironmentHintForFile("unrelated.Production.json") == "Unknown",
                    "Environment hints are restricted to recognized configuration filenames.");
                var incompleteFinding = productionFinding with { Outcome = "IncompleteDeclaration" };
                check(incompleteFinding.Priority == "Review" && incompleteFinding.Confidence == "Unknown" &&
                    incompleteFinding.Recommendation.Contains("rerun analysis"), "Incomplete declarations are not high-priority active settings.");
                check((productionFinding with { Outcome = "Commented" }).Priority == "Information" &&
                    (productionFinding with { Outcome = "SupplementalEvidence" }).Priority == "Review",
                    "Commented and supplemental evidence never inherits active production priority.");
                foreach (var criterion in ConfigurationInference.Catalog)
                {
                    bool profile = criterion.Id.StartsWith("V", StringComparison.Ordinal);
                    var finding = new ProjectFinding(criterion.Id, criterion.Description, "Synthetic evidence",
                        profile ? "ProfileMismatch" : "SignalObserved");
                    check(!string.IsNullOrWhiteSpace(finding.Recommendation) &&
                        finding.Recommendation != "Compare this declaration with effective deployment settings before changing it." &&
                        finding.Recommendation != "Check the expected type or range against the deployed application schema.",
                        "Catalog recommendation exists for " + criterion.Id);
                    check((finding with { Outcome = "Commented" }).Recommendation.Contains("do not establish active") &&
                        (finding with { Outcome = "SupplementalEvidence" }).Recommendation.Contains("Confirm the source format"),
                        "Evidence precedence for " + criterion.Id);
                }
                var reviewed = many.CreateSubdirectory("review-fixture");
                var review = new ProjectReview(project, "CompletedWithinScope",
                    [new(@"D:\Fixture\A&B.json", "Evaluated", [new("J12", "Detailed errors enabled", "JSON") { Location = new(7, 3, "Utf8Byte") },
                        new("J23", "Incomplete document", "JSON", "ParseFailure")])]);
                static ProjectFile SettingsFile(string path, string json)
                {
                    var value = ConfigurationInference.Check(InferenceInput.Json, Encoding.UTF8.GetBytes(json));
                    return new(path, value.Coverage, []) { ComparableSettings = value.ComparableSettings, AvailableRules = value.CriteriaAvailable };
                }
                review.Files.Add(SettingsFile(@"D:\Fixture\appsettings.json", """{"DetailedErrors":false,"Kestrel":{"Limits":{"MaxConcurrentConnections":37}},"Logging":{"LogLevel":{"Default":"Information"}},"PRIVATE_FIXTURE":false}"""));
                review.Files.Add(SettingsFile(@"d:/fixture/appsettings.Production.json", """{"DetailedErrors":"true","Kestrel":{"Limits":{"MaxConcurrentConnections":53}},"Logging":{"LogLevel":{"Default":"Warning"}},"PRIVATE_FIXTURE":true}"""));
                review.Files.Add(SettingsFile(@"D:\Other\appsettings.Test.json", """{"DetailedErrors":true}"""));
                review.Files.Add(SettingsFile(@"D:\Fixture\appsettings.Dev.json", """{"DetailedErrors":true,"DetailedErrors":false}"""));
                review.Files.Add(SettingsFile(@"D:\Duplicate\appsettings.json", """{"DetailedErrors":false}"""));
                review.Files.Add(SettingsFile(@"d:/duplicate/APPSETTINGS.JSON", """{"DetailedErrors":false}"""));
                review.Files.Add(SettingsFile(@"D:\Duplicate\appsettings.Production.json", """{"DetailedErrors":true}"""));
                review.Files.Add(SettingsFile(@"D:\FixtureSibling\appsettings.Production.json", """{"DetailedErrors":true}"""));
                static ProjectFile XmlSettingsFile(string path, string xml)
                {
                    var value = ConfigurationInference.Check(InferenceInput.Xml, Encoding.UTF8.GetBytes(xml));
                    return new(path, value.Coverage, []) { ComparableSettings = value.ComparableSettings, AvailableRules = value.CriteriaAvailable };
                }
                review.Files.Add(XmlSettingsFile(@"D:\Fixture\web.config", """<configuration><system.web><compilation debug="false"/><customErrors mode="On"/></system.web></configuration>"""));
                review.Files.Add(XmlSettingsFile(@"D:\Fixture\web.Production.config", """<configuration><system.web><compilation debug="true"/><customErrors mode="Off"/></system.web></configuration>"""));
                var transform = XmlSettingsFile(@"D:\Fixture\web.Release.config", """<configuration xmlns:xdt="http://schemas.microsoft.com/XML-Document-Transform"><system.web><compilation debug="true" xdt:Transform="SetAttributes"/></system.web></configuration>""");
                check(transform.ComparableSettings is null, "XML transforms cannot supply standalone comparison settings.");
                review.Files.Add(transform);
                var duplicateXml = XmlSettingsFile(@"D:\Fixture\web.Test.config", """<configuration><system.web><compilation debug="true"/><compilation debug="false"/></system.web></configuration>""");
                check(duplicateXml.ComparableSettings is not null && !duplicateXml.ComparableSettings.ContainsKey("system.web/compilation@debug"),
                    "Duplicate XML declarations are excluded from comparisons.");
                review.Files.Add(duplicateXml);
                var externalXml = XmlSettingsFile(@"D:\Fixture\web.QA.config", """<configuration><system.web configSource="fixture.config"><compilation debug="true"/></system.web></configuration>""");
                check(externalXml.ComparableSettings is not null && !externalXml.ComparableSettings.ContainsKey("system.web/compilation@debug"),
                    "External XML declarations are not compared.");
                review.Files.Add(externalXml);
                for (int n = review.Files.Count; n < 65; n++)
                    review.Files.Add(new($@"D:\Fixture\extra-{n}.txt", "Evaluated", []));
                review = review with { Coverage = "PartialCoverage", DiscoveryDiagnostics = ["Project 1: folder <not opened>."] };
                ReportWriter.Write(batch, reviewed, review);
                check(File.Exists(Path.Combine(reviewed.FullName, "InspectedFiles", "file-065.json")) &&
                    ReportValidator.Validate(reviewed).Valid, "Project reports beyond 64 files retain valid supplemental integrity.");
                var htmlReview = File.ReadAllText(Path.Combine(reviewed.FullName, "index.html"));
                var summary = File.ReadAllText(Path.Combine(reviewed.FullName, "InspectedFiles", "file-001.json"));
                check(htmlReview.Contains("Why discovery was incomplete") &&
                    htmlReview.Contains("Project 1: folder &lt;not opened&gt;.") &&
                    htmlReview.Contains("A&amp;B.json") && htmlReview.Contains("Return generic errors") &&
                    summary.Contains("J12") && summary.Contains("environmentHint") && htmlReview.Contains("Environment hint:") &&
                    summary.Contains("locationStatus") && htmlReview.Contains("Evidence location: Line 7, column 3 (Utf8Byte)") &&
                    htmlReview.Contains("Evidence location: Unknown") && !summary.Contains("SYNTHETIC_TEXT_GRID_CANARY") &&
                    File.Exists(Path.Combine(reviewed.FullName, "InspectedFiles", "manifest.json")) &&
                    ReportValidator.Validate(reviewed).Valid, "Private project paths are encoded and review summaries validate.");
                var crossPath = Path.Combine(reviewed.FullName, "Analysis", "CrossFile.json");
                var differences = File.ReadAllText(crossPath);
                using (var diff = JsonDocument.Parse(differences))
                    check(diff.RootElement.GetArrayLength() == 5 && diff.RootElement[0].GetProperty("variant").GetInt32() == 3 &&
                        differences.Contains("DetailedErrors") && differences.Contains("MaxConcurrentConnections") &&
                        differences.Contains("Logging/LogLevel/Default") && differences.Contains("system.web/compilation@debug") &&
                        differences.Contains("system.web/customErrors@mode") && !differences.Contains("53") && !differences.Contains("Warning") && !differences.Contains("PRIVATE_FIXTURE") &&
                        htmlReview.Contains("project-overrides"), "Compare only known switches in sibling settings with unambiguous values.");
                foreach (var child in new[] { "InspectedFiles", "Analysis" })
                    foreach (var file in Directory.GetFiles(Path.Combine(reviewed.FullName, child)))
                    {
                        var original = File.ReadAllBytes(file);
                        File.AppendAllText(file, " ");
                        check(!ReportValidator.Validate(reviewed).Valid, "Changed supplemental artifact must fail verification.");
                        File.WriteAllBytes(file, original);
                    }
                check(ReportValidator.LoadSnapshot(reviewed).Validation.Valid, "Restored supplemental files permit snapshot loading.");
                ReportWriter.Write(batch, many);
                string rendered = File.ReadAllText(Path.Combine(many.FullName, "index.html"));
                string grid = rendered.Split("id=\"selected-file-coverage\"")[1].Split("</table>")[0];
                check(grid.Contains("Selected file 64") && grid.Contains("File exceeded the size limit; content was not evaluated") &&
                    grid.Contains("Access denied; content was not evaluated") && grid.Contains("No results available") &&
                    grid.Contains("Content checked") && grid.Contains("No criterion matched"),
                    "Selected-file grid distinguishes evaluated zero matches from skipped files through the last input.");
                check(grid.Contains("Text content checks by selected file") && grid.Contains("Detailed errors explicitly enabled") &&
                    grid.Contains("ASP.NET compilation debug enabled") && grid.Contains("Potentially sensitive key label") &&
                    grid.Contains("J12") && grid.Contains("X01") && grid.Contains("T13") &&
                    grid.Contains("How it was inferred") && !grid.Contains("Basis not recorded") &&
                    !rendered.Contains("SYNTHETIC_TEXT_GRID_CANARY") && ReportValidator.Validate(many).Valid,
                    "Module 19 renders actual JSON, CONFIG and TXT rule results and reasons without input values.");
            }
            finally
            {
                many.Delete(true);
            }
            ReportWriter.Write(report with { Runs = [] }, empty);
            string emptyHtml = File.ReadAllText(Path.Combine(empty.FullName, "index.html"));
            check(emptyHtml.Contains("Classification: Internal") && emptyHtml.Contains("No module results were recorded.") &&
                emptyHtml.Contains("No observation detail is available.") && !emptyHtml.Contains("<details"),
                "Dashboard: empty report is explicit and has no false module rows");
        }
        finally
        {
            directory.Delete(recursive: true);
            empty.Delete(recursive: true);
            findings.Delete(recursive: true);
            data.Delete(recursive: true);
        }

        CollectorRun Run(string id, string name, Collection collection) =>
            new(Guid.NewGuid(), new(id, name), time, time, 0, collection);
    }
}
