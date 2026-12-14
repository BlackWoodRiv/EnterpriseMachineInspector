using System.Text.Json;
using EMI.Application;
using EMI.Application.Analysis;
using EMI.Domain;
using EMI.Reporting;
using EMI.Infrastructure.Windows.Collectors;
using EMI.Infrastructure.Windows.Security;

internal static class IisTopologyCoverageTests
{
    internal static void Run(Action<bool, string> check)
    {
        CheckApprovedFixture(check);
        CheckNativeFolderMetadataContract(check);
        CheckDataMetadataInventory(check);
        CheckSafeConfigurationContent(check);
        CheckConfigurationInferenceRules(check);
        ValueProfileTests.Run(check);
        ConfigurationScaleTests.Run(check);
        CheckApprovedConfigurationRoots(check).GetAwaiter().GetResult();
        CheckApprovedLocalConfiguration(check);
        CheckApprovedLogCorrelation(check);
        CheckScopedIisScan(check).GetAwaiter().GetResult();
        var a = Guid.Parse("cd703100-6fc1-4677-9023-ec8d18560001");
        var b = Guid.Parse("cd703100-6fc1-4677-9023-ec8d18560002");
        var c = Guid.Parse("cd703100-6fc1-4677-9023-ec8d18560003");
        var pool = Guid.Parse("cd703100-6fc1-4677-9023-ec8d18560004");
        var otherPool = Guid.Parse("cd703100-6fc1-4677-9023-ec8d18560005");

        var topology = IisTopologyCoverage.Summarize([a, b, c], [pool, otherPool],
            [new(a, pool), new(b, pool), new(b, otherPool), new(a, pool)]);
        check(topology == new IisTopologyCounts(3, 2, 3, 0, 0, 1, 0, 0, 1, false),
            "IIS topology: multiple sites may share a pool, and one site may link to several pools");

        var incomplete = IisTopologyCoverage.Summarize([a, a, Guid.Empty], [pool, pool],
            [new(a, otherPool), new(a, otherPool), new(c, pool), new(a, null), new(null, pool),
                new(Guid.Empty, pool), null]);
        check(incomplete == new IisTopologyCounts(1, 1, 0, 2, 2, 1, 2, 3, 1, false),
            "IIS topology: distinguish dangling endpoints, missing evidence, malformed and duplicate rows");
        check(IisTopologyCoverage.Summarize([a], [a], [new(a, a)]) is { LinkedClaims: 1, InvalidRows: 0 },
            "IIS topology: site and pool membership slots are typed, not self-edge aliases");
        check(IisTopologyCoverage.Summarize([a], [pool], []) is
            { LinkedClaims: 0, DanglingClaims: 0, MissingEndpointRows: 0, SitesWithoutVerifiedLink: 1 },
            "IIS topology: no claim is lack of verified link, not proof of a dangling or missing endpoint");
        check(IisTopologyCoverage.Summarize([], [], []) == default,
            "IIS topology: empty scope does not invent entities or links");
        check(!JsonSerializer.Serialize(incomplete).Contains("cd703100", StringComparison.OrdinalIgnoreCase),
            "IIS topology: serialization contains counts only, never raw IDs");

        var bound = Enumerable.Repeat<IisSitePoolEvidence?>(new(a, pool), IisTopologyCoverage.MaximumClaims).ToArray();
        check(IisTopologyCoverage.Summarize([a], [pool], bound) is
            { LinkedClaims: 1, DuplicateClaims: IisTopologyCoverage.MaximumClaims - 1, LimitExceeded: false },
            "IIS topology: exact edge bound is accepted");
        check(IisTopologyCoverage.Summarize([a], [pool], [.. bound, new(a, pool)]) is
            { LimitExceeded: true, Sites: 0, Pools: 0, LinkedClaims: 0, DuplicateClaims: 0 } &&
            IisTopologyCoverage.Summarize(Enumerable.Repeat(a, IisTopologyCoverage.MaximumSites + 1).ToArray(),
                [pool], []) is { LimitExceeded: true, Sites: 0, Pools: 0 } &&
            IisTopologyCoverage.Summarize([a],
                Enumerable.Repeat(pool, IisTopologyCoverage.MaximumPools + 1).ToArray(), [])
                is { LimitExceeded: true, Sites: 0, Pools: 0 },
            "IIS topology: excessive inputs never yield partial totals");
    }

    private static void CheckConfigurationInferenceRules(Action<bool, string> check)
    {
        InferenceResult Infer(InferenceInput type, string s) =>
            ConfigurationInference.Check(type, System.Text.Encoding.UTF8.GetBytes(s));
        check(Infer(InferenceInput.Json, """{"DetailedErrors":" TRUE "}""").Findings.Single().Basis.Contains("String-form"),
            "A boolean string carries a runtime conversion caveat.");
        foreach (var value in new[] { "false", "0", "null", "\"false\"", "\"yes\"", "[]" })
            check(Infer(InferenceInput.Json, "{\"DetailedErrors\":" + value + "}").Findings.Count == 0,
                "Invalid or disabled settings are not enabled.");
        check(Infer(InferenceInput.Json, """{"ConnectionStrings":{}}""").Findings.Count == 0,
            "An empty section has no entries.");
        check(Infer(InferenceInput.Json, """{"Kestrel":{},"kestrel":{}}""").Findings.Count == 0,
            "Repeated parents do not create findings for absent children.");
        var duplicate = Infer(InferenceInput.Json, """{"Swagger":{},"swagger":{"Enabled":true}}""").Findings.Single();
        check(duplicate.Outcome == "AmbiguousDeclaration" && !duplicate.Description.Contains("enabled"),
            "Repeated parents retain uncertainty when a later branch matches.");
        var repeated = Infer(InferenceInput.Json, """{"DetailedErrors":true,"detailederrors":false}""").Findings.Single();
        var external = Infer(InferenceInput.Xml, """<configuration><system.web><compilation configSource="other.config"/></system.web></configuration>""")
            .Findings.Single(f => f.Id == "X01");
        foreach (var finding in new[] { repeated, external })
        {
            var review = new EMI.Reporting.ProjectFinding(finding.Id, finding.Description, finding.Basis, finding.Outcome);
            check(review.Priority == "Review" && review.Recommendation.Contains("verify") &&
                !review.Description.Contains("enabled"), "Unresolved findings cannot assert an active high priority setting.");
        }
        check(Infer(InferenceInput.Xml, "<configuration>\n<system.web><compilation debug=\"true\"/></system.web></configuration>")
            .Findings.Single().Basis.Contains("line 2, column 14"), "XML evidence locates the element.");
        check(Infer(InferenceInput.Text, " credential_storage = encrypted ").Findings.Any(f =>
            f.Id == "T14" && f.Outcome == "DeclaredEncryptedUnverified"), "Whitespace around the separator is accepted.");
        var json = Infer(InferenceInput.Json, """
            {"Logging":{"LogLevel":{"Default":"Debug","Microsoft":"Trace","Microsoft.AspNetCore":"Debug","System":"Trace"},"Console":{"FormatterName":"json"}},
            "Serilog":{"MinimumLevel":{"Default":"Verbose"}},
            "Kestrel":{"AddServerHeader":true,"AllowSynchronousIO":true,"Limits":{"MaxRequestBodySize":90000000,"MaxRequestHeadersTotalSize":100000,"MaxConcurrentConnections":20}},
            "DetailedErrors":true,"Swagger":{"Enabled":true},"AllowedHosts":"*",
            "HealthChecks":{"Enabled":true},"Metrics":{"Enabled":true},"OpenTelemetry":{"Enabled":true},
            "FeatureManagement":{},"ConnectionStrings":{"local":"NONOUTPUT_CANARY"},"Security":{"CredentialStorage":"hashed"}}
            """);
        var xml = Infer(InferenceInput.Xml, """
            <configuration><connectionStrings/><system.web><compilation debug="true" targetFramework="4.8"/>
            <customErrors mode="Off"/><httpRuntime maxRequestLength="80000"/><trace enabled="true"/></system.web>
            <system.webServer><httpErrors errorMode="Detailed"/><httpLogging dontLog="true"/>
            <directoryBrowse enabled="true"/><security><access sslFlags="Ssl"/><requestFiltering allowDoubleEscaping="true">
            <requestLimits maxAllowedContentLength="90000000"/></requestFiltering>
            <authentication><anonymousAuthentication enabled="true"/></authentication></security>
            <aspNetCore stdoutLogEnabled="true" hostingModel="inprocess"/></system.webServer></configuration>
            """);
        var text = Infer(InferenceInput.Text, string.Join('\n', new[]
        {
            "#Fields: date time", "#Version: 1.0", "local - - [01/Jan/2026] \"GET / HTTP/1.1\" 200",
            "2026-01-01T10:00:00", "INFO hello", "    at T.Method(", "System.InvalidOperationException: demo",
            "[section]", "status=ok", "date,level,message", "date	severity	event", "HTTP/1.1 200 OK",
            "password=NONOUTPUT_CANARY", "credential_storage=plaintext", "$2b$NONOUTPUT_CANARY_LONG"
        }));
        check(ConfigurationInference.Check(InferenceInput.Json, new byte[] { 123, 47, 42, 255, 42, 47, 125 })
            is { Coverage: "InvalidEncoding", Findings.Count: 0 }, "Invalid comment bytes never reach the JSON token reader.");
        var commented = Infer(InferenceInput.Json, """
            {
              // "DetailedErrors": true,
              /* "AllowedHosts": "*" */
              "DetailedErrors": false
            }
            """);
        check(commented.Findings.Select(f => f.Id).SequenceEqual(["J21", "J22"]) &&
            commented.Findings.All(f => f.Outcome == "Commented") &&
            commented.Findings.First().Basis.Contains("Line 2, UTF-8 byte column 3"), "Comment matches carry source positions only.");
        check(Infer(InferenceInput.Json, """{"note":"// \"DetailedErrors\": true","url":"https://example.invalid"}""").Findings.Count == 0,
            "Quoted comment markers are ordinary string content.");
        check(Infer(InferenceInput.Json, "{/* \"DetailedErrors\": true */ /* \"DetailedErrors\": true */ \"DetailedErrors\":true}")
            .Findings.Select(f => f.Id).SequenceEqual(["J12", "J21"]), "Active and commented evidence are independent and deduplicated.");
        var broken = Infer(InferenceInput.Json, """{"DetailedErrors":true,"other":"PRIVATE_FIXTURE",""");
        check(broken.Coverage == "Malformed" && broken.Findings.Select(f => f.Id).SequenceEqual(["J24", "J23"]) &&
            !JsonSerializer.Serialize(broken).Contains("PRIVATE_FIXTURE"), "Malformed JSON preserves only fixed diagnostic evidence.");
        check(Infer(InferenceInput.Json, """{"nested":{"DetailedErrors":true},""").Findings.Single().Id == "J23",
            "Nested settings never establish a root declaration.");
        check(Infer(InferenceInput.Json, """{"DetailedErrors":false,""").Findings.Single().Id == "J23",
            "A disabled token in a malformed input is not an enabled setting.");
        var commentedXml = Infer(InferenceInput.Xml, """
            <configuration>
              <!-- <compilation debug="true"/> <trace enabled="true"/> <customErrors mode="Off"/> -->
              <system.web><compilation debug="false"/></system.web>
            </configuration>
            """);
        check(commentedXml.Findings.Select(f => f.Id).Order().SequenceEqual(["X16", "X17", "X18"]) &&
            commentedXml.Findings.All(f => f.Outcome == "Commented" && f.Basis.Contains("Line 2.")),
            "XML comments report the first comment line separately from disabled settings.");
        foreach (var fragment in new[] { "<compilation debug='false'/>", "<trace enabled='false'/>",
            "<customErrors mode='On'/>", "<trace enabled='true'/><bad>", "<!DOCTYPE x SYSTEM 'file:///never'><trace enabled='true'/>" })
            check(Infer(InferenceInput.Xml, $"<configuration><!-- {fragment} --></configuration>")
                is { Coverage: "Evaluated", Findings.Count: 0 }, "Invalid and inactive comment fragments cannot affect the document.");
        var commentText = Infer(InferenceInput.Text, "# Debug=true\r\n; DetailedErrors: TRUE\n// LogLevel=Trace\n/*\nDebug=true\n*/");
        check(commentText.Findings.Select(f => f.Id).SequenceEqual(["T16","T17","T18"]) &&
            commentText.Findings.All(f => f.Outcome == "Commented"), "Text comments are distinct and deduplicated.");
        check(Infer(InferenceInput.Text, "/*\n * LogLevel = verbose\n*/").Findings.Single().Basis.Contains("Line 2."),
            "Multiline text comments track the assignment line.");
        foreach (var candidate in new[] { "https://example.invalid/#Debug=true", "\"// Debug=true\"", "# Debug=false",
            "; DetailedErrors=false", "// LogLevel=Warning", "Debug=true", "/* unrelated */ LogLevel=Debug" })
            check(!Infer(InferenceInput.Text, candidate).Findings.Any(f => f.Outcome == "Commented"),
                "Quoted markers, URLs, ordinary settings and disabled flags do not produce comment findings.");
        var all = new[] { json, xml, text, commented, broken, commentedXml, commentText }.SelectMany(result => result.Findings).ToArray();
        check(ConfigurationInference.Catalog.Count == 300 && all.Select(finding => finding.Id).Distinct().Count() == 60 &&
            new[] { json, xml, text }.Select(result => result.Findings.Count).SequenceEqual([20, 15, 15]),
            "Every one of the 60 catalogued inference criteria responds to a representative positive fixture.");
        check(all.Any(finding => finding is { Id: "J20", Outcome: "DeclaredHashedUnverified" }) &&
            all.Any(finding => finding is { Id: "T14", Outcome: "DeclaredPlaintextUnverified" }) &&
            all.Any(finding => finding is { Id: "T15", Outcome: "HashLikeNotVerified" }) &&
            all.All(finding => finding.Basis.Length > 0) &&
            all.Any(finding => finding is { Id: "T15" } && finding.Basis.Contains("not a cryptographic verification")) &&
            all.Any(finding => finding is { Id: "J20" } && finding.Basis.Contains("actual storage was not verified")) &&
            !JsonSerializer.Serialize(all).Contains("NONOUTPUT_CANARY", StringComparison.Ordinal),
            "Sensitive markers, explicit storage declarations and hash-like structures never export their inputs or claim verification.");
        check(Infer(InferenceInput.Text, "credential_storage=hashed\ncredential_storage=plaintext").Findings.Any(finding =>
                finding is { Id: "T14", Outcome: "AmbiguousDeclaration" }) &&
            Infer(InferenceInput.Json, """{"Kestrel":{"Limits":{"MaxRequestBodySize":"not a number"}}}""").Findings.Count == 0 &&
            Infer(InferenceInput.Json, """{"Security":{"CredentialStorage":"hashed","credentialStorage":"plaintext"}}""").Findings.Any(finding =>
                finding is { Id: "J20", Outcome: "AmbiguousDeclaration" }),
            "Wrong types and contradictory storage claims are not treated as safe or confirmed.");
        check(Infer(InferenceInput.Xml, """<!DOCTYPE configuration SYSTEM "file:///never-read"><configuration/>""")
                is { Coverage: "Malformed", Findings.Count: 0 } &&
            ConfigurationInference.Check(InferenceInput.Text, new byte[ConfigurationInference.MaximumBytes + 1])
                is { Coverage: "LimitExceeded", Findings.Count: 0 } &&
            Infer(InferenceInput.Xml, """<configuration configSource="other.config"/>""")
                is { Coverage: "ExternalDeclaration", Findings.Count: 0 },
            "Oversize and external XML input cannot produce inferred findings or follow other sources.");

        var now = DateTimeOffset.UtcNow;
        var rows = text.Findings.TakeLast(3).Concat(commented.Findings).Concat(broken.Findings).Select(finding => new Observation("fixture", "inference." + finding.Id,
            finding.Description, "Bounded configuration inference", now, Unit: finding.Category, ValueStatus: finding.Outcome,
            EvidenceType: "Inferred", Confidence: "Unverified", Classification: DataClassification.Restricted)).ToArray();
        var result = new Collection(RunStatus.Success, "Synthetic bounded inference", rows);
        var scan = new ScanReport("0.1.0", "0.1.0", Guid.NewGuid(), "fixture", "custom", now, now, result.Status,
            [new(Guid.NewGuid(), new("13", "Application configuration"), now, now, 0, result)]);
        var directory = Directory.CreateTempSubdirectory("emi-inference-report-fixture-");
        try
        {
            ReportWriter.Write(scan, directory);
            string html = File.ReadAllText(Path.Combine(directory.FullName, "index.html"));
            string jsonOutput = File.ReadAllText(Path.Combine(directory.FullName, "summary.json"));
            check(ReportValidator.LoadSnapshot(directory).Validation.Valid &&
                html.Contains("<caption>Configuration inference findings</caption>", StringComparison.Ordinal) &&
                html.Contains("HashLikeNotVerified", StringComparison.Ordinal) &&
                html.Contains("Comment only") && html.Contains("Incomplete input, unverified") && html.Contains("Parsing failed") &&
                html.Contains("Data handling", StringComparison.Ordinal) &&
                jsonOutput.Contains("DeclaredPlaintextUnverified", StringComparison.Ordinal) &&
                !(html + jsonOutput).Contains("NONOUTPUT_CANARY", StringComparison.Ordinal),
                "The offline HTML groups normalized evidence statuses without leaking input; JSON stays in its existing schema.");
        }
        finally { directory.Delete(recursive: true); }
    }

    private static void CheckSafeConfigurationContent(Action<bool, string> check)
    {
        IisSafeConfigFinding Json(string value) => WindowsIisConfigContentReader.Check(
            IisConfigContentKind.AppSettings, System.Text.Encoding.UTF8.GetBytes(value));
        IisSafeConfigFinding Xml(string value) => WindowsIisConfigContentReader.Check(
            IisConfigContentKind.WebConfig, System.Text.Encoding.UTF8.GetBytes(value));

        var log = Json("""
            {"ConnectionStrings":{"Ignore":"SYNTHETIC_IGNORED_CANARY"},
             "Logging":{"LogLevel":{"Default":"Warning","Ignored":"SYNTHETIC_IGNORED_CANARY"}}}
            """);
        var debug = Xml("""
            <configuration><appSettings><add key="Ignored" value="SYNTHETIC_IGNORED_CANARY"/></appSettings>
              <system.web><compilation debug="true"/></system.web></configuration>
            """);
        check(log is { Coverage: "Declared", Logging: IisDeclaredLogLevel.Warning, Debug: null } &&
            debug is { Coverage: "Declared", Debug: true, Logging: null } &&
            !JsonSerializer.Serialize(new[] { log, debug }).Contains("SYNTHETIC_IGNORED_CANARY", StringComparison.Ordinal),
            "Only recognized logging and debug declarations are retained; unrelated input is never emitted.");
        check(Xml("""<configuration><system.web><compilation debug="false"/></system.web></configuration>""")
            is { Coverage: "Declared", Debug: false } &&
            Xml("""<configuration/>""") is { Coverage: "NotDeclared", Debug: null },
            "Explicit Debug=false is distinguishable from missing evidence.");
        check(Json("""{"Logging":{"LogLevel":{"Default":"Debug","default":"Trace"}}}""").Coverage == "Ambiguous" &&
            Json("""{"Logging":{"LogLevel":{"Default":"NOT_A_LEVEL"}}}""").Coverage == "InvalidDeclaration" &&
            Json("""{"Logging":{"Other":{"Default":"Debug"}}}""").Coverage == "NotDeclared",
            "A duplicate, invalid category or similarly named setting cannot claim a logging level.");
        check(Xml("""<configuration><system.web configSource="other.config"/></configuration>""").Coverage == "ExternalDeclaration" &&
            Xml("""<!DOCTYPE configuration SYSTEM "file:///never-read"><configuration/>""").Coverage == "Malformed" &&
            Xml("""<configuration><system.web><compilation debug="true"/><compilation debug="false"/></system.web></configuration>""")
               .Coverage == "Ambiguous",
            "External/duplicate declarations fail safely without resolving a path or DTD.");
        check(WindowsIisConfigContentReader.Check(IisConfigContentKind.WebConfig,
                new byte[WindowsIisConfigContentReader.MaximumBytes + 1]).Coverage == "LimitExceeded" &&
            Json("{").Coverage == "Malformed" && Json("").Coverage == "Empty",
            "Oversize, malformed and empty inputs remain distinct.");
        var op = Guid.NewGuid();
        var app = new IisMetadataFolder(@"C:\Sites\Portal", IisMetadataFolderRole.ApplicationRoot);
        var request = WindowsIisConfigContentReader.Request(op, app, IisConfigContentKind.WebConfig);
        var metadata = WindowsIisFolderMetadataReader.Request(op, app);
        var now = TimeProvider.System.GetUtcNow();
        var metadataConsent = new ScanOperationConsent(op,
            [new(Guid.NewGuid(), metadata.Scope, metadata.Budget, now, now.AddMinutes(1))], TimeProvider.System);
        check(request.Scope.Operation == ScopedOperation.FileContent && request.Budget.Unit == OperationBudgetUnit.Bytes &&
            WindowsIisConfigContentReader.Read(metadataConsent, op, app, IisConfigContentKind.WebConfig, default)
            is { Coverage: "NotAuthorized" },
            "Folder metadata approval cannot open configuration content.");
    }

    private static void CheckDataMetadataInventory(Action<bool, string> check)
    {
        check(WindowsDataMetadataInventory.TryNormalizeRoot(@"d:\", out var drive) && drive == @"D:\" &&
            WindowsDataMetadataInventory.TryNormalizeRoot(@"E:\Approved", out _) &&
            new[] { @"\\host\share", @"D:\..\Outside", @"D:\Recovery\Sub", @"E:\$RECYCLE.BIN", @"D:\Windows" }
                .All(value => !WindowsDataMetadataInventory.TryNormalizeRoot(value, out _)),
            "Only authorized local data roots are lexically eligible; protected paths cannot be supplied directly.");
        check(WindowsDirectoryBoundary.IsSameInventoryVolume(@"\Device\HarddiskVolume4", @"\device\harddiskvolume4") &&
            WindowsDirectoryBoundary.IsSameInventoryVolume(null, @"\Device\HarddiskVolume4") &&
            !WindowsDirectoryBoundary.IsSameInventoryVolume(@"\Device\HarddiskVolume4", @"\Device\HarddiskVolume5"),
            "The Windows drive is denied by pinned device identity, including an alternate drive letter.");
        var calls = new List<string>();
        IEnumerable<WindowsDirectoryEntry> List(string path, int limit, CancellationToken token)
        {
            token.ThrowIfCancellationRequested();
            calls.Add(path);
            return path switch
            {
                "" => new WindowsDirectoryEntry[]
                {
                    new("APP_CANARY", FileAttributes.Directory), new("Recovery", FileAttributes.Directory),
                    new("REPARSE_CANARY", FileAttributes.Directory | FileAttributes.ReparsePoint),
                    new("private-canary.bak", 0), new("DENIED_CANARY", FileAttributes.Directory)
                }.Take(limit),
                "APP_CANARY" => new WindowsDirectoryEntry[] { new("file-canary.cs", 0) }.Take(limit),
                "DENIED_CANARY" => throw new UnauthorizedAccessException("never exported"),
                _ => throw new InvalidOperationException("Unexpected subtree access.")
            };
        }

        var progress = new List<DataMetadataProgress>();
        var sample = WindowsDataMetadataInventory.Summarize(List, 4, 20, progress: progress.Add);
        check(progress.SequenceEqual([new DataMetadataProgress(6, 2, 2)]),
            "Final progress reports examined entries separately from counted files and folders, with no names.");
        var batched = new List<DataMetadataProgress>();
        var multipleFolders = WindowsDataMetadataInventory.Summarize((path, _, _) => path == ""
            ? Enumerable.Range(1, 3).Select(i => new WindowsDirectoryEntry($"folder-{i}", FileAttributes.Directory))
            : Enumerable.Range(1, 64).Select(i => new WindowsDirectoryEntry($"fixture-{i}.txt", 0)),
            2, 257, progress: batched.Add);
        check(multipleFolders.Examined == 195 && batched.SequenceEqual([
                new DataMetadataProgress(128, 125, 3), new DataMetadataProgress(195, 192, 3)]),
            "Progress continues across folder quotas and agrees with the final retained summary.");

        var windows = new List<(string Path, int Limit)>();
        IEnumerable<WindowsDirectoryEntry> Mixed(string path, int limit, CancellationToken token)
        {
            token.ThrowIfCancellationRequested();
            windows.Add((path, limit));
            return path == "" ? new WindowsDirectoryEntry[] { new("nested", FileAttributes.Directory) }
                .Concat(Enumerable.Range(1, 253).Select(i => new WindowsDirectoryEntry($"fixture-{i}.zip", 0)))
                .Concat([new("appsettings.Production.json", 0), new("notes.txt", 0), new("outside-window.config", 0)])
                .Take(limit)
                : new WindowsDirectoryEntry[] { new("child.config", 0) }.Take(limit);
        }
        var fair = WindowsDataMetadataInventory.Summarize(Mixed, 2, 1000);
        check(windows.SequenceEqual([("", 256), ("nested", 256)]) &&
            fair is { CandidateEntriesExamined: 257, Examined: 66, KnownOmittedFileEntries: 191,
                SaturatedDirectoryCandidateWindows: 1, EntryLimitReached: false, CoverageLimited: true } &&
            fair.PurposeCounts.Contains(new(IisEntryPurpose.Configuration, 2, 0)) &&
            fair.PurposeCounts.Contains(new(IisEntryPurpose.Document, 1, 0)) &&
            fair.PurposeCounts.Contains(new(IisEntryPurpose.Archive, 62, 0)),
            "A saturated folder retains config and text before archives and leaves room for the next directory.");
        windows.Clear();
        var global = WindowsDataMetadataInventory.Summarize(Mixed, 2, 256);
        check(windows.SequenceEqual([("", 256)]) && global.CandidateEntriesExamined == 256 && global.EntryLimitReached,
            "The root budget charges all scanned candidates, even when some files are not retained.");
        check(calls.SequenceEqual(["", "APP_CANARY", "DENIED_CANARY"]) &&
            sample is { Examined: 6, Files: 2, Folders: 2, ProtectedEntries: 1, UnreadableDirectories: 1,
                SkippedReparsePoints: 1, RejectedNames: 0, CoverageLimited: true } &&
            sample.PurposeCounts.Contains(new(IisEntryPurpose.Backup, 1, 0)) &&
            sample.PurposeCounts.Contains(new(IisEntryPurpose.Source, 1, 0)) &&
            !JsonSerializer.Serialize(sample).Contains("canary", StringComparison.OrdinalIgnoreCase),
            "Only aggregate categories leave inventory; denied, protected and reparse entries reduce coverage independently.");
        calls.Clear();
        var limited = WindowsDataMetadataInventory.Summarize(List, 1, 2);
        check(calls.SequenceEqual([""]) &&
            limited is { Examined: 2, DepthLimitedDirectories: 1, EntryLimitReached: true, CoverageLimited: true },
            "Limits are enforced before walking any additional directory and exposed as incomplete coverage.");
        IEnumerable<WindowsDirectoryEntry> Interrupted(string path, int limit, CancellationToken token)
        {
            if (path.Length == 0)
            {
                yield return new("fixture.txt", 0);
                yield return new("sibling", FileAttributes.Directory);
                throw new IOException("synthetic");
            }
            if (path == "sibling")
                yield return new("child.txt", 0);
        }
        var interrupted = WindowsDataMetadataInventory.Summarize(Interrupted, 2, 20);
        check(interrupted is { Files: 2, Folders: 1, CandidateEntriesExamined: 3, Examined: 3,
                UnreadableDirectories: 1, IoFailureDirectories: 1, CoverageLimited: true },
            "An interrupted candidate window retains already observed entries and independent siblings.");
        var metadataClock = new MetadataDeadlineClock();
        int reads = 0;
        IEnumerable<WindowsDirectoryEntry> Slow(string path, int limit, CancellationToken token)
        {
            reads++;
            yield return new("fixture.txt", 0);
            reads++;
            metadataClock.Advance(TimeSpan.FromSeconds(30));
            yield return new("later.txt", 0);
            throw new InvalidOperationException("The candidate provider was resumed after its deadline.");
        }
        var timed = WindowsDataMetadataInventory.Summarize(Slow, 2, 20, timeProvider: metadataClock);
        check(timed is { CandidateEntriesExamined: 2, TimeLimitReached: true, CoverageLimited: true } && reads == 2,
            "The aggregate candidate window stops further provider reads after the deadline.");
        var op = Guid.NewGuid();
        var denied = new ScanOperationConsent(op, [], TimeProvider.System);
        check(WindowsDataMetadataInventory.Read(denied, op, @"D:\", default) is ("NotAuthorized", null),
            "An absent approval cannot invoke a Windows volume check or open a directory.");
    }

    private static void CheckNativeFolderMetadataContract(Action<bool, string> check)
    {
        var summary = WindowsIisFolderMetadataReader.Summarize(new([
            new("appsettings.Production.json", 0), new("web.config", 0), new("custom.json", 0),
            new("readme.txt", 0), new("runtime.dll", 0), new("runtime.log", 0), new("export.bak", 0),
            new("Backup", FileAttributes.Directory), new("logs", FileAttributes.Directory),
            new("publish", FileAttributes.Directory), new("ignored.bak", FileAttributes.ReparsePoint)
        ], false));
        check(summary is { ConfigurationMarkers: 2, OtherJson: 1, Text: 1, LogIndicators: 2, BackupIndicators: 2,
                DeploymentIndicators: 2, ReparseEntriesSkipped: 1, Limited: false } &&
            summary.PurposeCounts.Contains(new(IisEntryPurpose.Configuration, 2, 0)) &&
            summary.PurposeCounts.Contains(new(IisEntryPurpose.Backup, 1, 1)),
            "Native folder metadata classifies files and directory hints without following reparse entries.");
        var peer = WindowsIisFolderMetadataReader.Summarize(new([
            new("backup-2026", FileAttributes.Directory), new("SRC", FileAttributes.Directory),
            new("test", FileAttributes.Directory), new("sourceful", FileAttributes.Directory),
            new("ignore.config", 0), new("ignore.bak", 0),
            new("logs", FileAttributes.Directory | FileAttributes.ReparsePoint)
        ], false), directoriesOnly: true);
        check(peer.PurposeCounts.Contains(new(IisEntryPurpose.Backup, 0, 1)) &&
            peer.PurposeCounts.Contains(new(IisEntryPurpose.Source, 0, 1)) &&
            peer.PurposeCounts.Contains(new(IisEntryPurpose.Test, 0, 1)) &&
            peer.PurposeCounts.Contains(new(IisEntryPurpose.Unknown, 0, 1)) &&
            peer.PurposeCounts.Sum(category => category.Files) == 0 && peer.ReparseEntriesSkipped == 1 &&
            !JsonSerializer.Serialize(peer).Contains("sourceful", StringComparison.Ordinal),
            "Approved parent lists only immediate folders, then reports only inferred category counts.");
        check(WindowsIisFolderMetadataReader.IsDirectParent(@"C:\Sites", @"C:\Sites\Portal") &&
            !WindowsIisFolderMetadataReader.IsDirectParent(@"C:\Sites", @"C:\Sites\Other\Portal") &&
            !WindowsIisFolderMetadataReader.IsDirectParent(@"C:\", @"C:\Portal") &&
            !WindowsIisFolderMetadataReader.IsDirectParent(@"C:\Sites", @"C:\SitesExtra\Portal"),
            "Peer-parent approval never expands to the drive, a prefix match or a higher ancestor.");
        var limited = WindowsIisFolderMetadataReader.Summarize(new(Enumerable.Repeat(
            new WindowsDirectoryEntry("fixture.json", 0), 129).ToArray(), false));
        check(limited is { OtherJson: 128, Limited: true },
            "IIS metadata has a hard entry budget even if the listing exceeds it.");
        check(WindowsIisFolderMetadataReader.TryNormalize(@"c:\Sites\Portal", out var local) &&
            local == @"C:\Sites\Portal" &&
            new[] { @"C:\", @"\\host\share", @"C:\Sites\..\Else", @"C:\%SITE%" }.All(path =>
                !WindowsIisFolderMetadataReader.TryNormalize(path, out _)),
            "IIS metadata rejects whole drives, network paths, ambiguous paths and expansion.");
        var id = Guid.NewGuid();
        var denied = new ScanOperationConsent(id, [], TimeProvider.System);
        var folder = new IisMetadataFolder(@"C:\Sites\Portal", IisMetadataFolderRole.ApplicationRoot);
        check(WindowsIisFolderMetadataReader.Read(denied, id, folder, default) is ("NotAuthorized", null),
            "The native reader cannot acquire a directory handle without exact consent.");
    }

    private static void CheckApprovedFixture(Action<bool, string> check)
    {
        Guid scope = Guid.NewGuid();
        var now = new DateTimeOffset(2026, 12, 10, 0, 0, 0, TimeSpan.FromHours(3.5));
        const string fixture = """
            <configuration>
              <system.applicationHost>
                <applicationPools><add name="EMI_FIXTURE_POOL" /></applicationPools>
                <sites>
                  <site name="EMI_FIXTURE_SITE">
                    <application path="/" applicationPool="EMI_FIXTURE_POOL">
                      <virtualDirectory path="/" physicalPath="C:\EMI_PATH_CANARY" />
                      <virtualDirectory path="/assets" />
                    </application>
                    <bindings><binding protocol="https" sslFlags="1" bindingInformation="127.0.0.1:49153:emi-fixture.invalid" /></bindings>
                    <logFile logFormat="W3C" />
                  </site>
                </sites>
              </system.applicationHost>
            </configuration>
            """;
        Collection Project(string input) => ApprovedIisTopologyFixture.Project(scope, scope, input, now);
        Observation Get(Collection report, string field) => report.Observations.Single(row => row.Field == field);
        var report = Project(fixture);
        check(report.Status == RunStatus.Success && Get(report, "declaredSiteCount").Value is 1 &&
            Get(report, "declaredApplicationCount").Value is 1 &&
            Get(report, "linkedVirtualDirectoryCount").Value is 2 &&
            Get(report, "directoryPathPresentCount").Value is 1 && Get(report, "directoryPathAbsentCount").Value is 1 &&
            Get(report, "declaredLocalBindingCount").Value is 1 && Get(report, "declaredSniCount").Value is 1 &&
            report.Observations.All(row => row is { EvidenceType: "Configured" } && row.ObservedAtUtc.Offset == TimeSpan.Zero),
            "Approved local IIS fixture XML maps site, application, virtual directory, path presence and SNI declaration with UTC provenance.");
        var dangling = Project(fixture.Replace("applicationPool=\"EMI_FIXTURE_POOL\"", "applicationPool=\"OtherPool\"", StringComparison.Ordinal));
        var emptyHost = Project(fixture.Replace("emi-fixture.invalid", "", StringComparison.Ordinal));
        const string conflictingBinding = """<binding protocol="https" sslFlags="0" bindingInformation="127.0.0.1:49153:emi-fixture.invalid" />""";
        var conflict = Project(fixture.Replace("</bindings>", conflictingBinding + "</bindings>", StringComparison.Ordinal));
        check(dangling.Status == RunStatus.Partial && Get(dangling, "incompleteVirtualDirectoryCount").Value is 2 &&
            emptyHost.Status == RunStatus.Partial && Get(emptyHost, "sniMissingHostCount").Value is 1 &&
            conflict.Status == RunStatus.Partial && Get(conflict, "conflictingBindingCount").Value is 1,
            "Missing pool links, SNI host and conflicting binding claims remain distinct.");
        const string originalIpv6Binding = """<binding protocol="https" sslFlags="1" bindingInformation="[2001:0DB8:0:0:0:0:0:1]:049153:EMI-FIXTURE.INVALID" />""";
        const string equivalentIpv6Binding = """<binding protocol="https" sslFlags="1" bindingInformation="2001:db8::1:49153:emi-fixture.invalid" />""";
        Collection WithBindings(string rows) => Project(fixture.Replace("<bindings>",
            "<bindings>" + rows, StringComparison.Ordinal));
        var equivalentBindings = WithBindings(originalIpv6Binding + equivalentIpv6Binding);
        var normalizedConflict = WithBindings(originalIpv6Binding +
            equivalentIpv6Binding.Replace("sslFlags=\"1\"", "sslFlags=\"0\"", StringComparison.Ordinal));
        check(equivalentBindings.Status == RunStatus.Success &&
            Get(equivalentBindings, "declaredLocalBindingCount").Value is 2 &&
            Get(equivalentBindings, "declaredSniCount").Value is 2 &&
            normalizedConflict.Status == RunStatus.Partial &&
            Get(normalizedConflict, "conflictingBindingCount").Value is 1 &&
            Get(normalizedConflict, "declaredSniCount").Value is 1,
            "Equivalent IPv6 and port spelling is one binding; conflicting SNI retains other binding evidence.");

        var distinctBindings = WithBindings("""
            <binding protocol="https" sslFlags="1" bindingInformation="*:49153:emi-fixture.invalid" />
            <binding protocol="https" sslFlags="1" bindingInformation="0.0.0.0:49153:emi-fixture.invalid" />
            <binding protocol="https" sslFlags="1" bindingInformation="[::ffff:127.0.0.1]:49153:emi-fixture.invalid" />
            <binding protocol="https" sslFlags="1" bindingInformation="127.0.0.1:49154:emi-fixture.invalid" />
            <binding protocol="https" sslFlags="1" bindingInformation="127.0.0.1:49153:other-fixture.invalid" />
            <binding protocol="http" bindingInformation="127.0.0.1:49153:emi-fixture.invalid" />
            """);
        var badBracketedAddress = WithBindings("""
            <binding protocol="https" sslFlags="1" bindingInformation="[2001:db8::1]:443:49153:emi-fixture.invalid" />
            """);
        check(distinctBindings.Status == RunStatus.Success &&
            Get(distinctBindings, "declaredLocalBindingCount").Value is 7 &&
            Get(distinctBindings, "declaredSniCount").Value is 6 &&
            badBracketedAddress.Status == RunStatus.Partial &&
            Get(badBracketedAddress, "invalidBindingCount").Value is 1 &&
            Get(badBracketedAddress, "declaredSniCount").Value is 1,
            "Different address types, ports, hosts and protocols remain distinct; an embedded extra port is invalid.");

        var numericScopes = WithBindings("""
            <binding protocol="https" sslFlags="1" bindingInformation="[fe80::1%1]:49153:emi-fixture.invalid" />
            <binding protocol="https" sslFlags="1" bindingInformation="[fe80::1%01]:49153:emi-fixture.invalid" />
            <binding protocol="https" sslFlags="1" bindingInformation="[fe80::1%2]:49153:emi-fixture.invalid" />
            <binding protocol="https" sslFlags="1" bindingInformation="[fe80::1%fixtureInterface]:49153:emi-fixture.invalid" />
            """);
        check(numericScopes.Status == RunStatus.Partial &&
            Get(numericScopes, "declaredSniCount").Value is 3 &&
            Get(numericScopes, "invalidBindingCount").Value is 1,
            "Numeric IPv6 scopes normalize without conflating distinct scopes or resolving interface names.");

        Collection WithDirectories(string rows) => Project(fixture.Replace("</application>",
            rows + "</application>", StringComparison.Ordinal));
        var identicalDirectories = WithDirectories("""
            <virtualDirectory path="/" physicalPath="C:\EMI_PATH_CANARY" />
            <virtualDirectory path="/ASSETS" physicalPath=" " />
            """);
        var differentTarget = WithDirectories("""<virtualDirectory path="/" physicalPath="D:\EMI_OTHER_CANARY" />""");
        var conflictingPresence = WithDirectories("""<virtualDirectory path="/" />""");
        check(identicalDirectories.Status == RunStatus.Success &&
            Get(identicalDirectories, "linkedVirtualDirectoryCount").Value is 2 &&
            Get(identicalDirectories, "directoryPathPresentCount").Value is 1 &&
            Get(identicalDirectories, "directoryPathAbsentCount").Value is 1 &&
            Get(identicalDirectories, "directoryDeclarationConflictCount").Value is 0 &&
            differentTarget.Status == RunStatus.Partial &&
            Get(differentTarget, "directoryDeclarationConflictCount").Value is 1 &&
            Get(differentTarget, "directoryPathPresentCount").Value is 1 &&
            Get(differentTarget, "directoryPathConflictCount").Value is 0 &&
            conflictingPresence.Status == RunStatus.Partial &&
            Get(conflictingPresence, "directoryDeclarationConflictCount").Value is 1 &&
            Get(conflictingPresence, "directoryPathConflictCount").Value is 1 &&
            Get(conflictingPresence, "directoryPathPresentCount").Value is 0 &&
            Get(conflictingPresence, "directoryPathAbsentCount").Value is 1 &&
            Get(conflictingPresence, "declaredSniCount").Value is 1,
            "Repeated directory declarations deduplicate; conflicts preserve independent path presence and SNI.");
        var oversizedDirectories = WithDirectories(string.Concat(Enumerable.Repeat(
            """<virtualDirectory path="/"/>""", IisVirtualDirectoryCoverage.MaximumRowsPerInput)));
        check(oversizedDirectories is { ErrorCode: "IisFixtureLimit", Observations.Count: 0 },
            "Repeated directory rows still count toward the raw input budget.");

        const string unsupportedBinding = """<binding protocol="unknown" bindingInformation="not-declared" />""";
        var mixedBindings = Project(fixture.Replace("</bindings>", unsupportedBinding + "</bindings>", StringComparison.Ordinal));
        var allInvalid = Project(fixture.Replace("""protocol="https" sslFlags="1" """, """protocol="unknown" sslFlags="1" """,
            StringComparison.Ordinal));
        check(mixedBindings.Status == RunStatus.Partial &&
            Get(mixedBindings, "linkedVirtualDirectoryCount").Value is 2 &&
            Get(mixedBindings, "declaredSniCount").Value is 1 &&
            Get(mixedBindings, "invalidBindingCount").Value is 1 &&
            allInvalid.Status == RunStatus.Partial && Get(allInvalid, "invalidBindingCount").Value is 1 &&
            Get(allInvalid, "declaredLocalBindingCount").Value is 0,
            "Unsupported binding rows do not erase independent virtual directories or other SNI declarations.");
        const string smallInvalid = """<binding/>""";
        var oversizedBindings = Project(fixture.Replace("</bindings>",
            string.Concat(Enumerable.Repeat(smallInvalid, IisVirtualDirectoryCoverage.MaximumRowsPerInput)) + "</bindings>",
            StringComparison.Ordinal));
        check(oversizedBindings is { ErrorCode: "IisFixtureLimit", Observations.Count: 0 },
            "Rejected IIS binding rows still count toward the input budget.");
        check(ApprovedIisTopologyFixture.Project(scope, Guid.NewGuid(), fixture, now)
                is { ErrorCode: "IisFixtureScopeNotApproved", Observations.Count: 0 } &&
            Project(fixture.Replace("<sites>", """<sites configSource="other.config">""", StringComparison.Ordinal))
                is { ErrorCode: "IisFixtureUnsupportedTopology", Observations.Count: 0 } &&
            Project("<!DOCTYPE configuration [<!ENTITY x SYSTEM 'file:///never-read'>]>" + fixture)
                is { ErrorCode: "IisFixtureMalformed", Observations.Count: 0 } &&
            Project(new string(' ', ApprovedIisTopologyFixture.MaximumCharacters + 1))
                is { ErrorCode: "IisFixtureLimit", Observations.Count: 0 },
            "Mismatched scopes, redirects, embedded XML entities and excess input never acquire local topology coverage.");

        var directory = Directory.CreateTempSubdirectory("emi-approved-iis-topology-");
        try
        {
            var scan = new ScanReport("0.1.0", "0.1.0", Guid.NewGuid(), "fixture", "custom", now, now, report.Status,
                [new(Guid.NewGuid(), new("11", "IIS"), now, now, 0, report)]);
            ReportWriter.Write(scan, directory);
            var validator = ReportValidator.LoadSnapshot(directory);
            string html = File.ReadAllText(Path.Combine(directory.FullName, "index.html"));
            string json = JsonSerializer.Serialize(validator.Report, ReportWriter.Json);
            check(validator is { Validation.Valid: true, Classification: DataClassification.Restricted } &&
                html.Contains("directoryPathPresentCount", StringComparison.Ordinal) &&
                html.Contains("not effective configuration", StringComparison.Ordinal) &&
                new[] { "EMI_PATH_CANARY", "EMI_FIXTURE_SITE", "EMI_FIXTURE_POOL", "emi-fixture.invalid",
                    "127.0.0.1:49153", "/assets", scope.ToString("N") }.All(marker =>
                        !html.Contains(marker, StringComparison.Ordinal) && !json.Contains(marker, StringComparison.Ordinal)),
                "Standard bundles contain supplied IIS topology counts but no source paths, site or pool names, addresses, or raw XML.");
        }
        finally { directory.Delete(recursive: true); }
    }

    private static async Task CheckApprovedConfigurationRoots(Action<bool, string> check)
    {
        Guid scope = Guid.NewGuid(), snapshot = Guid.NewGuid(), portal = Guid.NewGuid(), sub = Guid.NewGuid(),
            secondary = Guid.NewGuid(), owner = Guid.NewGuid();
        var now = new DateTimeOffset(2026, 12, 10, 9, 0, 0, TimeSpan.Zero);
        const string fixture = """
            <configuration><system.applicationHost>
              <applicationPools><add name="fixture-pool"/></applicationPools>
              <sites><site name="fixture-site">
                <application path="/" applicationPool="fixture-pool">
                  <virtualDirectory path="/" physicalPath="c:\Fixture\Portal\"/>
                  <virtualDirectory path="/assets" physicalPath="D:\Fixture\Assets"/>
                </application>
                <application path="/shop" applicationPool="fixture-pool">
                  <virtualDirectory path="/" physicalPath="D:\Fixture\Store"/>
                </application>
                <application path="/adjacent" applicationPool="fixture-pool">
                  <virtualDirectory path="/" physicalPath="C:\Fixture\Portal2"/>
                </application>
                <application path="/remote" applicationPool="fixture-pool">
                  <virtualDirectory path="/" physicalPath="\\fixture-server\share"/>
                </application>
              </site></sites>
            </system.applicationHost></configuration>
            """;
        ApprovedIisConfigurationRoot[] mappings =
        [
            new(portal, @"C:\Fixture\Portal"), new(sub, @"D:\Fixture\Store"), new(secondary, @"D:\Fixture\Assets")
        ];
        IisConfigurationRootSelection Select(string xml) =>
            ApprovedIisTopologyFixture.SelectConfigurationRoots(scope, scope, xml, now, mappings);

        var selected = Select(fixture);
        check(selected.ErrorCode is null && selected.SelectedRoots.ToHashSet().SetEquals([portal, sub]) &&
            selected.RejectedApplicationRoots == 2 && selected.AmbiguousApplicationRoots == 0,
            "Only exact approved root virtual directories of IIS applications are candidates; secondary, neighboring and remote directories are not adopted.");
        var sharedRoot = Select(fixture.Replace(@"D:\Fixture\Store", @"C:\Fixture\Portal", StringComparison.Ordinal));
        var sharedPlacements = ApprovedApplicationRootCoverage.Summarize([portal, sub, secondary], sharedRoot.Placements);
        check(sharedRoot.SelectedRoots.SequenceEqual([portal]) && sharedPlacements is
            { ApprovedRoots: 3, RootsWithApplications: 1, DistinctPlacements: 2, RootsWithMultipleApplications: 1,
                RootsWithoutApplicationObservations: 2 },
            "Two distinct declared applications retain independent placements when they share one approved directory.");
        var sameApplication = fixture.Replace("""<virtualDirectory path="/assets" physicalPath="D:\Fixture\Assets"/>""",
                """<virtualDirectory path="/" physicalPath="C:\Fixture\Portal"/>""", StringComparison.Ordinal);
        check(Select(sameApplication).Placements.Count == 2,
            "Repeated equivalent virtual-root declarations do not create an extra application placement.");
        var conflicted = Select(fixture.Replace("""path="/assets" """, """path="/" """, StringComparison.Ordinal));
        check(conflicted.AmbiguousApplicationRoots == 1 && conflicted.SelectedRoots.SequenceEqual([sub]) &&
            conflicted.Placements.Count == 1 && conflicted.Placements[0].RootKey == sub,
            "Two differing physical paths for the same application root must not authorize either root.");
        check(Select("<!DOCTYPE configuration []>" + fixture).SelectedRoots.Count == 0 &&
            ApprovedIisTopologyFixture.SelectConfigurationRoots(scope, scope, fixture, now,
                [new(portal, @"C:\"), new(sub, @"D:\Fixture\Store")]).ErrorCode == "IisConfigurationRootsNotApproved" &&
            Select(fixture.Replace(@"c:\Fixture\Portal\", @"c:\Fixture\More\..\Portal", StringComparison.Ordinal))
                .SelectedRoots.SequenceEqual([sub]),
            "Drive-wide approvals, relative segments and external XML constructs do not admit roots.");

        var approval = new ApprovedConfigurationOwnershipScope(scope, snapshot, now.AddMinutes(-1),
            now.AddMinutes(1), [portal, sub, secondary]);
        var snapshotEvidence = new SuppliedIisConfigurationRootSnapshot(scope, snapshot, now, fixture);
        var clock = new IisFixtureClock(now);
        var requested = new List<Guid>();
        ValueTask<SuppliedConfigurationRootDiscovery?> Probe(ConfigurationMetadataProbeRequest request, CancellationToken token)
        {
            token.ThrowIfCancellationRequested();
            requested.Add(request.Root);
            return ValueTask.FromResult<SuppliedConfigurationRootDiscovery?>(new(request.Scope, request.Snapshot,
                request.Root, now, ConfigurationRootEvidenceState.Enumerated,
                [new(new(request.Root, Guid.NewGuid(), owner), "appsettings.Staging.json", now)]));
        }
        var scannerModule = ScopedConfigurationOwnershipCollector.ForIisDiscovery(approval, mappings,
            snapshotEvidence, Probe, clock);
        var scan = await new Scanner(new CollectorRegistry([scannerModule]), clock)
            .ScanAsync("fixture", "custom", [scannerModule.Descriptor], default);
        var observations = scan.Runs.Single().Result.Observations;
        check(requested.ToHashSet().SetEquals([portal, sub]) && requested.Count == 2 &&
            observations.Count(row => row is { Field: "sourceFamily", Value: "DotNet" }) == 2 &&
            observations.Any(row => row is { Field: "rootEvidence", Value: "NotCollected" }),
            "The standard configuration scanner sends only matched approved opaque roots to the injected metadata provider.");
        var mismatched = ScopedConfigurationOwnershipCollector.ForIisDiscovery(approval, mappings,
            snapshotEvidence with { Snapshot = Guid.NewGuid() }, Probe, clock);
        check((await mismatched.CollectAsync(default)).ErrorCode == "ConfigurationOwnershipNotCollected" && requested.Count == 2,
            "Foreign IIS snapshots and unselected roots cannot invoke the configuration provider.");
        var folder = Directory.CreateTempSubdirectory("emi-approved-iis-config-roots-");
        try
        {
            ReportWriter.Write(scan, folder);
            check(ReportValidator.LoadSnapshot(folder).Validation.Valid &&
                new[] { "index.html", "summary.json" }.All(file =>
                {
                    var html = File.ReadAllText(Path.Combine(folder.FullName, file));
                    return html.Contains("DotNet", StringComparison.Ordinal) &&
                        !html.Contains(@"Fixture\Portal", StringComparison.OrdinalIgnoreCase) &&
                        !html.Contains("appsettings.", StringComparison.OrdinalIgnoreCase) &&
                        !html.Contains("fixture-server", StringComparison.OrdinalIgnoreCase) &&
                        !html.Contains(portal.ToString("N"), StringComparison.OrdinalIgnoreCase);
                }), "IIS-derived configuration evidence reports only approved source families, never paths, names or root IDs.");
        }
        finally { folder.Delete(recursive: true); }
    }

    private static void CheckApprovedLocalConfiguration(Action<bool, string> check)
    {
        Guid scope = Guid.NewGuid(), snapshot = Guid.NewGuid(), server = Guid.NewGuid(), other = Guid.NewGuid();
        var now = new DateTimeOffset(2026, 12, 9, 20, 0, 0, TimeSpan.FromHours(3.5));
        var role = new SuppliedIisObservation<IisInstallationEvidence>(scope, snapshot, server, now, IisInstallationEvidence.Installed);
        var declared = new SuppliedIisObservation<IisConfigurationSource>(scope, snapshot, server, now.AddMinutes(-1), IisConfigurationSource.Local);
        var effective = new SuppliedIisObservation<SuppliedIisEffectiveRead>(scope, snapshot, server, now,
            new(IisConfigurationRead.Readable, IisConfigurationSource.Local));
        Collection Project(SuppliedIisObservation<IisInstallationEvidence>? installation,
            SuppliedIisObservation<IisConfigurationSource>? declaration, SuppliedIisObservation<SuppliedIisEffectiveRead>? read) =>
            ApprovedIisConfigurationReport.Project(scope, snapshot, server, now, installation, declaration, read);
        Observation Get(Collection report, string field) => report.Observations.Single(item => item.Field == field);

        var valid = Project(role, declared, effective);
        check(valid.Status == RunStatus.Success &&
            Get(valid, "roleEvidence") is { Value: "Installed", EvidenceType: "Observed" } &&
            Get(valid, "declaredConfigurationSource") is { Value: "Local", EvidenceType: "Configured" } &&
            Get(valid, "localEffectiveReadEvidence") is { Value: "Readable", EvidenceType: "Observed" } &&
            Get(valid, "configurationEvidenceOutcome").Value is "EffectiveLocal",
            "A declared local source agrees only with independently supplied effective-read and installed role evidence.");
        var limited = Project(role, declared, effective with { Evidence = new(IisConfigurationRead.AccessDenied, IisConfigurationSource.Unknown) });
        check(limited.Status == RunStatus.Partial &&
            Get(limited, "roleEvidence").Value is "Installed" &&
            Get(limited, "declaredConfigurationSource").Value is "Local" &&
            Get(limited, "configurationEvidenceOutcome").Value is "AccessDenied" &&
            limited.Observations.All(item => item.Field != "observedEffectiveSource"),
            "A local declaration and installed role do not fill a denied effective read.");
        var shared = Project(role, declared, effective with { Evidence = new(IisConfigurationRead.Readable, IisConfigurationSource.Shared) });
        var foreign = Project(role, declared, effective with { ServerReference = other });
        check(shared.Status == RunStatus.Partial &&
            Get(shared, "configurationEvidenceOutcome").Value is "SharedEffectiveConfigurationOutOfScope" &&
            shared.Observations.All(item => item.Field != "observedEffectiveSource") &&
            Get(foreign, "configurationEvidenceOutcome").Value is "IncompatibleEvidence",
            "Shared and foreign observations cannot become local effective configuration.");
        check(Get(Project(null, declared, effective), "configurationEvidenceOutcome").Value is "LocalEffectiveReadWithUnconfirmedRole" &&
            Get(Project(role, declared, effective with { ObservedAt = now.AddMinutes(-20) }),
                "configurationEvidenceOutcome").Value is "OutsideComparisonWindow" &&
            Get(Project(role with { Evidence = IisInstallationEvidence.NotInstalled }, declared, effective),
                "configurationEvidenceOutcome").Value is "Conflicting",
            "Missing role, stale observations and contradictions retain distinct outcomes.");

        var directory = Directory.CreateTempSubdirectory("emi-approved-iis-configuration-");
        try
        {
            var scan = new ScanReport("0.1.0", "0.1.0", Guid.NewGuid(), "fixture", "custom", now, now, valid.Status,
                [new(Guid.NewGuid(), new("11", "IIS"), now, now, 0, valid)]);
            ReportWriter.Write(scan, directory);
            var validator = ReportValidator.LoadSnapshot(directory);
            string html = File.ReadAllText(Path.Combine(directory.FullName, "index.html"));
            string json = JsonSerializer.Serialize(validator.Report, ReportWriter.Json);
            check(validator is { Validation.Valid: true, Classification: DataClassification.Restricted } &&
                html.Contains("configurationEvidenceOutcome", StringComparison.Ordinal) &&
                html.Contains("No configuration file access", StringComparison.Ordinal) &&
                new[] {scope, snapshot, server, other}.All(id =>
                    !html.Contains(id.ToString("D"), StringComparison.OrdinalIgnoreCase) &&
                    !json.Contains(id.ToString("D"), StringComparison.OrdinalIgnoreCase)),
                "Standard bundles show local configuration coverage but no approved scope or server identifiers.");
        }
        finally { directory.Delete(recursive: true); }
    }

    private static void CheckApprovedLogCorrelation(Action<bool, string> check)
    {
        Guid scope = Guid.NewGuid(), snapshot = Guid.NewGuid(), site = Guid.NewGuid(), pool = Guid.NewGuid(),
            source = Guid.NewGuid(), other = Guid.NewGuid();
        var now = new DateTimeOffset(2026, 12, 9, 20, 0, 0, TimeSpan.FromHours(3.5));
        var window = new ApprovedIisLogWindow(scope, snapshot, site, pool, source, now.AddMinutes(-20), now);
        var topology = new SuppliedIisTopologyLink(scope, snapshot, site, pool, source,
            now.AddMinutes(-15), SuppliedIisTopologyAssociation.Declared);
        var worker = new SuppliedIisRuntimeSample(scope, snapshot, pool, now.AddMinutes(-10), IisWorkerSample.RunningObserved);
        var log = new SuppliedIisLogWindow(window, new(LogAccessAttempt.Readable, LogFormatEvidence.Supported,
            LogWindowEvidence.Complete, 3));
        Collection Project(SuppliedIisTopologyLink? t, SuppliedIisRuntimeSample? r, SuppliedIisLogWindow? l) =>
            ApprovedIisLogWindowReport.Project(window, now, t, r, l);
        Observation Get(Collection report, string field) => report.Observations.Single(item => item.Field == field);

        var valid = Project(topology, worker, log);
        check(valid.Status == RunStatus.Success &&
            Get(valid, "topologyAssociationCoverage") is { Value: "Declared", EvidenceType: "Configured" } &&
            Get(valid, "workerObservationCoverage") is { Value: "RunningObserved", EvidenceType: "Observed" } &&
            Get(valid, "observedWindowRecordCount").Value is 3 &&
            Get(valid, "logSourceWindowCoverage").Value is "IndependentProvenanceNotSupplied" &&
            Get(valid, "temporalCorrelation").Value is "ComparableEvidenceInApprovedWindow" &&
            Get(valid, "temporalCorrelationBasis").Value is "SuppliedEvidenceOnly",
            "Only the exact approved site, pool, log source and window can correlate independent observations.");
        var laterReport = ApprovedIisLogWindowReport.Project(window, now.AddMinutes(2), topology, worker,
            log with { CapturedAt = now.AddMinutes(1) });
        check(Get(valid, "logAggregateCaptureCoverage").Value is "CaptureTimeNotSupplied" &&
            laterReport.Status == RunStatus.Success &&
            Get(laterReport, "logAggregateCapturedAtUtc") is { Value: DateTimeOffset capture } &&
            capture == now.AddMinutes(1).ToUniversalTime() && capture.Offset == TimeSpan.Zero &&
            Get(laterReport, "observedWindowRecordCount").ObservedAtUtc == capture,
            "The supplied aggregate capture is separate from the report time, while legacy input remains explicitly unstamped.");
        foreach (var invalidCapture in new[] { window.Start.AddTicks(-1), window.End.AddTicks(-1), now.AddTicks(1) })
        {
            var rejectedCapture = Project(topology, worker, log with { CapturedAt = invalidCapture });
            check(rejectedCapture.Status == RunStatus.Partial &&
                Get(rejectedCapture, "logWindowCoverage").Value is "CaptureTimeInconsistent" &&
                Get(rejectedCapture, "workerObservationCoverage").Value is "RunningObserved" &&
                rejectedCapture.Observations.All(o => o.Field is not ("observedWindowRecordCount" or "logAggregateCapturedAtUtc")),
                "Out-of-window capture cannot substantiate a complete aggregate or suppress independent worker evidence.");
        }
        var compatiblePartial = Project(topology, worker, log with
        {
            CapturedAt = window.End.AddTicks(-1),
            Coverage = log.Coverage with { Window = LogWindowEvidence.Partial }
        });
        check(compatiblePartial.Status == RunStatus.Partial &&
            Get(compatiblePartial, "logAggregateCaptureCoverage").Value is "SuppliedCaptureTime" &&
            Get(compatiblePartial, "observedPartialRecordCount").Value is 3,
            "An in-window acquisition may substantiate a partial sample, not the complete window.");
        var limited = Project(topology, worker, log with { Coverage = new(LogAccessAttempt.AccessDenied) });
        var empty = Project(topology, worker with { Worker = IisWorkerSample.NoWorkerObserved },
            log with { Coverage = log.Coverage with { ObservedRecords = 0 } });
        check(limited.Status == RunStatus.Partial && Get(limited, "logWindowCoverage").Value is "AccessDenied" &&
            limited.Observations.All(item => item.Field != "observedWindowRecordCount") &&
            empty.Status == RunStatus.Success && Get(empty, "logWindowCoverage").Value is "EmptyWindow" &&
            Get(empty, "observedWindowRecordCount").Value is 0,
            "Denied evidence is never an empty window; zero requires explicit complete log coverage.");
        var mismatch = Project(topology with { Site = other }, worker with { ObservedAt = now },
            log with { Window = window with { Start = window.Start.AddMinutes(1) } });
        check(mismatch.Status == RunStatus.Partial &&
            Get(mismatch, "topologyAssociationCoverage").Value is "ScopeMismatch" &&
            Get(mismatch, "workerObservationCoverage").Value is "OutsideWindow" &&
            Get(mismatch, "logWindowCoverage").Value is "WindowMismatch",
            "Foreign topology, end-boundary samples and overlapping but nonidentical windows never correlate.");
        var uncertain = Project(topology, worker, log with { Coverage = log.Coverage with { Window = LogWindowEvidence.Unknown } });
        check(uncertain.Status == RunStatus.Partial && Get(uncertain, "logWindowCoverage").Value is "RetentionOrCoverageGap" &&
            uncertain.Observations.All(item => item.Field != "observedWindowRecordCount") &&
            Get(uncertain, "observedPartialRecordCount") is { Value: 3, ValueStatus: "Partial", Unit: "count" } &&
            Get(uncertain, "temporalCorrelation").Value is "MissingComparableEvidence",
            "A positive partial sample is useful evidence but never a complete time-window count or corroboration.");
        foreach (int? observed in new int?[] { null, 0 })
        {
            var readableUnknown = Project(topology, worker, log with
                { Coverage = log.Coverage with { Window = LogWindowEvidence.Unknown, ObservedRecords = observed } });
            check(readableUnknown.Status == RunStatus.Partial &&
                Get(readableUnknown, "logWindowCoverage").Value is "RetentionOrCoverageGap" &&
                Get(readableUnknown, "temporalCorrelationBasis").Value is "NotComparable" &&
                readableUnknown.Observations.All(item =>
                    item.Field is not ("observedWindowRecordCount" or "observedPartialRecordCount")),
                "A supported read with unknown coverage has a coverage gap, not an unobserved source or a verified empty window.");
        }
        var unattempted = Project(topology, worker, log with { Coverage = new(LogAccessAttempt.NotAttempted) });
        var unsupported = Project(topology, worker, log with
            { Coverage = new(LogAccessAttempt.Readable, LogFormatEvidence.Unsupported) });
        check(Get(unattempted, "logWindowCoverage").Value is "Unobserved" &&
            Get(unsupported, "logWindowCoverage").Value is "UnsupportedFormat",
            "A missing read and unsupported format stay distinct from successful reads with unknown window coverage.");
        var partialZero = Project(topology, worker, log with
            { Coverage = log.Coverage with { Window = LogWindowEvidence.Partial, ObservedRecords = 0 } });
        var overLimit = Project(topology, worker, log with
            { Coverage = log.Coverage with { Window = LogWindowEvidence.Partial, ObservedRecords = 100_001 } });
        var invalidPositive = Project(topology, worker, log with
            { Coverage = log.Coverage with { Access = LogAccessAttempt.AccessDenied, Window = LogWindowEvidence.Partial } });
        check(Get(partialZero, "logWindowCoverage").Value is "RetentionOrCoverageGap" &&
            Get(overLimit, "logWindowCoverage").Value is "LimitExceeded" &&
            Get(invalidPositive, "logWindowCoverage").Value is "InvalidEvidence" &&
            new[] { partialZero, overLimit, invalidPositive, mismatch }.All(result => result.Observations.All(item =>
                item.Field is not ("observedWindowRecordCount" or "observedPartialRecordCount"))),
            "An incomplete zero, inadmissible count or mismatched window never becomes a reported total.");


        var grant = new LogSourceApproval(scope, source, ApplicationLogSourceKind.Framework, window.Start, now.AddMinutes(2));
        var sourceClaim = new SuppliedLogSourceProvenance(snapshot,
            new LogSourceDeclaration(scope, source, grant.Kind, ApplicationLogSourceState.Declared, now.AddMinutes(-5)));
        Collection Joined(LogSourceApproval? approvedSource, SuppliedLogSourceProvenance? evidence) =>
            ApprovedIisLogWindowReport.Project(window, now, topology, worker, log, approvedSource, evidence);
        var joined = Joined(grant, sourceClaim);
        check(joined.Status == RunStatus.Success &&
            Get(joined, "logSourceProvenanceCoverage").Value is "Declared" &&
            Get(joined, "approvedLogSourceCategory").Value is "Framework" &&
            Get(joined, "logSourceWindowCoverage").Value is "InsideWindow" &&
            Get(joined, "temporalCorrelation").Value is "ComparableEvidenceInApprovedWindow" &&
            Get(joined, "temporalCorrelationBasis").Value is "IndependentSourceCorroborated",
            "Independently approved source provenance supports exact IIS correlation");
        var widerGrant = grant with { GrantedAt = window.Start.AddMinutes(-1) };
        Collection CaptureAt(DateTimeOffset captured) => Joined(widerGrant,
            sourceClaim with { Declaration = sourceClaim.Declaration with { CapturedAt = captured } });
        var beforeWindow = CaptureAt(window.Start.AddTicks(-1));
        var endBoundary = CaptureAt(window.End);
        check(new[] { beforeWindow, endBoundary }.All(report => report.Status == RunStatus.Partial &&
                Get(report, "logSourceProvenanceCoverage").Value is "Declared" &&
                Get(report, "logSourceWindowCoverage").Value is "OutsideWindow" &&
                Get(report, "observedWindowRecordCount").Value is 3 &&
                Get(report, "temporalCorrelation").Value is "MissingComparableEvidence" &&
                Get(report, "temporalCorrelationBasis").Value is "NotComparable") &&
            CaptureAt(window.Start).Status == RunStatus.Success,
            "An independently valid source capture corroborates only the half-open approved IIS window; other evidence is preserved.");
        var deniedSource = Joined(grant, sourceClaim with
            { Declaration = sourceClaim.Declaration with { State = ApplicationLogSourceState.AccessDenied } });
        check(deniedSource.Status == RunStatus.Partial &&
            Get(deniedSource, "logSourceProvenanceCoverage").Value is "AccessDenied" &&
            Get(deniedSource, "observedWindowRecordCount").Value is 3 &&
            Get(deniedSource, "temporalCorrelation").Value is "MissingComparableEvidence" &&
            Get(deniedSource, "temporalCorrelationBasis").Value is "NotComparable",
            "Denied source provenance preserves independent log counts without certifying correlation");
        check(Get(Joined(grant, sourceClaim with { Snapshot = other }), "logSourceProvenanceCoverage").Value is "ScopeMismatch" &&
            Get(Joined(grant, sourceClaim with { Declaration = sourceClaim.Declaration with { Source = other } }),
                "logSourceProvenanceCoverage").Value is "ScopeMismatch",
            "Foreign snapshots and source identities cannot corroborate an IIS association");
        check(Get(Joined(grant with { ExpiresAt = now }, sourceClaim), "logSourceProvenanceCoverage").Value is "ScopeNotApproved" &&
            Get(Joined(null, sourceClaim), "logSourceProvenanceCoverage").Value is "ScopeNotApproved" &&
            Get(Joined(grant, null), "logSourceProvenanceCoverage").Value is "NotCollected",
            "Expired, absent and uncollected source approval states stay distinct");
        check(Get(Joined(grant, sourceClaim with { Declaration = sourceClaim.Declaration with { CapturedAt = now.AddTicks(1) } }),
            "logSourceProvenanceCoverage").Value is "OutsideCaptureWindow" &&
            Get(Joined(grant, sourceClaim with { Declaration = sourceClaim.Declaration with { Kind = ApplicationLogSourceKind.Rolled } }),
                "logSourceProvenanceCoverage").Value is "ScopeMismatch",
            "Future captures and category mismatches cannot establish provenance");

        var directory = Directory.CreateTempSubdirectory("emi-approved-iis-log-window-");
        try
        {
            var scan = new ScanReport("0.1.0", "0.1.0", Guid.NewGuid(), "fixture", "custom", now, now, joined.Status,
                [new(Guid.NewGuid(), new("11", "IIS"), now, now, 0, joined)]);
            ReportWriter.Write(scan, directory);
            var validator = ReportValidator.LoadSnapshot(directory);
            string html = File.ReadAllText(Path.Combine(directory.FullName, "index.html"));
            string json = JsonSerializer.Serialize(validator.Report, ReportWriter.Json);
            check(validator is { Validation.Valid: true, Classification: DataClassification.Restricted } &&
                html.Contains("temporalCorrelation", StringComparison.Ordinal) &&
                html.Contains("logSourceProvenanceCoverage", StringComparison.Ordinal) &&
                html.Contains("IndependentSourceCorroborated", StringComparison.Ordinal) &&
                json.Contains("IndependentSourceCorroborated", StringComparison.Ordinal) &&
                html.Contains("does not prove causation", StringComparison.Ordinal) &&
                new[] {scope, snapshot, site, pool, source, other}.All(id =>
                    !html.Contains(id.ToString("D"), StringComparison.OrdinalIgnoreCase) &&
                    !json.Contains(id.ToString("D"), StringComparison.OrdinalIgnoreCase)),
                "Standard reports preserve temporal limits without outputting identity references or payloads.");
        }
        finally { directory.Delete(recursive: true); }
    }

    private static async Task CheckScopedIisScan(Action<bool, string> check)
    {
        var clock = new IisFixtureClock(new DateTimeOffset(2026, 12, 9, 20, 0, 0, TimeSpan.Zero));
        var at = clock.GetUtcNow();
        var approval = new IisConfigurationCollectionScope(Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(), at.AddMinutes(2))
        {
            StartsAt = at.AddMinutes(-1)
        };
        var inputs = new SuppliedIisConfigurationInputs(
            new(approval.Scope, approval.Snapshot, approval.ServerReference, at, IisInstallationEvidence.Installed),
            new(approval.Scope, approval.Snapshot, approval.ServerReference, at, IisConfigurationSource.Local),
            new(approval.Scope, approval.Snapshot, approval.ServerReference, at,
                new(IisConfigurationRead.Readable, IisConfigurationSource.Local)));
        int calls = 0;
        bool receivedExactScope = false;
        ValueTask<SuppliedIisConfigurationInputs> Supply(IisConfigurationCollectionScope approved, CancellationToken token)
        {
            token.ThrowIfCancellationRequested();
            receivedExactScope = approved == approval;
            calls++;
            return ValueTask.FromResult(inputs);
        }

        var missing = new ScopedIisConfigurationCollector(approval with { Snapshot = Guid.Empty }, Supply, clock);
        var expired = new ScopedIisConfigurationCollector(approval with { ExpiresAt = at }, Supply, clock);
        check((await missing.CollectAsync(default)).Status == RunStatus.Skipped &&
            (await expired.CollectAsync(default)).Status == RunStatus.Skipped && calls == 0,
            "Incomplete and expired IIS approval scopes cannot invoke the provider.");

        var collector = new ScopedIisConfigurationCollector(approval, Supply, clock);
        var scanner = new Scanner(new CollectorRegistry([collector]), clock);
        var scan = await scanner.ScanAsync("fixture-machine", "custom", [collector.Descriptor], default);
        check(scan.Status == RunStatus.Success && receivedExactScope && calls == 1 &&
            scan.Runs.Single().Result.Observations.Any(item =>
                item.Field == "configurationEvidenceOutcome" && item.Value is "EffectiveLocal"),
            "The standard scanner can project exactly scoped supplied IIS evidence without registering an operating system reader.");

        const string redirection = """
            <configuration><configurationRedirection enabled="true" path="TARGET_CANARY" /></configuration>
            """;
        const string combinedTopologyXml = """
            <configuration><system.applicationHost>
              <applicationPools><add name="fixture-pool"/></applicationPools>
              <sites><site name="fixture-site">
                <application path="/" applicationPool="fixture-pool">
                  <virtualDirectory path="/" physicalPath="C:\FIRST_CANARY"/>
                  <virtualDirectory path="/"/>
                </application>
                <bindings><binding protocol="https" sslFlags="1" bindingInformation="*:49153:fixture.invalid"/></bindings>
              </site></sites>
            </system.applicationHost></configuration>
            """;
        var shared = new SuppliedIisObservation<SuppliedIisInertSharedConfiguration>(
            approval.Scope, approval.Snapshot, approval.ServerReference, at, new(redirection));
        async Task<ScanReport> ScanShared(SuppliedIisObservation<SuppliedIisInertSharedConfiguration> sample)
        {
            var adapter = new ScopedIisConfigurationCollector(approval, (_, _) =>
                ValueTask.FromResult(inputs with
                {
                    SharedConfiguration = sample,
                    LocalTopology = new(approval.Scope, approval.Snapshot, approval.ServerReference, at, new(combinedTopologyXml))
                }), clock);
            return await new Scanner(new CollectorRegistry([adapter]), clock)
                .ScanAsync("fixture", "custom", [adapter.Descriptor], default);
        }
        foreach (var (sample, expected, evidenceType) in
            new (SuppliedIisObservation<SuppliedIisInertSharedConfiguration>, string, string)[]
        {
            (shared, "DeclaredEnabled", "Configured"),
            (shared with { Evidence = new(redirection.Replace("true", "FALSE")) }, "DeclaredDisabled", "Configured"),
            (shared with { Evidence = new("<configuration/>") }, "MissingDeclaration", "Inferred"),
            (shared with { Evidence = new("<configuration><configurationRedirection/></configuration>") },
                "MissingEnabledFlag", "Inferred"),
            (shared with { Evidence = new(redirection.Replace("true", "maybe")) }, "InvalidEnabledFlag", "Inferred"),
            (shared with { Evidence = new(redirection.Replace("</configuration>",
                "<configurationRedirection enabled=\"false\"/></configuration>")) }, "Ambiguous", "Inferred"),
            (shared with { Evidence = new(redirection.Replace("path=", "configSource=")) }, "Unsupported", "Inferred"),
            (shared with { Evidence = new("<!DOCTYPE configuration>" + redirection) }, "Malformed", "Inferred"),
            (shared with { Evidence = new(new string(' ', 16 * 1024 + 1)) }, "LimitExceeded", "Inferred"),
            (shared with { Snapshot = Guid.NewGuid() }, "ScopeMismatch", "Inferred"),
            (shared with { ObservedAt = at.AddMinutes(-2) }, "OutsideCaptureWindow", "Inferred"),
            (shared with { ObservedAt = at.AddMinutes(1) }, "InvalidEvidence", "Inferred")
        })
        {
            var combined = await ScanShared(sample);
            var result = combined.Runs.Single().Result;
            check(result.Observations.Any(item => item.Field == "sharedConfigurationDeclaration" &&
                    Equals(item.Value, expected) && item.EvidenceType == evidenceType) &&
                result.Observations.Any(item => item.Field == "directoryDeclarationConflictCount" && item.Value is 1) &&
                result.Observations.Any(item => item.Field == "declaredSniCount" && item.Value is 1) &&
                result.Observations.Any(item => item.Field == "observedEffectiveSource" && item.Value is "Local"),
                $"Shared declaration {expected} does not erase directory conflicts, SNI or effective local observations.");
        }
        var reportDirectory = Directory.CreateTempSubdirectory("emi-iis-shared-report-");
        try
        {
            ReportWriter.Write(await ScanShared(shared), reportDirectory);
            var valid = ReportValidator.LoadSnapshot(reportDirectory);
            string html = File.ReadAllText(Path.Combine(reportDirectory.FullName, "index.html"));
            string json = JsonSerializer.Serialize(valid.Report, ReportWriter.Json);
            check(valid.Validation.Valid && html.Contains("DeclaredEnabled", StringComparison.Ordinal) &&
                json.Contains("sharedConfigurationDeclaration", StringComparison.Ordinal) &&
                new[] { "TARGET_CANARY", "FIRST_CANARY", "fixture.invalid" }.All(marker =>
                    !html.Contains(marker, StringComparison.Ordinal) && !json.Contains(marker, StringComparison.Ordinal)),
                "Both standard report outputs retain shared-configuration state without underlying destinations.");
        }
        finally { reportDirectory.Delete(recursive: true); }

        var approvedWindow = new ApprovedIisLogWindow(approval.Scope, approval.Snapshot, Guid.NewGuid(),
            Guid.NewGuid(), Guid.NewGuid(), at.AddMinutes(-12), at.AddMinutes(-1));
        var windowClaims = new SuppliedIisLogCorrelation(
            new(approval.Scope, approval.Snapshot, approvedWindow.Site, approvedWindow.Pool, approvedWindow.LogSource,
                at.AddMinutes(-5), SuppliedIisTopologyAssociation.Declared),
            new(approval.Scope, approval.Snapshot, approvedWindow.Pool, at.AddMinutes(-4), IisWorkerSample.RunningObserved),
            new(approvedWindow, new(LogAccessAttempt.Readable, LogFormatEvidence.Supported, LogWindowEvidence.Complete, 4)));

        async Task<ScanReport> ScanCorrelation(ApprovedIisLogWindow? window, SuppliedIisLogCorrelation? claims)
        {
            var configured = approval with { ApprovedLogWindow = window };
            var adapter = new ScopedIisConfigurationCollector(configured, (_, _) =>
                ValueTask.FromResult(inputs with { LogCorrelation = claims }), clock);
            return await new Scanner(new CollectorRegistry([adapter]), clock)
                .ScanAsync("fixture", "custom", [adapter.Descriptor], default);
        }
        var correlated = await ScanCorrelation(approvedWindow, windowClaims);
        var correlatedRows = correlated.Runs.Single().Result.Observations;
        check(correlated.Status == RunStatus.Success &&
            correlatedRows.Any(row => row.Field == "temporalCorrelation" && row.Value is "ComparableEvidenceInApprovedWindow") &&
            correlatedRows.Any(row => row.Field == "observedWindowRecordCount" && row.Value is 4),
            "Approved IIS correlation appears through the standard scanner with bounded complete log counts.");
        var unapprovedCorrelation = await ScanCorrelation(null, windowClaims);
        check(unapprovedCorrelation.Status == RunStatus.Success &&
            unapprovedCorrelation.Runs.Single().Result.Observations.All(row => row.Entity != "iis.approvedCorrelation"),
            "A caller cannot make IIS log correlation visible without an explicit approved window.");
        var mismatchedApproval = await ScanCorrelation(approvedWindow with { Snapshot = Guid.NewGuid() }, windowClaims);
        check(mismatchedApproval.Status == RunStatus.Partial &&
            mismatchedApproval.Runs.Single().Result.Observations.Any(row =>
                row.Field == "temporalCorrelation" && row.Value is "ScopeNotApproved") &&
            mismatchedApproval.Runs.Single().Result.Observations.All(row => row.Field != "observedWindowRecordCount"),
            "Foreign window approval does not grant aggregate log coverage.");
        var deniedCorrelation = await ScanCorrelation(approvedWindow, windowClaims with
        {
            Log = new(approvedWindow, new(LogAccessAttempt.AccessDenied))
        });
        var deniedRows = deniedCorrelation.Runs.Single().Result.Observations;
        check(deniedCorrelation.Status == RunStatus.Partial &&
            deniedRows.Any(row => row.Field == "logWindowCoverage" && row.Value is "AccessDenied") &&
            deniedRows.Any(row => row.Field == "workerObservationCoverage" && row.Value is "RunningObserved") &&
            deniedRows.Any(row => row.Field == "observedEffectiveSource" && row.Value is "Local") &&
            deniedRows.All(row => row.Field != "observedWindowRecordCount"),
            "Log denial does not erase IIS worker or effective-configuration observations.");
        var missingClaims = await ScanCorrelation(approvedWindow, null);
        check(missingClaims.Status == RunStatus.Partial && missingClaims.Runs.Single().Result.Observations.Any(row =>
                row.Field == "logWindowCoverage" && row.Value is "NotCollected"),
            "A valid approval alone is not evidence that a log was collected.");
        var bundle = Directory.CreateTempSubdirectory("emi-approved-scanned-iis-window-");
        try
        {
            ReportWriter.Write(correlated, bundle);
            var valid = ReportValidator.LoadSnapshot(bundle);
            string html = File.ReadAllText(Path.Combine(bundle.FullName, "index.html"));
            string json = JsonSerializer.Serialize(valid.Report, ReportWriter.Json);
            check(valid.Validation.Valid && html.Contains("ComparableEvidenceInApprovedWindow", StringComparison.Ordinal) &&
                json.Contains("observedWindowRecordCount", StringComparison.Ordinal) &&
                new[] { approvedWindow.Scope, approvedWindow.Snapshot, approvedWindow.Site, approvedWindow.Pool, approvedWindow.LogSource }
                    .All(id => !html.Contains(id.ToString("D"), StringComparison.OrdinalIgnoreCase) &&
                        !json.Contains(id.ToString("D"), StringComparison.OrdinalIgnoreCase)),
                "Standard IIS HTML and JSON include normalized correlation, not raw source identifiers.");
        }
        finally { bundle.Delete(recursive: true); }

        var unregistered = new Scanner(new CollectorRegistry([]), clock);
        var defaultScan = await unregistered.ScanAsync("fixture-machine", "custom", [collector.Descriptor], default);
        check(defaultScan.Runs.Single().Result.Status == RunStatus.NotSupported && calls == 1,
            "A selected module with no injected IIS provider does not perform default collection.");

        var wrongScope = new ScopedIisConfigurationCollector(approval, (_, _) =>
            ValueTask.FromResult(inputs with { EffectiveRead = inputs.EffectiveRead!.Value with { Snapshot = Guid.NewGuid() } }), clock);
        var wrong = await wrongScope.CollectAsync(default);
        check(wrong.Status == RunStatus.Partial &&
            wrong.Observations.Any(item => item.Field == "localEffectiveReadEvidence" && item.Value is "ScopeMismatch") &&
            wrong.Observations.All(item => item.Field != "observedEffectiveSource"),
            "An injected observation from a different snapshot cannot become local effective evidence.");

        var startsLater = new ScopedIisConfigurationCollector(approval with { StartsAt = at.AddTicks(1) }, Supply, clock);
        check((await startsLater.CollectAsync(default)).Status == RunStatus.Skipped && calls == 1,
            "An approval that has not started cannot invoke the provider.");

        foreach (var (evidence, staleField) in new (SuppliedIisConfigurationInputs, string)[]
        {
            (inputs with { Role = inputs.Role!.Value with { ObservedAt = at.AddMinutes(-2) } }, "roleEvidence"),
            (inputs with { Declaration = inputs.Declaration!.Value with { ObservedAt = at.AddMinutes(-2) } }, "declaredConfigurationSource"),
            (inputs with { EffectiveRead = inputs.EffectiveRead!.Value with { ObservedAt = at.AddMinutes(-2) } }, "localEffectiveReadEvidence")
        })
        {
            var bounded = new ScopedIisConfigurationCollector(approval, (_, _) => ValueTask.FromResult(evidence), clock);
            var boundedScan = await new Scanner(new CollectorRegistry([bounded]), clock)
                .ScanAsync("fixture-machine", "custom", [bounded.Descriptor], default);
            var result = boundedScan.Runs.Single().Result;
            check(result.Status == RunStatus.Partial &&
                result.Observations.Any(item => item.Field == staleField && item.Value is "OutsideCaptureWindow") &&
                result.Observations.Any(item => item is { Field: "configurationEvidenceOutcome", Value: "OutsideCaptureWindow" }) &&
                result.Observations.Any(item => item.Field != staleField && item.Value is "Installed" or "Readable"),
                "A stale source cannot confirm effective configuration and preserves independent evidence.");

            if (staleField == "localEffectiveReadEvidence")
            {
                var directory = Directory.CreateTempSubdirectory("emi-approved-iis-capture-");
                try
                {
                    ReportWriter.Write(boundedScan, directory);
                    check(ReportValidator.LoadSnapshot(directory).Validation.Valid &&
                        new[] { "index.html", "summary.json" }.All(file =>
                        {
                            string rendered = File.ReadAllText(Path.Combine(directory.FullName, file));
                            return rendered.Contains("OutsideCaptureWindow", StringComparison.Ordinal) &&
                                rendered.Contains("Installed", StringComparison.Ordinal) &&
                                !rendered.Contains("observedEffectiveSource", StringComparison.Ordinal);
                        }), "The standard report keeps installed role evidence without stale effective configuration.");
                }
                finally { directory.Delete(recursive: true); }
            }
        }

        const string topologyXml = """
            <configuration><system.applicationHost>
              <applicationPools><add name="APP_POOL_CANARY" /></applicationPools>
              <sites><site name="SITE_CANARY">
                <application path="/" applicationPool="APP_POOL_CANARY">
                  <virtualDirectory path="/asset" physicalPath="PATH_CANARY" />
                  <virtualDirectory path="/ASSET" physicalPath="PATH_CANARY" />
                  <virtualDirectory path="/asset" physicalPath="OTHER_PATH_CANARY" />
                </application>
                <bindings>
                  <binding protocol="https" sslFlags="1" bindingInformation="[2001:0db8:0::2]:0443:binding-canary.invalid" />
                  <binding protocol="https" sslFlags="1" bindingInformation="[2001:db8::2]:443:binding-canary.invalid" />
                </bindings>
              </site></sites>
            </system.applicationHost></configuration>
            """;
        var topology = new SuppliedIisObservation<SuppliedIisInertTopology>(
            approval.Scope, approval.Snapshot, approval.ServerReference, at, new(topologyXml));
        async Task<ScanReport> ScanTopology(SuppliedIisObservation<SuppliedIisInertTopology> claim)
        {
            var scoped = new ScopedIisConfigurationCollector(approval, (_, _) =>
                ValueTask.FromResult(inputs with { LocalTopology = claim }), clock);
            return await new Scanner(new CollectorRegistry([scoped]), clock)
                .ScanAsync("fixture-machine", "custom", [scoped.Descriptor], default);
        }

        var topologyScan = await ScanTopology(topology);
        var topologyRows = topologyScan.Runs.Single().Result.Observations;
        check(topologyScan.Status == RunStatus.Partial &&
            topologyRows.Any(row => row is { Field: "localTopologyCoverage", Value: "PartialDeclaration" }) &&
            topologyRows.Any(row => row is { Field: "directoryDeclarationConflictCount", Value: 1 }) &&
            topologyRows.Any(row => row is { Field: "directoryPathPresentCount", Value: 1 }) &&
            topologyRows.Any(row => row is { Field: "declaredLocalBindingCount", Value: 1 }) &&
            topologyRows.Any(row => row is { Field: "linkedVirtualDirectoryCount", Value: 1, EvidenceType: "Configured" }) &&
            topologyRows.Any(row => row is { Field: "declaredSniCount", Value: 1, EvidenceType: "Configured" }) &&
            topologyRows.Any(row => row is { Field: "configurationEvidenceOutcome", Value: "EffectiveLocal" }),
            "The scanner retains independent topology declarations and effective configuration evidence.");

        foreach (var (claim, expected) in new (SuppliedIisObservation<SuppliedIisInertTopology>, string)[]
        {
            (topology with { Scope = Guid.NewGuid() }, "ScopeMismatch"),
            (topology with { Snapshot = Guid.NewGuid() }, "ScopeMismatch"),
            (topology with { ServerReference = Guid.NewGuid() }, "ScopeMismatch"),
            (topology with { ObservedAt = at.AddMinutes(-2) }, "OutsideCaptureWindow"),
            (topology with { ObservedAt = at.AddTicks(1) }, "InvalidEvidence"),
            (topology with { Evidence = new("<unclosed>") }, "IisFixtureMalformed"),
            (topology with { Evidence = new(topologyXml.Replace("<sites>", """<sites configSource="not-read.config">""",
                StringComparison.Ordinal)) }, "IisFixtureUnsupportedTopology")
        })
        {
            var rejectedTopology = (await ScanTopology(claim)).Runs.Single().Result;
            check(rejectedTopology.Status == RunStatus.Partial &&
                rejectedTopology.Observations.Any(row => row.Field == "localTopologyCoverage" && Equals(row.Value, expected)) &&
                rejectedTopology.Observations.Any(row => row is { Field: "configurationEvidenceOutcome", Value: "EffectiveLocal" }) &&
                rejectedTopology.Observations.All(row => row.Field != "declaredSniCount"),
                $"Rejected topology ({expected}) preserves independent effective evidence and never invents binding counts.");
        }

        var topologyBundle = Directory.CreateTempSubdirectory("emi-scan-inert-topology-");
        try
        {
            ReportWriter.Write(topologyScan, topologyBundle);
            check(ReportValidator.LoadSnapshot(topologyBundle).Validation.Valid &&
                new[] { "index.html", "summary.json" }.All(file =>
                {
                    var rendered = File.ReadAllText(Path.Combine(topologyBundle.FullName, file));
                    return rendered.Contains("declaredSniCount", StringComparison.Ordinal) &&
                        rendered.Contains("directoryDeclarationConflictCount", StringComparison.Ordinal) &&
                        !rendered.Contains("2001:", StringComparison.Ordinal) &&
                        !rendered.Contains("]:0443:", StringComparison.Ordinal) &&
                        !rendered.Contains("CANARY", StringComparison.Ordinal) &&
                        !rendered.Contains("binding-canary.invalid", StringComparison.Ordinal);
                }), "Standard reports expose scoped declaration counts without source identities, paths or XML.");
        }
        finally { topologyBundle.Delete(recursive: true); }

        var site = Guid.NewGuid();
        var declaration = new SuppliedIisObservation<SuppliedIisAutoStartDeclaration>(
            approval.Scope, approval.Snapshot, approval.ServerReference, at,
            new(site, IisAutoStartDeclarationKind.InheritedDefault, false));
        var effective = new SuppliedIisObservation<SuppliedIisAutoStartRead>(
            approval.Scope, approval.Snapshot, approval.ServerReference, at,
            new(site, IisConfigurationRead.Readable, false));
        var settingInput = inputs with { AutoStartDeclaration = declaration, EffectiveAutoStart = effective };
        async Task<ScanReport> ScanSettings(SuppliedIisConfigurationInputs evidence)
        {
            var scoped = new ScopedIisConfigurationCollector(approval, (_, _) => ValueTask.FromResult(evidence), clock);
            return await new Scanner(new CollectorRegistry([scoped]), clock)
                .ScanAsync("fixture-machine", "custom", [scoped.Descriptor], default);
        }

        var settings = await ScanSettings(settingInput);
        var settingRows = settings.Runs.Single().Result.Observations;
        check(settings.Status == RunStatus.Success &&
            settingRows.Any(item => item is { Field: "roleEvidence", Value: "Installed" }) &&
            settingRows.Any(item => item is { Field: "declarationCoverage", Value: "InheritedDefault" }) &&
            settingRows.Any(item => item is { Field: "declaredAutoStart", Value: false, EvidenceType: "Configured" }) &&
            settingRows.Any(item => item is { Field: "effectiveAutoStart", Value: false, EvidenceType: "Observed" }) &&
            settingRows.Any(item => item is { Field: "autoStartComparison", Value: "InheritedDefaultMatchesEffective" }),
            "The scanner reports installed role, inherited configuration and effective false independently, not running state.");

        var deniedSettings = (await ScanSettings(settingInput with
        {
            EffectiveAutoStart = effective with { Evidence = new(site, IisConfigurationRead.AccessDenied, null) }
        })).Runs.Single().Result;
        check(deniedSettings.Status == RunStatus.Partial &&
            deniedSettings.Observations.Any(item => item is { Field: "effectiveCoverage", Value: "AccessDenied" }) &&
            deniedSettings.Observations.Any(item => item is { Field: "declaredAutoStart", Value: false }) &&
            deniedSettings.Observations.All(item => item.Field != "effectiveAutoStart"),
            "A denial cannot be replaced with a declared auto-start value.");

        var sharedSettings = (await ScanSettings(settingInput with
        {
            EffectiveRead = inputs.EffectiveRead!.Value with
                { Evidence = new(IisConfigurationRead.Readable, IisConfigurationSource.Shared) }
        })).Runs.Single().Result;
        check(sharedSettings.Status == RunStatus.Partial &&
            sharedSettings.Observations.Any(item => item is
                { Field: "effectiveCoverage", Value: "LocalEffectiveContextUnconfirmed" }) &&
            sharedSettings.Observations.All(item => item.Field != "effectiveAutoStart"),
            "A supplied setting cannot turn shared configuration into local effective evidence.");

        foreach (var (read, expected) in new (SuppliedIisObservation<SuppliedIisAutoStartRead>, string)[]
        {
            (effective with { Evidence = new(Guid.NewGuid(), IisConfigurationRead.Readable, false) }, "SiteMismatch"),
            (effective with { Evidence = new(site, IisConfigurationRead.Readable, true) }, "SettingMismatch")
        })
        {
            var result = (await ScanSettings(settingInput with { EffectiveAutoStart = read })).Runs.Single().Result;
            check(result.Status == RunStatus.Partial &&
                result.Observations.Any(item => item.Field == "autoStartComparison" && Equals(item.Value, expected)),
                $"The setting comparison distinguishes {expected}.");
        }

        var explicitSetting = (await ScanSettings(settingInput with
        {
            AutoStartDeclaration = declaration with
                { Evidence = new(site, IisAutoStartDeclarationKind.ExplicitSite, false) }
        })).Runs.Single().Result;
        check(explicitSetting.Observations.Any(item => item is
                { Field: "autoStartComparison", Value: "ExplicitDeclarationMatchesEffective" }),
            "Explicit matching settings are not misreported as inherited defaults.");
        var settingFolder = Directory.CreateTempSubdirectory("emi-approved-iis-autostart-");
        try
        {
            ReportWriter.Write(settings, settingFolder);
            check(ReportValidator.LoadSnapshot(settingFolder).Validation.Valid &&
                new[] { "index.html", "summary.json" }.All(file =>
                {
                    var contents = File.ReadAllText(Path.Combine(settingFolder.FullName, file));
                    return contents.Contains("InheritedDefaultMatchesEffective", StringComparison.Ordinal) &&
                        !contents.Contains(site.ToString("D"), StringComparison.OrdinalIgnoreCase) &&
                        !contents.Contains(site.ToString("N"), StringComparison.OrdinalIgnoreCase);
                }), "Validated standard reports retain setting provenance but never raw site identity.");
        }
        finally { settingFolder.Delete(recursive: true); }

        var appRoot = Guid.NewGuid();
        var neighbor = Guid.NewGuid();
        var foreignFolder = Guid.NewGuid();
        ApprovedIisFolderContext[] approvedFolders =
            [new(appRoot, IisFolderRelation.ApplicationRoot), new(neighbor, IisFolderRelation.SeparatelyApprovedNeighbor)];
        var folderContext = new SuppliedIisFolderContextSnapshot(approval.Scope, approval.Snapshot, approval.ServerReference,
            [new(appRoot, at, IisFolderEvidenceCoverage.Observed,
                IisFolderIndicators.Deployment | IisFolderIndicators.Backup | IisFolderIndicators.Json |
                IisFolderIndicators.DeclaredConnection | IisFolderIndicators.PlaintextCredentialReported |
                IisFolderIndicators.DebugLoggingReported),
             new(neighbor, at, IisFolderEvidenceCoverage.AccessDenied),
             new(foreignFolder, at, IisFolderEvidenceCoverage.Observed, IisFolderIndicators.Log)]);
        var contextCollector = new ScopedIisConfigurationCollector(approval with { ApprovedFolderContext = approvedFolders },
            (_, _) => ValueTask.FromResult(inputs with { FolderContext = folderContext }), clock);
        approvedFolders[0] = new(foreignFolder, IisFolderRelation.ApplicationRoot);
        var contextScan = await new Scanner(new CollectorRegistry([contextCollector]), clock)
            .ScanAsync("fixture", "custom", [contextCollector.Descriptor], default);
        var contextRows = contextScan.Runs.Single().Result.Observations;
        check(contextRows.Any(row => row is { Field: "inferredFolderPurpose", Value: "MixedIndicators" }) &&
            contextRows.Any(row => row.Field == "securityFindingBackupInAppRoot") &&
            contextRows.Any(row => row.Field == "securityFindingCredentialHandling") &&
            contextRows.Any(row => row.Field == "developmentFindingDebugLogging") &&
            contextRows.Any(row => row.Field == "developmentFindingMixedPurpose") &&
            contextRows.Any(row => row is { Field: "excludedFolderClaimCount", Value: 1 }) &&
            contextRows.All(row => row.Field != "indicatorLog"),
            "Independent security and development findings use only frozen approved folder metadata and exclude foreign roots.");
        check(contextRows.Any(row => row is { Entity: "iis.approvedFolderContext.2", Field: "evidenceCoverage", Value: "AccessDenied" }) &&
            contextRows.Any(row => row is { Entity: "iis.approvedFolderContext.2", Field: "securityAssessment", Value: "NotAssessed" }) &&
            contextRows.Any(row => row is { Entity: "iis.approvedFolderContext.1", Field: "securityAssessment", Value: "IndicatorsOnlyNotASecurityVerdict" }),
            "Access denial or normalized signals must not result in a security verdict.");
        var unapprovedContext = new ScopedIisConfigurationCollector(approval, (_, _) =>
            ValueTask.FromResult(inputs with { FolderContext = folderContext }), clock);
        check((await unapprovedContext.CollectAsync(default)).Observations.All(row =>
            !row.Entity.StartsWith("iis.approvedFolderContext", StringComparison.Ordinal)),
            "A supplied snapshot cannot approve its own folder context.");
        var contextFolder = Directory.CreateTempSubdirectory("emi-approved-folder-context-");
        try
        {
            ReportWriter.Write(contextScan, contextFolder);
            check(ReportValidator.LoadSnapshot(contextFolder).Validation.Valid &&
                new[] { "index.html", "summary.json" }.All(file =>
                {
                    var contents = File.ReadAllText(Path.Combine(contextFolder.FullName, file));
                    return contents.Contains("securityFindingBackupInAppRoot", StringComparison.Ordinal) &&
                        new[] { appRoot, neighbor, foreignFolder }.All(id =>
                            !contents.Contains(id.ToString("D"), StringComparison.OrdinalIgnoreCase) &&
                            !contents.Contains(id.ToString("N"), StringComparison.OrdinalIgnoreCase));
                }), "Standard offline reports keep action-oriented finding classifications but no folder IDs.");
        }
        finally { contextFolder.Delete(recursive: true); }

        var expiresDuringRead = new ScopedIisConfigurationCollector(approval, (_, _) =>
        {
            clock.Now = approval.ExpiresAt;
            return ValueTask.FromResult(inputs);
        }, clock);
        var rejected = await expiresDuringRead.CollectAsync(default);
        check(rejected.Status == RunStatus.Partial && rejected.Observations.Count == 0 &&
            rejected.ErrorCode == "IisConfigurationScopeExpired",
            "The scanner discards provider evidence if the explicit approval expires during collection.");
    }

    private sealed class IisFixtureClock(DateTimeOffset now) : TimeProvider
    {
        public DateTimeOffset Now { get; set; } = now;
        public override DateTimeOffset GetUtcNow() => Now;
    }

    private sealed class MetadataDeadlineClock : TimeProvider
    {
        private long ticks;
        public override long TimestampFrequency => TimeSpan.TicksPerSecond;
        public override long GetTimestamp() => ticks;
        public void Advance(TimeSpan duration) => ticks += duration.Ticks;
    }

}
