using EMI.Infrastructure.Windows.Collectors;
using System.Text;
using System.Text.Json;
using System.Xml.Linq;

internal static class ValueProfileTests
{
    internal static void Run(Action<bool, string> check)
    {
        check(Cases.Length == 240 && Cases.Select(c => c.Id).Distinct().Count() == 240 &&
            ConfigurationInference.Catalog.Select(c => c.Id).Distinct().Count() == 300, "Unique profile and catalog IDs.");
        foreach (var item in Cases)
        {
            var criterion = ConfigurationInference.Catalog.Single(c => c.Id == item.Id);
            InferenceResult RunCase(string value, bool absent = false)
            {
                string key = item.Key;
                string document;
                if (item.Id[1] == 'J')
                {
                    object data = value;
                    foreach (var segment in key.Split('/').Reverse()) data = new Dictionary<string, object> { [segment] = data };
                    document = absent ? "{}" : JsonSerializer.Serialize(data);
                }
                else if (item.Id[1] == 'P')
                    document = absent ? "<Project/>" : $"<Project><PropertyGroup><{key}>{value}</{key}></PropertyGroup></Project>";
                else if (item.Id[1] == 'X')
                {
                    string[] parts = key.Split('@');
                    object child = new XAttribute(parts[1], value);
                    foreach (var segment in parts[0].Split('/').Reverse()) child = new XElement(segment, child);
                    document = absent ? "<configuration/>" : new XElement("configuration", child).ToString();
                }
                else document = absent ? "unrelated=123" : key + "=" + value;
                return ConfigurationInference.Check(criterion.Format, Encoding.UTF8.GetBytes(document));
            }
            var invalid = RunCase(item.Invalid);
            check(invalid.Coverage == "Evaluated" && invalid.Findings.Any(f => f.Id == item.Id && f.Outcome == "ProfileMismatch"),
                item.Id + " reports the out-of-profile literal.");
            foreach (var sample in new[] { item.Valid, item.Edge, "$(FromBuild)" })
            {
                var result = RunCase(sample);
                check(result.Coverage == "Evaluated" && result.Findings.All(f => f.Id != item.Id), item.Id + " accepts " + sample);
            }
            check(RunCase("", true).Findings.All(f => f.Id != item.Id), item.Id + " ignores absent settings.");
            check(!JsonSerializer.Serialize(RunCase("PRIVATE_FIXTURE")).Contains("PRIVATE_FIXTURE"), item.Id + " omits the original literal.");
        }
        InferenceResult Text(string value) => ConfigurationInference.Check(InferenceInput.Text, Encoding.UTF8.GetBytes(value));
        InferenceResult FileText(string content) => ConfigurationInference.CheckExplicitFile(InferenceInput.Text, Encoding.UTF8.GetBytes(content));
        const string embedded = """{"DetailedErrors":true,"note":"PRIVATE_FIXTURE"}""";
        var mixed = FileText("intro\n" + embedded + "\n" + embedded);
        check(mixed.Findings is [{ Id: "J12", Outcome: "SupplementalEvidence" }] &&
            mixed.Findings.Single().Basis.Contains("file line 2") && !JsonSerializer.Serialize(mixed).Contains("PRIVATE_FIXTURE"),
            "Embedded documents deduplicate findings and keep the first line.");
        check(FileText("/*\n" + embedded + "\n*/").Findings.All(f => f.Id != "J12"), "Block comments cannot promote embedded flags.");
        check(FileText("{\n \"DetailedErrors\":true\n}").Findings.Single().Outcome == "SupplementalEvidence",
            "A complete JSON object can span multiple text lines.");
        check(FileText(string.Join('\n', Enumerable.Repeat(embedded, 33))).Coverage == "PartialCoverage",
            "Embedded input budget is reported.");
        var multi = FileText("intro\n{\n  \"DetailedErrors\":true,\n  \"note\":\"PRIVATE_FIXTURE } {\",\n  \"nested\":{\"enabled\":true}\n}\ntrailer");
        check(multi.Coverage == "Evaluated" && multi.Findings.Any(f => f.Id == "J12" &&
            f.Outcome == "SupplementalEvidence" && f.Basis.Contains("file line 2")) &&
            !JsonSerializer.Serialize(multi).Contains("PRIVATE_FIXTURE"), "Embedded multiline JSON keeps only normalized evidence.");
        check(FileText("intro\n/*\n{\n\"DetailedErrors\":true\n}\n*/").Findings.All(f => f.Id != "J12"),
            "Commented multiline JSON does not become supplemental evidence.");
        check(FileText("intro\n{\n\"DetailedErrors\":true\n").Coverage == "PartialCoverage",
            "An unfinished embedded object reports incomplete coverage.");
        check(FileText("intro\n{\n" + new string('\n', 64) + "\"DetailedErrors\":true\n}").Coverage == "PartialCoverage",
            "Embedded object line budget is explicit.");
        check(FileText("intro\n{\"note\":\"" + new string('x', ConfigurationInference.MaximumBytes) + "\"}").Coverage == "PartialCoverage",
            "Embedded object byte budget is explicit.");
        var malformed = ConfigurationInference.CheckExplicitFile(InferenceInput.Json, "Port=99999"u8.ToArray());
        check(malformed.Coverage == "Malformed" && malformed.Findings.Any(f => f.Id == "VT39" && f.Outcome == "SupplementalEvidence"),
            "Text fallback preserves parse failure and marks the finding unverified.");
        var brokenXml = ConfigurationInference.CheckExplicitFile(InferenceInput.Xml,
            "<configuration>\nPort=99999"u8.ToArray());
        check(brokenXml.Coverage == "Malformed" &&
            brokenXml.Findings.Any(f => f.Id == "VT39" && f.Outcome == "SupplementalEvidence"),
            "Malformed XML can retain unverified line-based evidence.");
        var validXml = ConfigurationInference.CheckExplicitFile(InferenceInput.Xml,
            "<configuration>\nPort=99999\n</configuration>"u8.ToArray());
        check(validXml.Coverage == "Evaluated" && validXml.Findings.All(f => f.Id != "VT39"),
            "Valid XML does not reinterpret element text as a standalone assignment.");
        foreach (var encoding in new Encoding[] { Encoding.Unicode, Encoding.BigEndianUnicode, Encoding.UTF32, new UTF32Encoding(true, true) })
        {
            byte[] data = [.. encoding.GetPreamble(), .. encoding.GetBytes("name=demo\rPort=90000")];
            check(ConfigurationInference.Check(InferenceInput.Text, data).Findings.Any(f => f.Id == "VT39" && f.Basis.Contains("Line 2.")),
                "BOM and legacy newlines preserve the row number.");
        }
        check(ConfigurationInference.Check(InferenceInput.Json, """{"DetailedErrors":"\uD800"}"""u8.ToArray()).Coverage == "InvalidEncoding",
            "A broken escaped surrogate cannot terminate the scan.");
        check(ConfigurationInference.Check(InferenceInput.Json, """{"":{"Cache":{"SizeLimit":-1}}}"""u8.ToArray()).Findings.Count == 0,
            "An empty key does not reset a nested path.");
        foreach (string marker in new[] { "//", "#", ";", "/*" })
        {
            string body = marker + " Debug=true" + (marker == "/*" ? " */" : "");
            check(Text("Port=443 " + body).Findings.Any(f => f.Id == "T16"), "Inline comment " + marker);
            foreach (var quote in new[] { "'", "\"" })
                check(Text("Note=" + quote + "start " + body + quote).Findings.All(f => f.Id != "T16"), "Quoted marker " + marker);
        }
        check(Text("url=https://example.invalid/#Debug=true").Findings.All(f => f.Outcome != "Commented"), "URL retained.");
        check(Text("Port=443 # Debug=true").Findings.All(f => f.Outcome != "ProfileMismatch"), "Inline comment does not invalidate the port.");
        check(Text("Port=70000\nPort=80").Findings.Any(f => f.Outcome == "AmbiguousDeclaration"), "Repeated port settings need review.");
        check(Text("a=1 /*\nPort=99999\n*/ Port=80").Findings.All(f => f.Outcome != "ProfileMismatch"), "Block contents are not active.");
        check(ConfigurationInference.Check(InferenceInput.Xml, "<Project><PropertyGroup Condition='false'><Nullable>wrong</Nullable></PropertyGroup></Project>"u8.ToArray()).Findings.Count == 0,
            "Conditional projects are never evaluated.");
        check(ConfigurationInference.Check(InferenceInput.Json, """{"other":[{"Port":0,"Cache":{"SizeLimit":-1}}]}"""u8.ToArray()).Findings.Count == 0,
            "Nested array properties cannot impersonate top-level settings.");
    }

    private sealed record Case(string Id, string Key, string Invalid, string Valid, string Edge);
    private static readonly Case[] Cases =
    [
        new("VJ01", "Kestrel/Limits/MaxRequestLineSize", "0", "2", "1"),
        new("VJ02", "Kestrel/Limits/MaxRequestHeaderCount", "0", "2", "1"),
        new("VJ03", "Kestrel/Limits/MaxRequestBufferSize", "0", "2", "1"),
        new("VJ04", "Kestrel/Limits/MaxResponseBufferSize", "-1", "1", "0"),
        new("VJ05", "Kestrel/Limits/MaxConcurrentUpgradedConnections", "0", "2", "1"),
        new("VJ06", "Kestrel/Limits/KeepAliveTimeout", "-00:00:01", "00:01:00", "00:00:00.001"),
        new("VJ07", "Kestrel/Limits/RequestHeadersTimeout", "-00:00:01", "00:01:00", "00:00:00.001"),
        new("VJ08", "Kestrel/Limits/Http2/MaxStreamsPerConnection", "0", "2", "1"),
        new("VJ09", "Kestrel/Limits/Http2/HeaderTableSize", "-1", "1", "0"),
        new("VJ10", "Kestrel/Limits/Http2/MaxFrameSize", "16777216", "16384", "16777215"),
        new("VJ11", "Kestrel/Limits/Http2/MaxRequestHeaderFieldSize", "0", "2", "1"),
        new("VJ12", "Kestrel/Limits/Http2/InitialConnectionWindowSize", "2147483648", "65535", "2147483647"),
        new("VJ13", "Kestrel/Limits/Http2/InitialStreamWindowSize", "2147483648", "65535", "2147483647"),
        new("VJ14", "Kestrel/Limits/Http2/KeepAlivePingTimeout", "-00:00:01", "00:01:00", "00:00:00.001"),
        new("VJ15", "Kestrel/Limits/Http3/MaxRequestHeaderFieldSize", "0", "2", "1"),
        new("VJ16", "Kestrel/EndpointDefaults/Protocols", "unknown-option", "Http1", "hTTP1aNDhTTP2aNDhTTP3"),
        new("VJ17", "Logging/Console/MaxQueueLength", "0", "2", "1"),
        new("VJ18", "Logging/Console/QueueFullMode", "unknown-option", "Wait", "dROPwRITE"),
        new("VJ19", "Logging/Console/FormatterOptions/SingleLine", "maybe", "true", " FALSE "),
        new("VJ20", "Logging/Console/FormatterOptions/IncludeScopes", "maybe", "true", " FALSE "),
        new("VJ21", "Logging/Console/FormatterOptions/UseUtcTimestamp", "maybe", "true", " FALSE "),
        new("VJ22", "Logging/Console/FormatterOptions/ColorBehavior", "unknown-option", "Default", "dISABLED"),
        new("VJ23", "Logging/Console/FormatterOptions/JsonWriterOptions/Indented", "maybe", "true", " FALSE "),
        new("VJ24", "Logging/Console/LogToStandardErrorThreshold", "unknown-option", "Trace", "nONE"),
        new("VJ25", "Logging/Debug/LogLevel/Default", "unknown-option", "Trace", "nONE"),
        new("VJ26", "Logging/EventLog/LogLevel/Default", "unknown-option", "Trace", "nONE"),
        new("VJ27", "Logging/EventSource/LogLevel/Default", "unknown-option", "Trace", "nONE"),
        new("VJ28", "Logging/Console/LogLevel/Default", "unknown-option", "Trace", "nONE"),
        new("VJ29", "Logging/LogLevel/Default", "unknown-option", "Trace", "nONE"),
        new("VJ30", "Logging/LogLevel/Microsoft", "unknown-option", "Trace", "nONE"),
        new("VJ31", "Logging/LogLevel/Microsoft.AspNetCore", "unknown-option", "Trace", "nONE"),
        new("VJ32", "Serilog/MinimumLevel/Default", "unknown-option", "Verbose", "fATAL"),
        new("VJ33", "HostOptions/ShutdownTimeout", "-00:00:01", "00:01:00", "00:00:00.001"),
        new("VJ34", "HostOptions/StartupTimeout", "-00:00:01", "00:01:00", "00:00:00.001"),
        new("VJ35", "HostOptions/ServicesStartConcurrently", "maybe", "true", " FALSE "),
        new("VJ36", "HostOptions/ServicesStopConcurrently", "maybe", "true", " FALSE "),
        new("VJ37", "HostOptions/BackgroundServiceExceptionBehavior", "unknown-option", "StopHost", "iGNORE"),
        new("VJ38", "CaptureStartupErrors", "maybe", "true", " FALSE "),
        new("VJ39", "AllowedHosts", "   ", "sample", "x"),
        new("VJ40", "Environment", "   ", "sample", "x"),
        new("VJ41", "ApplicationName", "   ", "sample", "x"),
        new("VJ42", "ContentRoot", "   ", "sample", "x"),
        new("VJ43", "WebRoot", "   ", "sample", "x"),
        new("VJ44", "PreventHostingStartup", "maybe", "true", " FALSE "),
        new("VJ45", "Cache/DefaultExpirationMinutes", "0", "2", "1"),
        new("VJ46", "Cache/SlidingExpirationMinutes", "0", "2", "1"),
        new("VJ47", "Cache/SizeLimit", "0", "2", "1"),
        new("VJ48", "Cache/CompactionPercentage", "1.1", "0.25", "1"),
        new("VJ49", "Cache/ExpirationScanFrequency", "-00:00:01", "00:01:00", "00:00:00.001"),
        new("VJ50", "ResponseCaching/MaximumBodySize", "-1", "1", "0"),
        new("VJ51", "ResponseCaching/SizeLimit", "0", "2", "1"),
        new("VJ52", "OutputCache/SizeLimit", "0", "2", "1"),
        new("VJ53", "OutputCache/DefaultExpirationTimeSpan", "-00:00:01", "00:01:00", "00:00:00.001"),
        new("VJ54", "OutputCache/MaximumBodySize", "-1", "1", "0"),
        new("VJ55", "RateLimiting/PermitLimit", "0", "2", "1"),
        new("VJ56", "RateLimiting/QueueLimit", "-1", "1", "0"),
        new("VJ57", "RateLimiting/Window", "-00:00:01", "00:01:00", "00:00:00.001"),
        new("VJ58", "RateLimiting/SegmentsPerWindow", "0", "2", "1"),
        new("VJ59", "RateLimiting/TokensPerPeriod", "0", "2", "1"),
        new("VJ60", "RateLimiting/TokenLimit", "0", "2", "1"),
        new("VJ61", "Retry/MaxRetryAttempts", "1001", "1", "1000"),
        new("VJ62", "Retry/Delay", "-00:00:01", "00:01:00", "00:00:00.001"),
        new("VJ63", "Retry/UseJitter", "maybe", "true", " FALSE "),
        new("VJ64", "Retry/BackoffType", "unknown-option", "Constant", "eXPONENTIAL"),
        new("VJ65", "CircuitBreaker/FailureRatio", "1.1", "0.25", "1"),
        new("VJ66", "CircuitBreaker/MinimumThroughput", "1", "3", "2"),
        new("VJ67", "CircuitBreaker/SamplingDuration", "-00:00:01", "00:01:00", "00:00:00.001"),
        new("VJ68", "CircuitBreaker/BreakDuration", "-00:00:01", "00:01:00", "00:00:00.001"),
        new("VJ69", "HttpClient/Timeout", "-00:00:01", "00:01:00", "00:00:00.001"),
        new("VJ70", "HttpClient/MaxConnectionsPerServer", "0", "2", "1"),
        new("VJ71", "Database/CommandTimeout", "-1", "1", "0"),
        new("VJ72", "Database/ConnectionTimeout", "-1", "1", "0"),
        new("VJ73", "Database/MaxRetryCount", "-1", "1", "0"),
        new("VJ74", "Database/MaxRetryDelay", "-00:00:01", "00:01:00", "00:00:00.001"),
        new("VJ75", "Database/MaxPoolSize", "0", "2", "1"),
        new("VJ76", "Database/MinPoolSize", "-1", "1", "0"),
        new("VJ77", "Database/BatchSize", "0", "2", "1"),
        new("VJ78", "Database/EnableDetailedErrors", "maybe", "true", " FALSE "),
        new("VJ79", "Database/EnableSensitiveDataLogging", "maybe", "true", " FALSE "),
        new("VJ80", "Database/Pooling", "maybe", "true", " FALSE "),
        new("VX01", "system.web/httpRuntime@executionTimeout", "0", "2", "1"),
        new("VX02", "system.web/httpRuntime@maxUrlLength", "-1", "1", "0"),
        new("VX03", "system.web/httpRuntime@maxQueryStringLength", "-1", "1", "0"),
        new("VX04", "system.web/httpRuntime@requestLengthDiskThreshold", "-1", "1", "0"),
        new("VX05", "system.web/httpRuntime@minFreeThreads", "-1", "1", "0"),
        new("VX06", "system.web/httpRuntime@minLocalRequestFreeThreads", "-1", "1", "0"),
        new("VX07", "system.web/httpRuntime@appRequestQueueLimit", "0", "2", "1"),
        new("VX08", "system.web/httpRuntime@enableVersionHeader", "maybe", "true", " FALSE "),
        new("VX09", "system.web/httpRuntime@enableKernelOutputCache", "maybe", "true", " FALSE "),
        new("VX10", "system.web/httpRuntime@useFullyQualifiedRedirectUrl", "maybe", "true", " FALSE "),
        new("VX11", "system.web/compilation@batch", "maybe", "true", " FALSE "),
        new("VX12", "system.web/compilation@batchTimeout", "-1", "1", "0"),
        new("VX13", "system.web/compilation@maxBatchSize", "0", "2", "1"),
        new("VX14", "system.web/compilation@maxBatchGeneratedFileSize", "0", "2", "1"),
        new("VX15", "system.web/compilation@numRecompilesBeforeAppRestart", "0", "2", "1"),
        new("VX16", "system.web/compilation@optimizeCompilations", "maybe", "true", " FALSE "),
        new("VX17", "system.web/compilation@strict", "maybe", "true", " FALSE "),
        new("VX18", "system.web/compilation@explicit", "maybe", "true", " FALSE "),
        new("VX19", "system.web/compilation@debug", "maybe", "true", " FALSE "),
        new("VX20", "system.web/compilation@targetFramework", "   ", "sample", "x"),
        new("VX21", "system.web/sessionState@timeout", "0", "2", "1"),
        new("VX22", "system.web/sessionState@mode", "unknown-option", "Off", "cUSTOM"),
        new("VX23", "system.web/sessionState@cookieName", "   ", "sample", "x"),
        new("VX24", "system.web/sessionState@regenerateExpiredSessionId", "maybe", "true", " FALSE "),
        new("VX25", "system.web/sessionState@useHostingIdentity", "maybe", "true", " FALSE "),
        new("VX26", "system.web/sessionState@stateNetworkTimeout", "0", "2", "1"),
        new("VX27", "system.web/authentication@mode", "unknown-option", "None", "fORMS"),
        new("VX28", "system.web/authentication/forms@timeout", "0", "2", "1"),
        new("VX29", "system.web/authentication/forms@slidingExpiration", "maybe", "true", " FALSE "),
        new("VX30", "system.web/authentication/forms@requireSSL", "maybe", "true", " FALSE "),
        new("VX31", "system.web/httpCookies@httpOnlyCookies", "maybe", "true", " FALSE "),
        new("VX32", "system.web/httpCookies@requireSSL", "maybe", "true", " FALSE "),
        new("VX33", "system.web/httpCookies@sameSite", "unknown-option", "None", "uNSPECIFIED"),
        new("VX34", "system.web/customErrors@mode", "unknown-option", "On", "rEMOTEoNLY"),
        new("VX35", "system.web/customErrors@redirectMode", "unknown-option", "ResponseRedirect", "rESPONSErEWRITE"),
        new("VX36", "system.webServer/aspNetCore@processPath", "   ", "sample", "x"),
        new("VX37", "system.webServer/aspNetCore@hostingModel", "unknown-option", "InProcess", "oUToFpROCESS"),
        new("VX38", "system.webServer/aspNetCore@startupTimeLimit", "3601", "0", "3600"),
        new("VX39", "system.webServer/aspNetCore@shutdownTimeLimit", "601", "0", "600"),
        new("VX40", "system.webServer/aspNetCore@rapidFailsPerMinute", "-1", "1", "0"),
        new("VX41", "system.webServer/aspNetCore@processesPerApplication", "101", "1", "100"),
        new("VX42", "system.webServer/aspNetCore@requestTimeout", "-00:00:01", "00:01:00", "00:00:00.001"),
        new("VX43", "system.webServer/aspNetCore@stdoutLogEnabled", "maybe", "true", " FALSE "),
        new("VX44", "system.webServer/aspNetCore@disableStartUpErrorPage", "maybe", "true", " FALSE "),
        new("VX45", "system.webServer/httpErrors@errorMode", "unknown-option", "Custom", "dETAILEDlOCALoNLY"),
        new("VX46", "system.webServer/httpErrors@existingResponse", "unknown-option", "Auto", "pASStHROUGH"),
        new("VX47", "system.webServer/httpProtocol@allowKeepAlive", "maybe", "true", " FALSE "),
        new("VX48", "system.webServer/defaultDocument@enabled", "maybe", "true", " FALSE "),
        new("VX49", "system.webServer/urlCompression@doStaticCompression", "maybe", "true", " FALSE "),
        new("VX50", "system.webServer/urlCompression@doDynamicCompression", "maybe", "true", " FALSE "),
        new("VX51", "system.webServer/caching@enabled", "maybe", "true", " FALSE "),
        new("VX52", "system.webServer/caching@enableKernelCache", "maybe", "true", " FALSE "),
        new("VX53", "system.webServer/caching@maxCacheSize", "-1", "1", "0"),
        new("VX54", "system.webServer/caching@maxResponseSize", "-1", "1", "0"),
        new("VX55", "system.webServer/security/requestFiltering/requestLimits@maxUrl", "-1", "1", "0"),
        new("VX56", "system.webServer/security/requestFiltering/requestLimits@maxQueryString", "-1", "1", "0"),
        new("VX57", "system.web/trace@requestLimit", "10001", "0", "10000"),
        new("VX58", "system.web/trace@traceMode", "unknown-option", "SortByTime", "sORTbYcATEGORY"),
        new("VX59", "system.web/trace@localOnly", "maybe", "true", " FALSE "),
        new("VX60", "system.web/trace@pageOutput", "maybe", "true", " FALSE "),
        new("VP01", "TargetFramework", "   ", "sample", "x"),
        new("VP02", "TargetFrameworks", "   ", "sample", "x"),
        new("VP03", "RuntimeIdentifier", "   ", "sample", "x"),
        new("VP04", "RuntimeIdentifiers", "   ", "sample", "x"),
        new("VP05", "AssemblyName", "   ", "sample", "x"),
        new("VP06", "RootNamespace", "   ", "sample", "x"),
        new("VP07", "OutputType", "unknown-option", "Exe", "wINmdoBJ"),
        new("VP08", "Nullable", "unknown-option", "enable", "ANNOTATIONS"),
        new("VP09", "ImplicitUsings", "unknown-option", "enable", "FALSE"),
        new("VP10", "LangVersion", "   ", "sample", "x"),
        new("VP11", "TreatWarningsAsErrors", "maybe", "true", " FALSE "),
        new("VP12", "WarningLevel", "-1", "1", "0"),
        new("VP13", "Deterministic", "maybe", "true", " FALSE "),
        new("VP14", "Optimize", "maybe", "true", " FALSE "),
        new("VP15", "DebugSymbols", "maybe", "true", " FALSE "),
        new("VP16", "DebugType", "unknown-option", "none", "EMBEDDED"),
        new("VP17", "GenerateDocumentationFile", "maybe", "true", " FALSE "),
        new("VP18", "GenerateAssemblyInfo", "maybe", "true", " FALSE "),
        new("VP19", "GenerateTargetFrameworkAttribute", "maybe", "true", " FALSE "),
        new("VP20", "AllowUnsafeBlocks", "maybe", "true", " FALSE "),
        new("VP21", "CheckForOverflowUnderflow", "maybe", "true", " FALSE "),
        new("VP22", "EnableDefaultItems", "maybe", "true", " FALSE "),
        new("VP23", "EnableDefaultCompileItems", "maybe", "true", " FALSE "),
        new("VP24", "EnableDefaultEmbeddedResourceItems", "maybe", "true", " FALSE "),
        new("VP25", "EnableDefaultNoneItems", "maybe", "true", " FALSE "),
        new("VP26", "EnableNETAnalyzers", "maybe", "true", " FALSE "),
        new("VP27", "EnforceCodeStyleInBuild", "maybe", "true", " FALSE "),
        new("VP28", "RunAnalyzersDuringBuild", "maybe", "true", " FALSE "),
        new("VP29", "RunAnalyzersDuringLiveAnalysis", "maybe", "true", " FALSE "),
        new("VP30", "ContinuousIntegrationBuild", "maybe", "true", " FALSE "),
        new("VP31", "PublishSingleFile", "maybe", "true", " FALSE "),
        new("VP32", "PublishTrimmed", "maybe", "true", " FALSE "),
        new("VP33", "PublishReadyToRun", "maybe", "true", " FALSE "),
        new("VP34", "PublishAot", "maybe", "true", " FALSE "),
        new("VP35", "SelfContained", "maybe", "true", " FALSE "),
        new("VP36", "PublishSelfContained", "maybe", "true", " FALSE "),
        new("VP37", "UseAppHost", "maybe", "true", " FALSE "),
        new("VP38", "IncludeNativeLibrariesForSelfExtract", "maybe", "true", " FALSE "),
        new("VP39", "IncludeAllContentForSelfExtract", "maybe", "true", " FALSE "),
        new("VP40", "EnableCompressionInSingleFile", "maybe", "true", " FALSE "),
        new("VP41", "InvariantGlobalization", "maybe", "true", " FALSE "),
        new("VP42", "ServerGarbageCollection", "maybe", "true", " FALSE "),
        new("VP43", "ConcurrentGarbageCollection", "maybe", "true", " FALSE "),
        new("VP44", "TieredCompilation", "maybe", "true", " FALSE "),
        new("VP45", "TieredPGO", "maybe", "true", " FALSE "),
        new("VP46", "GenerateRuntimeConfigurationFiles", "maybe", "true", " FALSE "),
        new("VP47", "GenerateDependencyFile", "maybe", "true", " FALSE "),
        new("VP48", "CopyLocalLockFileAssemblies", "maybe", "true", " FALSE "),
        new("VP49", "UseWPF", "maybe", "true", " FALSE "),
        new("VP50", "UseWindowsForms", "maybe", "true", " FALSE "),
        new("VP51", "IsPackable", "maybe", "true", " FALSE "),
        new("VP52", "IsTestProject", "maybe", "true", " FALSE "),
        new("VP53", "GeneratePackageOnBuild", "maybe", "true", " FALSE "),
        new("VP54", "PackageId", "   ", "sample", "x"),
        new("VP55", "Version", "   ", "sample", "x"),
        new("VP56", "PackageVersion", "   ", "sample", "x"),
        new("VP57", "ManagePackageVersionsCentrally", "maybe", "true", " FALSE "),
        new("VP58", "CentralPackageTransitivePinningEnabled", "maybe", "true", " FALSE "),
        new("VP59", "RestorePackagesWithLockFile", "maybe", "true", " FALSE "),
        new("VP60", "RestoreLockedMode", "maybe", "true", " FALSE "),
        new("VT01", "LogLevel", "unknown-option", "Trace", "nONE"),
        new("VT02", "MinimumLevel", "unknown-option", "Verbose", "oFF"),
        new("VT03", "LogToConsole", "maybe", "true", " FALSE "),
        new("VT04", "LogToFile", "maybe", "true", " FALSE "),
        new("VT05", "LogRetentionDays", "0", "2", "1"),
        new("VT06", "MaxLogFileSizeMB", "0", "2", "1"),
        new("VT07", "MaxLogFiles", "0", "2", "1"),
        new("VT08", "LogFormat", "   ", "sample", "x"),
        new("VT09", "EnableTracing", "maybe", "true", " FALSE "),
        new("VT10", "EnableMetrics", "maybe", "true", " FALSE "),
        new("VT11", "ASPNETCORE_ENVIRONMENT", "   ", "sample", "x"),
        new("VT12", "DOTNET_ENVIRONMENT", "   ", "sample", "x"),
        new("VT13", "ASPNETCORE_DETAILEDERRORS", "maybe", "true", " FALSE "),
        new("VT14", "ASPNETCORE_PREVENTHOSTINGSTARTUP", "maybe", "true", " FALSE "),
        new("VT15", "DOTNET_SYSTEM_GLOBALIZATION_INVARIANT", "unknown-option", "0", "FALSE"),
        new("VT16", "DOTNET_RUNNING_IN_CONTAINER", "unknown-option", "0", "FALSE"),
        new("VT17", "DOTNET_PROCESSOR_COUNT", "0", "2", "1"),
        new("VT18", "DOTNET_EnableDiagnostics", "unknown-option", "0", "1"),
        new("VT19", "DOTNET_gcServer", "unknown-option", "0", "1"),
        new("VT20", "DOTNET_TieredCompilation", "unknown-option", "0", "1"),
        new("VT21", "MaxWorkers", "0", "2", "1"),
        new("VT22", "WorkerCount", "0", "2", "1"),
        new("VT23", "QueueCapacity", "0", "2", "1"),
        new("VT24", "BatchSize", "0", "2", "1"),
        new("VT25", "PageSize", "0", "2", "1"),
        new("VT26", "MaxConcurrentRequests", "0", "2", "1"),
        new("VT27", "MaxConnections", "0", "2", "1"),
        new("VT28", "MaxRetries", "-1", "1", "0"),
        new("VT29", "RetryDelayMs", "-1", "1", "0"),
        new("VT30", "TimeoutSeconds", "0", "2", "1"),
        new("VT31", "ConnectTimeoutSeconds", "0", "2", "1"),
        new("VT32", "ReadTimeoutSeconds", "0", "2", "1"),
        new("VT33", "WriteTimeoutSeconds", "0", "2", "1"),
        new("VT34", "CacheTTLSeconds", "-1", "1", "0"),
        new("VT35", "MaxPoolSize", "0", "2", "1"),
        new("VT36", "MinPoolSize", "-1", "1", "0"),
        new("VT37", "CommandTimeoutSeconds", "-1", "1", "0"),
        new("VT38", "BufferSize", "0", "2", "1"),
        new("VT39", "Port", "65536", "1", "65535"),
        new("VT40", "MaxRequestSizeBytes", "-1", "1", "0"),
    ];
}
