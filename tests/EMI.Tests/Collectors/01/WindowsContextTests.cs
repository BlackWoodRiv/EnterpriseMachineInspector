using EMI.Reporting;
using EMI.Application.Analysis;
using EMI.Application;
using EMI.Domain;
using EMI.Infrastructure.Windows;
using EMI.Infrastructure.Windows.Collectors;
using Context = EMI.Infrastructure.Windows.Collectors.WindowsExecutionContextCollector.ContextSnapshot;

internal static class WindowsContextTests
{
    private static async Task CheckScopedExecutionContextAsync(Action<bool, string> check)
    {
        var now = new DateTimeOffset(2026, 12, 10, 4, 0, 0, TimeSpan.Zero);
        var scope = new ApprovedExecutionContextScope(Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(),
            now.AddMinutes(-1), now.AddMinutes(1));
        var clock = new ExecutionContextFixtureClock(now);
        const SuppliedExecutionContextCoverage observed = SuppliedExecutionContextCoverage.Observed;
        var session = new SuppliedExecutionContextField<SuppliedExecutionSession>(scope.Scope,
            scope.Snapshot, scope.ExecutionInstance, now, observed, SuppliedExecutionSession.ServiceSession);
        var image = new SuppliedExecutionContextField<SuppliedExecutionArchitecture>(scope.Scope,
            scope.Snapshot, scope.ExecutionInstance, now, observed, SuppliedExecutionArchitecture.X86);
        var operatingSystem = image with { Value = SuppliedExecutionArchitecture.X64 };
        var inputs = new SuppliedExecutionContextInputs(session, image, operatingSystem);
        int reads = 0;
        ValueTask<SuppliedExecutionContextInputs> Supply(ApprovedExecutionContextScope _, CancellationToken token)
        {
            token.ThrowIfCancellationRequested();
            reads++;
            return ValueTask.FromResult(inputs);
        }
        check((await new ScopedExecutionContextCollector(scope with { ExecutionInstance = Guid.Empty }, Supply, clock)
            .CollectAsync(default)).Status == RunStatus.Skipped && reads == 0,
            "An absent opaque execution instance cannot authorize the supplied provider.");

        var collector = new ScopedExecutionContextCollector(scope, Supply, clock);
        var all = await collector.CollectAsync(default);
        check(all.Observations.Any(row => row is { Field: "sessionCategory", Value: "ServiceSession" }) &&
            all.Observations.Any(row => row is { Field: "processArchitecture", Value: "X86" }) &&
            all.Observations.Any(row => row is { Field: "osArchitecture", Value: "X64" }) && all.Observations.Count == 3,
            "Independent process and OS architectures are retained without inferring emulation or elevation.");

        foreach (var (sample, expected) in new (SuppliedExecutionContextField<SuppliedExecutionSession>?, string)[]
        {
            (null, "NotCollected"),
            (session with { Value = null, Coverage = SuppliedExecutionContextCoverage.AccessDenied }, "NotAccessible"),
            (session with { Value = null, Coverage = SuppliedExecutionContextCoverage.Unsupported }, "NotSupported"),
            (session with { Snapshot = Guid.NewGuid() }, "ScopeMismatch"),
            (session with { ExecutionInstance = Guid.NewGuid() }, "ScopeMismatch"),
            (session with { CapturedAt = now.AddTicks(1) }, "OutsideCaptureWindow"),
            (session with { Value = (SuppliedExecutionSession)99 }, "InvalidEvidence")
        })
        {
            inputs = new(sample, image, operatingSystem);
            var report = await collector.CollectAsync(default);
            check(report.Observations.Any(row => row is { Field: "osArchitecture", Value: "X64" }) &&
                report.Observations.Any(row => row.Field == "sessionCategory" && row.Value is null && row.ValueStatus == expected),
                "Unavailable or mismatched session evidence does not erase independently supplied architecture.");
        }

        var machine = new SuppliedExecutionContextField<SuppliedExecutionMachineCategory>(scope.Scope,
            scope.Snapshot, scope.ExecutionInstance, now, observed, SuppliedExecutionMachineCategory.Server);
        var account = new SuppliedExecutionContextField<SuppliedExecutionAccountCategory>(scope.Scope,
            scope.Snapshot, scope.ExecutionInstance, now, observed, SuppliedExecutionAccountCategory.Service);
        var offset = new SuppliedExecutionContextField<int>(scope.Scope, scope.Snapshot, scope.ExecutionInstance, now,
            observed, 330);
        inputs = new(session, image, operatingSystem, machine, account, offset);
        check((await collector.CollectAsync(default)).Observations.Count == 3,
            "Supplying optional execution context cannot activate an unapproved field.");
        var selected = scope with { IncludeMachineCategory = true, IncludeAccountCategory = true, IncludeUtcOffset = true };
        var expanded = new ScopedExecutionContextCollector(selected, Supply, clock);
        var scan = await new Scanner(new CollectorRegistry([expanded]), clock)
            .ScanAsync("fixture-machine", "custom", [expanded.Descriptor], default);
        var observedRows = scan.Runs.Single().Result.Observations;
        check(observedRows.Any(row => row is { Field: "machineCategory", Value: "Server" }) &&
              observedRows.Any(row => row is { Field: "accountCategory", Value: "Service" }) &&
              observedRows.Any(row => row is { Field: "utcOffsetMinutes", Value: 330, Unit: "minutes" }),
            "The supplied offset and coarse categories keep independent provenance.");

        inputs = inputs with { MachineCategory = machine with { Snapshot = Guid.NewGuid() },
            AccountCategory = account with { Coverage = SuppliedExecutionContextCoverage.AccessDenied, Value = null },
            UtcOffsetMinutes = offset with { Value = 841 } };
        var rejected = (await expanded.CollectAsync(default)).Observations;
        check(rejected.Any(row => row is { Field: "machineCategory", Value: null, ValueStatus: "ScopeMismatch" }) &&
              rejected.Any(row => row is { Field: "accountCategory", Value: null, ValueStatus: "NotAccessible" }) &&
              rejected.Any(row => row is { Field: "utcOffsetMinutes", Value: null, ValueStatus: "InvalidEvidence" }) &&
              rejected.Any(row => row is { Field: "osArchitecture", Value: "X64" }),
            "Foreign, denied and invalid optional fields preserve existing architecture evidence.");
        var folder = Directory.CreateTempSubdirectory("emi-approved-execution-context-");
        try
        {
            ReportWriter.Write(scan, folder);
            var report = ReportValidator.LoadSnapshot(folder);
            string html = File.ReadAllText(Path.Combine(folder.FullName, "index.html"));
            string json = File.ReadAllText(Path.Combine(folder.FullName, "summary.json"));
            check(report is { Validation.Valid: true, Classification: DataClassification.Restricted } &&
                html.Contains("ServiceSession", StringComparison.Ordinal) && json.Contains("ServiceSession", StringComparison.Ordinal) &&
                html.Contains("utcOffsetMinutes", StringComparison.Ordinal) && json.Contains("accountCategory", StringComparison.Ordinal) &&
                new[] {scope.Scope, scope.Snapshot, scope.ExecutionInstance}.All(token =>
                    !html.Contains(token.ToString(), StringComparison.OrdinalIgnoreCase) &&
                    !json.Contains(token.ToString(), StringComparison.OrdinalIgnoreCase)),
                "Standard HTML/JSON summarize the restricted context without control identifiers.");
        }
        finally { folder.Delete(recursive: true); }

        var late = new ScopedExecutionContextCollector(scope, (request, token) =>
        {
            clock.Utc = scope.ExpiresAt;
            return Supply(request, token);
        }, clock);
        check((await late.CollectAsync(default)) is { ErrorCode: "ExecutionContextWindowClosed", Observations.Count: 0 },
            "An expired in-flight execution response cannot be exported.");
    }

    private sealed class ExecutionContextFixtureClock(DateTimeOffset utc) : TimeProvider
    {
        public DateTimeOffset Utc { get; set; } = utc;
        public override DateTimeOffset GetUtcNow() => Utc;
    }

    private static async Task CheckNativeMetadataAsync(Action<bool, string> check)
    {
        var now = DateTimeOffset.UtcNow;
        check(WindowsLocalExecutionMetadata.MachineCategory("WinNT") == "Client" &&
            WindowsLocalExecutionMetadata.MachineCategory("ServerNT") == "Server" &&
            WindowsLocalExecutionMetadata.MachineCategory("LanmanNT") == "Server" &&
            WindowsLocalExecutionMetadata.MachineCategory("unknown") is null,
            "Machine role is derived from product type only");
        check(WindowsLocalExecutionMetadata.AccountCategory(true, false, false) == "System" &&
            WindowsLocalExecutionMetadata.AccountCategory(false, true, false) == "Service" &&
            WindowsLocalExecutionMetadata.AccountCategory(false, false, true) == "Service" &&
            WindowsLocalExecutionMetadata.AccountCategory(false, false, false) == "OtherAccount",
            "Unclassified accounts are not inferred to be interactive users or service accounts");
        check(WindowsLocalExecutionMetadata.SessionCategory(0, false) == "SessionZero" &&
            WindowsLocalExecutionMetadata.SessionCategory(1, true) == "Interactive" &&
            WindowsLocalExecutionMetadata.SessionCategory(2, false) == "NonInteractive" &&
            WindowsLocalExecutionMetadata.SessionCategory(null, true) is null,
            "Session zero does not establish service-account identity");
        check(WindowsLocalExecutionMetadata.ArchitectureLabel(System.Runtime.InteropServices.Architecture.X64) == "X64" &&
            WindowsLocalExecutionMetadata.ArchitectureLabel((System.Runtime.InteropServices.Architecture)99) is null &&
            WindowsLocalExecutionMetadata.CultureLabel(System.Globalization.CultureInfo.InvariantCulture) == "Invariant",
            "Unknown architecture and invariant culture are distinct");
        var rows = WindowsLocalExecutionMetadata.Project(
        [
            new("machineCategory", "fixture", () => throw new UnauthorizedAccessException("private")),
            new("accountCategory", "fixture", () => null),
            new("sessionCategory", "fixture", () => throw new PlatformNotSupportedException()),
            new("processArchitecture", "fixture", () => "X86"),
            new("osArchitecture", "fixture", () => "X64"),
            new("culture", "fixture", () => "fa-IR"),
            new("timeZone", "fixture", () => throw new InvalidTimeZoneException()),
            new("utcOffsetMinutes", "fixture", () => 210, "minutes")
        ], now, default);
        Observation Find(string name) => rows.Single(row => row.Field == name);
        check(Find("machineCategory").ValueStatus == "NotAccessible" &&
            Find("accountCategory").ValueStatus == "Unresolved" &&
            Find("sessionCategory").ValueStatus == "NotSupported" &&
            Find("timeZone").ValueStatus == "Unresolved",
            "Metadata preserves independently denied, unsupported and unresolved fields");
        check(Find("processArchitecture").Value is "X86" && Find("osArchitecture").Value is "X64" &&
            Find("culture").Value is "fa-IR" &&
            Find("utcOffsetMinutes") is { Value: 210, Unit: "minutes" } &&
            rows.All(row => row.Classification == DataClassification.Restricted && row.ObservedAtUtc == now),
            "Independent regional and architecture evidence retains scope and capture time");
        using var cancelled = new CancellationTokenSource();
        cancelled.Cancel();
        bool observedCancellation = false;
        try { WindowsLocalExecutionMetadata.Project([new("fixture", "fixture", () => throw new Exception())], now, cancelled.Token); }
        catch (OperationCanceledException) { observedCancellation = true; }
        check(observedCancellation, "Cancellation occurs before metadata reads");
        var integrated = await new WindowsExecutionContextCollector(
            () => new Context(15, false, false, 1, 0x2000, now), readMetadata: _ => rows).CollectAsync(default);
        check(integrated.Observations.Any(row => row.Field == "culture" && Equals(row.Value, "fa-IR")) &&
            integrated.Observations.Any(row => row.Field == "effectiveAdministrator" && Equals(row.Value, false)),
            "Live execution collector retains token evidence alongside local context");
    }

    private static void CheckVerifiedOutputAcl(Action<bool, string> check)
    {
        var now = new DateTimeOffset(2026, 12, 12, 0, 0, 0, TimeSpan.Zero);
        var source = new CollectorRun(Guid.NewGuid(), new("01", "Execution context"), now, now, 0,
            new(RunStatus.Partial, "Fixture", [new("process", "pid", 1, "Fixture", now)]));
        var other = new CollectorRun(Guid.NewGuid(), new("02", "OS"), now, now, 0,
            new(RunStatus.Partial, "Fixture", []));
        var report = new ScanReport("0.1.0", "0.1.0", Guid.NewGuid(), "fixture", "custom", now, now,
            RunStatus.Partial, [source, other]);
        var at = now.AddSeconds(1);
        var updated = VerifiedOutputAclReport.Append(report, at);
        var rows = updated.Runs[0].Result.Observations.Where(row => row.Entity == "execution:outputAcl").ToArray();
        check(rows.Length == 7 && rows.All(row => row.ObservedAtUtc == at &&
            row.Classification == DataClassification.Restricted) &&
            rows.Any(row => row is { Field: "daclProtected", Value: true }) &&
            rows.Any(row => row is { Field: "explicitAllowRuleCount", Value: 1, Unit: "count" }) &&
            rows.Any(row => row is { Field: "callerAllowRuleFullControl", Value: true }) &&
            rows.Any(row => row is { Field: "destinationReparsePoint", Value: false }),
            "The verified private output DACL projects bounded facts with no path or SID");
        check(updated.CompletedAtUtc == at && updated.Runs[1] == other &&
            updated.Runs[0].Result.Observations.Contains(source.Result.Observations[0]) &&
            updated.Status == RunStatus.Partial && VerifiedOutputAclReport.Append(updated, at) == updated,
            "Output evidence preserves independent results and is idempotent");
        foreach (var rejected in new[]
        {
            report with { Runs = [other] },
            report with { Runs = [source, source] },
            report with { Status = RunStatus.Cancelled },
            report with { Runs = [source with { Result = source.Result with { Status = RunStatus.Failed } }] }
        })
            check(VerifiedOutputAclReport.Append(rejected, at) == rejected,
                "Absent, ambiguous, failed or cancelled execution context is not promoted by output evidence");
        check(VerifiedOutputAclReport.Append(report, default) == report,
            "A missing verification timestamp cannot create ACL observations");
    }

    private static async Task CheckPrivilegeEvidenceAsync(Action<bool, string> check)
    {
        var at = new DateTimeOffset(2026, 12, 12, 0, 0, 0, TimeSpan.Zero);
        byte[] Bytes(params uint[] words)
        {
            byte[] bytes = new byte[words.Length * 4];
            for (int i = 0; i < words.Length; i++)
                System.Buffers.Binary.BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(i * 4), words[i]);
            return bytes;
        }
        string? Name(uint low, int high) => low == 10 && high == 0 ? "SeFixturePrivilege" : null;
        var sample = WindowsTokenPrivilegeEvidence.Parse(Bytes(2, 10, 0, 2, 11, 0, 0), Name);
        var rows = WindowsTokenPrivilegeEvidence.Project(sample, at);
        check(sample.Coverage == "Partial" && rows.Any(row => row is { Field: "availablePrivilegeCount", Value: 2 }) &&
            rows.Any(row => row is { Field: "enabledPrivilegeCount", Value: 1 }) &&
            rows.Any(row => row is { Field: "privilegeName", Value: "SeFixturePrivilege" }) &&
            rows.Any(row => row is { Field: "privilegeName", Value: null, ValueStatus: "Unresolved" }) &&
            rows.Any(row => row is { Field: "privilegeEnabled", Value: false }) &&
            rows.All(row => row.ObservedAtUtc == at && row.Classification == DataClassification.Restricted),
            "Token inventory distinguishes presence, enabled state and unresolved names");
        foreach (byte[] bad in new[] { Bytes(1), Bytes(0, 1), Bytes(2, 10, 0, 0, 10, 0, 2), Bytes(1, 10, 0, 4) })
            check(WindowsTokenPrivilegeEvidence.Parse(bad, Name).Coverage == "InvalidEvidence",
                "Malformed, duplicate and removed token rows do not become valid evidence");
        check(WindowsTokenPrivilegeEvidence.Parse(Bytes(257), Name).Coverage == "LimitExceeded",
            "Privilege counts are bounded before parsing");
        var empty = WindowsTokenPrivilegeEvidence.Project(WindowsTokenPrivilegeEvidence.Parse(Bytes(0), Name), at);
        var denied = WindowsTokenPrivilegeEvidence.Project(new("AccessDenied", []), at);
        check(empty.Any(row => row is { Field: "availablePrivilegeCount", Value: 0 }) &&
            denied.Any(row => row is { Field: "availablePrivilegeCount", Value: null, ValueStatus: "NotAccessible" }),
            "An observed empty token is distinct from a denied read");
        var integrated = await new WindowsExecutionContextCollector(() =>
            new Context(15, false, false, 1, 0x2000, at, sample)).CollectAsync(default);
        check(integrated.Observations.Any(row => row is { Field: "effectiveAdministrator", Value: false }) &&
            integrated.Observations.Any(row => row is { Field: "enabledPrivilegeCount", Value: 1 }),
            "Privilege evidence is integrated without replacing token role metadata");
    }

    internal static async Task RunAsync(Action<bool, string> check)
    {
        await CheckScopedExecutionContextAsync(check);
        await CheckNativeMetadataAsync(check);
        var time = new DateTimeOffset(2026, 12, 8, 12, 0, 0, TimeSpan.Zero);

        async Task<Dictionary<string, Observation>> Read(Context fixture)
        {
            var result = await new WindowsExecutionContextCollector(() => fixture).CollectAsync(default);
            check(result.Status == RunStatus.Partial && result.Observations.All(item => item.ObservedAtUtc == time),
                "Token observations retain their snapshot time and partial capability coverage");
            return result.Observations.ToDictionary(item => item.Field);
        }

        var limited = await Read(new Context(10, false, false, 3, 0x2000, time));
        check(limited["elevationType"].Value is "Limited" && limited["integrityLevel"].Value is "Medium" &&
            limited["effectiveAdministrator"].Value is false && limited["isElevated"].Value is false,
            "A filtered medium token is distinguished from an elevated administrator");

        var full = await Read(new Context(11, true, true, 2, 0x3000, time));
        check(full["elevationType"].Value is "Full" && full["integrityLevel"].Value is "High" &&
            full["isElevated"].Value is true, "Full and high token metadata remain distinct from role membership");

        var standard = await Read(new Context(12, false, false, 1, 0x2000, time));
        check(standard["elevationType"].Value is "Default" &&
            standard["effectiveAdministrator"].Value is false && standard["isElevated"].Value is false,
            "An ordinary unsplit token is not interpreted as an elevated administrator");

        var service = await Read(new Context(13, true, true, 1, 0x4000, time));
        check(service["elevationType"].Value is "Default" && service["integrityLevel"].Value is "System" &&
            service["effectiveAdministrator"].Value is true && service["isElevated"].Value is true,
            "An unsplit system token preserves its own role and integrity, without requiring Full elevation type");

        var unknown = await Read(new Context(12, false, null, 99, 0x1234, time));
        check(unknown["elevationTypeCode"].Value is 99 && unknown["elevationType"].ValueStatus == "Unresolved" &&
            unknown["integrityRid"].Value is 0x1234u && unknown["integrityLevel"].ValueStatus == "Unresolved" &&
            unknown["isElevated"] is { Value: null, ValueStatus: "NotAccessible" },
            "Unknown raw values are retained and failed reads are not reported as false");

        bool continued = false;
        var probes = new WindowsExecutionContextCollector(() => new Context(13, false, false, 1, 0x2000, time),
        [
            new("denied", "fixture registry", () => throw new UnauthorizedAccessException("fixture detail")),
            new("missing", "fixture store", () => false),
            new("unresolved", "fixture SCM", () => throw new IOException("fixture detail")),
            new("available", "fixture", () => continued = true)
        ]);
        var capabilities = (await probes.CollectAsync(default)).Observations.Where(item => item.Entity == "capability")
            .ToDictionary(item => item.Field);
        check(capabilities["denied"] is { Value: "AccessDenied", Source: "fixture registry" } &&
            capabilities["missing"].Value is "Missing" && capabilities["unresolved"].Value is "Unresolved",
            "Local access probes distinguish denied, missing and unresolved resources");
        check(continued && capabilities["available"].Value is "Available",
            "A failed probe does not prevent subsequent independent probes");

        var summaryCollector = new WindowsExecutionContextCollector(() => new Context(15, false, false, 1, 0x2000, time), [
            new("registryRead", "private fixture source", () => throw new UnauthorizedAccessException("private message")),
            new("serviceEnumeration", "fixture SCM", () => throw new PlatformNotSupportedException()),
            new("machineRootStoreRead", "fixture store", () => true)
        ]);
        var observed = await summaryCollector.CollectAsync(default);
        var summary = ExecutionCapabilitySummary.Create(true, observed);
        check(summary.PlatformSupported && summary.ScopedFileMetadataRequiresConsent &&
            summary.LocalCapabilities.Select(capability => capability.State).SequenceEqual(
                [LocalCapabilityState.AccessDenied, LocalCapabilityState.PlatformUnavailable, LocalCapabilityState.Available]),
            "Typed permission summary distinguishes denial, platform resource limitations and scoped consent");
        string encoded = System.Text.Json.JsonSerializer.Serialize(summary);
        check(!encoded.Contains("private", StringComparison.Ordinal) &&
            summary.LocalCapabilities.All(capability => capability.Capability.Length <= 32),
            "Readiness output is scoped and contains no raw source, exception, token or account data");
        var nonWindows = ExecutionCapabilitySummary.Create(false, observed);
        check(!nonWindows.PlatformSupported && nonWindows.ScopedFileMetadataRequiresConsent &&
            nonWindows.LocalCapabilities.All(capability => capability.State == LocalCapabilityState.PlatformUnavailable),
            "An unavailable platform cannot accidentally surface another machine's probe states as available");
        var ambiguous = ExecutionCapabilitySummary.Create(true, observed with {
            Observations = observed.Observations.Concat(
                observed.Observations.Where(item => item.Field == "registryRead")).ToArray()
        });
        check(ambiguous.LocalCapabilities[0].State == LocalCapabilityState.Unknown &&
            ambiguous.LocalCapabilities[1].State == LocalCapabilityState.PlatformUnavailable &&
            ExecutionCapabilitySummary.Create(true).LocalCapabilities.All(item => item.State == LocalCapabilityState.Unknown),
            "Duplicate or missing evidence cannot invent availability or permission denial");

        var expanded = observed with
        {
            Observations = [.. observed.Observations, .. Enumerable.Range(1, 256).SelectMany(i => new Observation[]
            {
                new($"execution:tokenPrivilege:{i}", "privilegeName", "SeFixturePrivilege", "Fixture", time),
                new($"execution:tokenPrivilege:{i}", "privilegeEnabled", false, "Fixture", time)
            })]
        };
        check(ExecutionCapabilitySummary.Create(true, expanded).LocalCapabilities.SequenceEqual(summary.LocalCapabilities),
            "Bounded privilege observations must not suppress independent fixed capability probes");
        var large = expanded with
        {
            Observations = [.. expanded.Observations, .. Enumerable.Repeat(
                new Observation("fixture", "extra", null, "Fixture", time), 1024)]
        };
        check(ExecutionCapabilitySummary.Create(true, large).LocalCapabilities.All(item => item.State == LocalCapabilityState.Unknown),
            "An oversized context still fails closed");
        var expandedDuplicate = expanded with
        {
            Observations = [.. expanded.Observations, .. observed.Observations.Where(item => item.Field == "registryRead")]
        };
        check(ExecutionCapabilitySummary.Create(true, expandedDuplicate).LocalCapabilities[0].State == LocalCapabilityState.Unknown &&
            ExecutionCapabilitySummary.Create(true, expandedDuplicate).LocalCapabilities[2].State == LocalCapabilityState.Available,
            "Duplicate capability evidence remains ambiguous even with a large valid privilege inventory");

        var unsupported = new WindowsExecutionContextCollector(() => null);
        check((await unsupported.CollectAsync(default)).Status == RunStatus.NotSupported &&
            WindowsInventory.CreateCollectors().Single(module => module.Descriptor.Id == "01") is WindowsExecutionContextCollector,
            "Module 01 is registered independently and platform-guarded");
    }
}
