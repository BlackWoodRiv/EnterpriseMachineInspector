using EMI.Reporting;
using System.Text.Json;
using System.Text;
using EMI.Application.Analysis;
using SdkView = EMI.Infrastructure.Windows.Collectors.WindowsRuntimeCollector.SdkRegistryView;
using SdkArchitecture = EMI.Infrastructure.Windows.Collectors.WindowsRuntimeCollector.SdkRegistryArchitecture;
using EMI.Domain;
using EMI.Infrastructure.Windows;
using EMI.Infrastructure.Windows.Collectors;

internal static class WindowsRuntimeTests
{
    internal static async Task RunAsync(Action<bool, string> check)
    {
        CheckApprovedRuntimeConfig(check);
        CheckApprovedEnvironment(check);
        CheckApprovedRuntimeFootprint(check);
        CheckIndependentToolchainSources(check);
        static Task<Collection> Scan(Func<object?> read) =>
            new WindowsRuntimeCollector(() => true, read, (_, _) => null, false).CollectAsync(default);

        foreach (var (release, expected) in new[] { (533320, "4.8.1"), (533319, "4.8"), (461808, "4.7.2"), (600000, "4.8.1") })
        {
            var result = await Scan(() => release);
            var registered = result.Observations.Single(item => item.Field == "fullRelease");
            var version = result.Observations.Single(item => item.Field == "minimumVersion");
            check(result.Status == RunStatus.Partial && registered is { Value: int actual, EvidenceType: "Configured" } &&
                actual == release && version is { Value: string minimum, EvidenceType: "Inferred" } && minimum == expected,
                "Registered release and conservative version mapping remain distinct");
        }

        var noMapping = await Scan(() => 378388);
        check(noMapping.Observations.Single(item => item.Field == "minimumVersion") is { Value: null, ValueStatus: "Unresolved" },
            "Unknown release keeps its raw DWORD without inventing a version");

        foreach (var (read, expected) in new (Func<object?> Read, string Status)[]
        {
            (() => null, "Missing"), (() => "528040", "Unresolved"),
            (() => throw new UnauthorizedAccessException(), "NotAccessible")
        })
        {
            var result = await Scan(read);
            check(result.Observations.Single(item => item.Field == "fullRelease").ValueStatus == expected &&
                result.Observations.Any(item => item.Field == "framework" && item.Value is string),
                "Missing, malformed or denied registry evidence preserves current runtime facts");
        }

        var shared = new WindowsRuntimeCollector(() => true, () => null, (path, use64BitView) =>
        {
            if (path.EndsWith(@"x64\sharedfx\Microsoft.NETCore.App", StringComparison.Ordinal))
                return use64BitView ? ["10.0.2"] : ["10.0.2", "11.0.0-preview.1", "InstallLocation", "untrusted label"];
            if (path.EndsWith(@"arm64\sharedfx\Microsoft.AspNetCore.App", StringComparison.Ordinal))
                throw new UnauthorizedAccessException();
            return null;
        }, true);
        var sharedResult = await shared.CollectAsync(default);
        var versions = sharedResult.Observations.Where(item => item.Field == "registeredVersion").ToArray();
        check(versions.Count(item => item.Value is "10.0.2") == 2 &&
            versions.Any(item => item.Value is "11.0.0-preview.1") && versions.Length == 3 &&
            versions.Select(item => item.Source).Distinct().Count() == 2,
            "Version registrations retain architecture, framework and registry-view provenance without other registry names");
        check(sharedResult.Observations.Any(item => item.Field == "registrationCount" && item.ValueStatus == "Missing") &&
            sharedResult.Observations.Any(item => item.Field == "registrationCount" && item.ValueStatus == "NotAccessible"),
            "Missing and inaccessible shared runtime registrations remain distinct");

        var runtimeCoverage = await new WindowsRuntimeCollector(() => true, () => null, (path, use64) =>
        {
            if (use64) return null;
            if (path.EndsWith(@"x64\sharedfx\Microsoft.NETCore.App", StringComparison.Ordinal))
                return ["InstallLocation", "not-a-version"];
            if (path.EndsWith(@"x86\sharedfx\Microsoft.NETCore.App", StringComparison.Ordinal))
                return Enumerable.Range(0, 130).Select(i => $"10.0.{i}").ToArray();
            if (path.EndsWith(@"arm64\sharedfx\Microsoft.NETCore.App", StringComparison.Ordinal))
                throw new UnauthorizedAccessException();
            return ["10.0.4"];
        }, true).CollectAsync(default);
        Observation RuntimeScope(string suffix, string field) =>
            runtimeCoverage.Observations.Single(item => item.Entity == "sharedRuntime:" + suffix && item.Field == field);
        check(RuntimeScope("x64/Microsoft.NETCore.App/32-bit", "runtimeRegistrationCoverage").Value is "ReadableWithoutVersionLabels" &&
            RuntimeScope("x64/Microsoft.NETCore.App/32-bit", "registrationCount") is { Value: 0, ValueStatus: "Present" } &&
            RuntimeScope("x64/Microsoft.NETCore.App/64-bit", "runtimeRegistrationCoverage").Value is "Missing" &&
            RuntimeScope("arm64/Microsoft.NETCore.App/32-bit", "runtimeRegistrationCoverage").Value is "NotAccessible",
            "A readable shared-runtime registration key without safe labels is distinct from missing or denied scopes");
        check(RuntimeScope("x86/Microsoft.NETCore.App/32-bit", "runtimeRegistrationCoverage").Value is "Truncated" &&
            RuntimeScope("x64/Microsoft.AspNetCore.App/32-bit", "runtimeRegistrationCoverage").Value is "ReadableWithVersionLabels" &&
            runtimeCoverage.ErrorCode == "SharedRuntimeInventoryLimit",
            "Each scope retains its own registration coverage when another one hits the limit");

        var sdk = WindowsRuntimeCollector.AssessSdkRegistrationFixture([
            ("9.0.306", 1), ("10.0.100-preview.1", 1), ("10.0.100-PREVIEW.1", 1),
            ("8.0.100", 1), ("8.0.100", 0), ("7.0.404", "1"), ("6.0.100", 1L), ("install/path", 1)
        ]);
        check(sdk.Coverage == "Partial" && sdk.VersionLabels.SequenceEqual(["10.0.100-PREVIEW.1", "9.0.306"]),
            "Only typed SDK registration flags and safe version labels are returned; contradictory flags are not promoted");
        check(WindowsRuntimeCollector.AssessSdkRegistrationFixture(null).Coverage == "Missing" &&
            WindowsRuntimeCollector.AssessSdkRegistrationFixture([]).Coverage == "Complete",
            "A missing registry key differs from observed empty registration evidence");
        check(WindowsRuntimeCollector.AssessSdkRegistrationFixture(Enumerable.Repeat<(string?, object?)>(
            ("10.0.100", 1), WindowsRuntimeCollector.MaximumSdkRegistrationRows)).VersionLabels.Count == 1 &&
            WindowsRuntimeCollector.AssessSdkRegistrationFixture(Enumerable.Repeat<(string?, object?)>(
            ("10.0.100", 1), WindowsRuntimeCollector.MaximumSdkRegistrationRows + 1)) is
            { Coverage: "Truncated", VersionLabels.Count: 0 },
            "Registry candidate limits include duplicates and do not publish partial labels on overflow");

        var scopedSdk = WindowsRuntimeCollector.AssessSdkRegistrationScopes([
            new(SdkArchitecture.Arm64, SdkView.Installer32, [("10.0.100", 1)]),
            new(SdkArchitecture.X86, SdkView.Installer32, null),
            new(SdkArchitecture.X64, SdkView.Installer32, [("10.0.100", 1)])
        ])!;
        check(scopedSdk.Select(scope => scope.Architecture).SequenceEqual(
                [SdkArchitecture.X86, SdkArchitecture.X64, SdkArchitecture.Arm64]) &&
            scopedSdk[0].Registration.Coverage == "Missing" &&
            scopedSdk.Skip(1).All(scope => scope.View == SdkView.Installer32 &&
                scope.Registration.VersionLabels.SequenceEqual(["10.0.100"])),
            "A 32-bit installer registry view is independent of the declared SDK architecture; versions don't merge across scopes");
        check(WindowsRuntimeCollector.AssessSdkRegistrationScopes([
                new(SdkArchitecture.X64, SdkView.Installer32, []),
                new(SdkArchitecture.X64, SdkView.Installer32, [])]) is null &&
            WindowsRuntimeCollector.AssessSdkRegistrationScopes([
                new(SdkArchitecture.Arm64, SdkView.Native64, [])]) is null &&
            WindowsRuntimeCollector.AssessSdkRegistrationScopes([
                new((SdkArchitecture)99, SdkView.Installer32, [])]) is null,
            "Duplicate architectures, unsupported views and unrecognized scopes fail without partial results");
        var sdkCollector = new WindowsRuntimeCollector(() => true, () => 533320, (_, _) => null, true,
            (architecture, _) => architecture switch
            {
                SdkArchitecture.X64 => WindowsRuntimeCollector.AssessSdkRegistrationFixture(
                    [("10.0.404", 1), ("11.0.100-preview.1", "1")]),
                SdkArchitecture.Arm64 => throw new UnauthorizedAccessException("fixture"),
                _ => new("Truncated", [])
            });
        var sdkReport = await sdkCollector.CollectAsync(default);
        check(sdkReport.ErrorCode == "SdkInventoryLimit" &&
            sdkReport.Observations.Single(item => item.Field == "registeredSdkVersion") is
                { Entity: "registeredSdk:x64/10.0.404", Value: "10.0.404", EvidenceType: "Configured" } registeredSdk &&
            registeredSdk.Source.EndsWith(@"\x64\sdk (32-bit view)", StringComparison.Ordinal),
            "Only typed SDK registry declarations are emitted, with architecture and registry-view provenance");
        check(sdkReport.Observations.Single(item => item.Entity == "registeredSdk:x64" &&
                item.Field == "sdkRegistrationCoverage").Value is "Partial" &&
            sdkReport.Observations.Single(item => item.Entity == "registeredSdk:arm64" &&
                item.Field == "sdkRegistrationCount") is { Value: null, ValueStatus: "NotAccessible" } &&
            sdkReport.Observations.Single(item => item.Entity == "registeredSdk:x86" &&
                item.Field == "sdkRegistrationCount") is { Value: null, ValueStatus: "Truncated" } &&
            sdkReport.Observations.Any(item => item.Field == "fullRelease" && item.Value is 533320),
            "Truncated and denied SDK scopes do not discard independent SDK or Framework metadata");

        var majorReport = await new WindowsRuntimeCollector(() => true, () => null, (_, _) => null, true,
            (architecture, _) => architecture switch
            {
                SdkArchitecture.X64 => WindowsRuntimeCollector.AssessSdkRegistrationFixture(
                    [("9.0.306", 1), ("10.0.100-preview.1", 1), ("10.0.404", 1), ("2147483648.0.1", 1)]),
                SdkArchitecture.Arm64 => WindowsRuntimeCollector.AssessSdkRegistrationFixture([]),
                _ => new("Missing", [])
            }).CollectAsync(default);
        Observation Major(string entity, string field) =>
            majorReport.Observations.Single(item => item.Entity == entity && item.Field == field);
        check(Major("registeredSdk:x64", "sdkRegisteredMajorCount") is { Value: 2, EvidenceType: "Inferred" } &&
            Major("registeredSdk:x64/major:10", "sdkMajorRegisteredVersionCount").Value is 2 &&
            Major("registeredSdk:x64/major:9", "sdkMajorRegisteredVersionCount").Value is 1 &&
            Major("registeredSdk:x64", "sdkMajorUnclassifiableVersionCount").Value is 1,
            "Architecture-scoped SDK labels group previews and stable versions without overflowing or discarding a raw declaration");
        check(Major("registeredSdk:arm64", "sdkRegisteredMajorCount") is { Value: 0, ValueStatus: "Present" } &&
            Major("registeredSdk:x86", "sdkRegisteredMajorCount") is { Value: null, ValueStatus: "Missing" } &&
            majorReport.Observations.Count(item => item.Field == "registeredSdkVersion") == 4,
            "Missing declarations are not zero, and grouping does not narrow the existing normalized label inventory");

        var unsupported = new WindowsRuntimeCollector(() => false, () =>
            throw new InvalidOperationException("Unsupported platforms must not read the registry."),
            (_, _) => throw new InvalidOperationException(), true);
        check((await unsupported.CollectAsync(default)).Status == RunStatus.NotSupported &&
            WindowsInventory.CreateCollectors().Single(module => module.Descriptor.Id == "31") is WindowsRuntimeCollector,
            "Module 31 registers an independent platform-guarded collector");
    }
    private static void CheckIndependentToolchainSources(Action<bool, string> check)
    {
        var id = Guid.Parse("247a0feb-42f3-4848-bccf-92397390d34b");
        const ToolchainInventoryScope complete = ToolchainInventoryScope.ObservedComplete;
        const ToolchainInventoryScope partial = ToolchainInventoryScope.ObservedPartial;
        var sdk = new ToolchainIdentity(id, ToolchainComponentKind.Sdk, ToolchainArchitecture.X64, new Version(10, 0, 100));
        var alternateArchitecture = sdk with { Architecture = ToolchainArchitecture.Arm64 };
        var runtime = sdk with { Kind = ToolchainComponentKind.Runtime };
        var matched = ToolchainInstallationEvidence.Reconcile(new(id, complete, [sdk, sdk, runtime]),
            new(id, complete, [sdk, alternateArchitecture]));
        check(matched.Matches.Count == 3 &&
            matched.Matches.Single(row => row.Identity == sdk).State == ToolchainMatchState.BothSources &&
            matched.Matches.Single(row => row.Identity == runtime).State == ToolchainMatchState.RegisteredOnly &&
            matched.Matches.Single(row => row.Identity == alternateArchitecture).State == ToolchainMatchState.ObservedUnregistered,
            "Toolchain evidence is deduplicated and joins only matching component, role, architecture and version");
        check(ToolchainInstallationEvidence.Reconcile(new(id, partial, []), new(id, complete, [sdk]))
                .Matches.Single().State == ToolchainMatchState.OnDiskWithoutRegistryCoverage &&
            ToolchainInstallationEvidence.Reconcile(new(id, complete, [sdk]), new(id, ToolchainInventoryScope.AccessDenied, []))
                .Matches.Single().State == ToolchainMatchState.RegisteredWithoutDiskCoverage,
            "Unavailable or incomplete sources do not imply an unregistered component or a missing installation");

        bool rejected = false;
        try { _ = ToolchainInstallationEvidence.Reconcile(new(id, ToolchainInventoryScope.AccessDenied, [sdk]), new(id, complete, [])); }
        catch (ArgumentException) { rejected = true; }
        check(rejected, "Unavailable toolchain evidence cannot carry fabricated version rows");
        bool rejectedOtherScope = false;
        try { _ = ToolchainInstallationEvidence.Reconcile(new(id, complete, [sdk]), new(Guid.Empty, complete, [])); }
        catch (ArgumentException) { rejectedOtherScope = true; }
        check(rejectedOtherScope, "Evidence without the matching explicit scope cannot be reconciled");
    }

    private static void CheckApprovedRuntimeConfig(Action<bool, string> check)
    {
        Guid scope = Guid.NewGuid(), app = Guid.NewGuid();
        var now = new DateTimeOffset(2026, 12, 10, 0, 0, 0, TimeSpan.FromHours(3.5));
        const string fixture = """
            {"runtimeOptions":{"rollForward":"LatestMinor","applyPatches":false,
            "frameworks":[{"name":"Microsoft.NETCore.App","version":"10.0.1"},
                          {"name":"Microsoft.AspNetCore.App","version":"10.0.1"}],
            "configProperties":{"EMI_PRIVATE_KEY_NAME":"EMI_PRIVATE_PAYLOAD"},
            "additionalProbingPaths":["EMI_PRIVATE_PATH"]}}
            """;
        Collection Project(string input, Guid? suppliedApplication = null) =>
            ApprovedApplicationRuntimeOverrides.Project(scope, app,
                new(scope, suppliedApplication ?? app, now, Encoding.UTF8.GetBytes(input)));
        Observation Get(Collection report, string field) => report.Observations.Single(row => row.Field == field);

        var valid = Project(fixture);
        check(valid.Status == RunStatus.Success &&
            Get(valid, "declaredRollForward").Value is "LatestMinor" && Get(valid, "declaredApplyPatches").Value is false &&
            valid.Observations.Count(row => row is { Field: "declaredFrameworkVersion", Value: "10.0.1" }) == 2 &&
            valid.Observations.All(row => row.ObservedAtUtc.Offset == TimeSpan.Zero),
            "Approved runtimeconfig maps only known runtime override declarations and preserves UTC evidence.");
        var unrecognized = Project("""{"runtimeOptions":{"rollForward":"custom-mode","framework":{"name":"EMI_PRIVATE_FRAMEWORK","version":"10.0.1"}}}""");
        var conflicting = Project("""{"runtimeOptions":{"frameworks":[{"name":"Microsoft.NETCore.App","version":"10.0.1"},{"name":"Microsoft.NETCore.App","version":"10.0.2"}]}}""");
        var absent = Project("""{"runtimeOptions":{"configProperties":{"EMI_PRIVATE_KEY_NAME":"EMI_PRIVATE_PAYLOAD"}}}""");
        check(unrecognized.Status == RunStatus.Partial && Get(unrecognized, "declaredRollForward").ValueStatus == "Unresolved" &&
            Get(unrecognized, "unsupportedFrameworkDeclarationCount").Value is 1 &&
            Get(conflicting, "conflictingFrameworkDeclarationCount").Value is 1 &&
            Get(conflicting, "declaredFrameworkVersion").Value is null &&
            Get(absent, "declaredRollForward").ValueStatus == "NotCollected",
            "Unsupported, contradictory and undeclared runtime values remain distinct rather than inheriting defaults.");
        check(Project("""{"runtimeOptions":{"rollForward":"Minor","rollForward":"Major"}}""") is
                { ErrorCode: "RuntimeConfigAmbiguousOrUnsupported", Observations.Count: 0 } &&
            Project(fixture, Guid.NewGuid()) is { ErrorCode: "RuntimeConfigScopeNotApproved", Observations.Count: 0 } &&
            Project(new string(' ', ApprovedApplicationRuntimeOverrides.MaximumConfigBytes + 1)) is
                { ErrorCode: "RuntimeConfigLimitExceeded", Observations.Count: 0 } &&
            Project("{") is { ErrorCode: "RuntimeConfigMalformed", Observations.Count: 0 },
            "Foreign, duplicated, oversized and malformed declarations fail closed before reporting override fields.");
        var directory = Directory.CreateTempSubdirectory("emi-approved-runtime-overrides-");
        try
        {
            var scan = new ScanReport("0.1.0", "0.1.0", Guid.NewGuid(), "fixture", "custom", now, now, valid.Status,
                [new(Guid.NewGuid(), new("31", ".NET Runtime"), now, now, 0, valid)]);
            ReportWriter.Write(scan, directory);
            var validator = ReportValidator.LoadSnapshot(directory);
            string html = File.ReadAllText(Path.Combine(directory.FullName, "index.html"));
            string json = JsonSerializer.Serialize(validator.Report, ReportWriter.Json);
            check(validator is { Validation.Valid: true, Classification: DataClassification.Restricted } &&
                html.Contains("declaredRollForward", StringComparison.Ordinal) &&
                html.Contains("effective host decision", StringComparison.Ordinal) &&
                new[] { "EMI_PRIVATE_KEY_NAME", "EMI_PRIVATE_PAYLOAD", "EMI_PRIVATE_PATH",
                    scope.ToString("N"), app.ToString("N") }.All(marker => !html.Contains(marker, StringComparison.Ordinal) &&
                        !json.Contains(marker, StringComparison.Ordinal)),
                "Standard reports omit arbitrary keys, payloads, paths and approval identifiers.");
        }
        finally { directory.Delete(recursive: true); }
    }
    private static void CheckApprovedEnvironment(Action<bool, string> check)
    {
        Guid scope = Guid.NewGuid(), foreign = Guid.NewGuid(), machineId = Guid.NewGuid(), userId = Guid.NewGuid();
        var now = new DateTimeOffset(2026, 12, 10, 0, 0, 0, TimeSpan.FromHours(3.5));
        const ApprovedRuntimeEnvironmentScopes machine = ApprovedRuntimeEnvironmentScopes.Machine;
        const ApprovedRuntimeEnvironmentScopes user = ApprovedRuntimeEnvironmentScopes.CurrentUser;
        RuntimePathApproval[] allowed =
        [
            new(machine, machineId, RuntimePathKind.DotNetHost, @"C:\Program Files\dotnet"),
            new(user, userId, RuntimePathKind.DotNetTools, @"C:\SyntheticUser\tools")
        ];
        RuntimeEnvironmentKeyClaim[] fullKeys =
        [
            new(RuntimeEnvironmentKey.DotNetRoot, EnvironmentKeyPresence.Present),
            new(RuntimeEnvironmentKey.DotNetCliHome, EnvironmentKeyPresence.Absent),
            new(RuntimeEnvironmentKey.DotNetRollForward, EnvironmentKeyPresence.Absent)
        ];
        var machineSample = new RuntimeEnvironmentSnapshot(scope, machine, now, RuntimeEnvironmentCoverage.Complete,
            fullKeys, [@"c:\program files\DOTNET", @"C:\UnapprovedFixturePath"]);
        var userSample = new RuntimeEnvironmentSnapshot(scope, user, now, RuntimeEnvironmentCoverage.Complete,
            fullKeys, [@"C:\SyntheticUser\tools"]);
        Collection Project(ApprovedRuntimeEnvironmentScopes approved, RuntimePathApproval[] allow,
            params RuntimeEnvironmentSnapshot[] snapshots) =>
            ApprovedRuntimeEnvironmentReport.Project(scope, approved, allow, snapshots, now);
        Observation Get(Collection report, string entity, string field) => report.Observations.Single(row =>
            row.Entity == "runtime.environment:" + entity && row.Field == field);

        var valid = Project(machine | user, allowed, machineSample, userSample, machineSample with { Approval = foreign });
        check(valid.Status == RunStatus.Success &&
            Get(valid, "Machine", "observedPathEntryCount").Value is 2 &&
            Get(valid, "CurrentUser", "observedPathEntryCount").Value is 1 &&
            Get(valid, "Machine", "DotNetRootPresence").Value is "Present" &&
            Get(valid, "CurrentUser", "DotNetCliHomePresence").Value is "Absent" &&
            Get(valid, "Machine.path:" + machineId.ToString("N"), "approvedPathPresence").Value is "Present" &&
            Get(valid, "CurrentUser.path:" + userId.ToString("N"), "approvedPathKind").Value is "DotNetTools",
            "Machine and current-user scopes preserve exact allowlisted path matches and typed key coverage separately.");
        var machineOnly = Project(machine, [allowed[0]], machineSample, userSample);
        var deniedUser = Project(machine | user, allowed, machineSample,
            userSample with { Coverage = RuntimeEnvironmentCoverage.AccessDenied, Keys = [], PathEntries = [] });
        var unresolved = Project(machine, [allowed[0]], machineSample with { PathEntries = [@"%ProgramFiles%\dotnet"] });
        var empty = Project(machine, [allowed[0]], machineSample with { PathEntries = [] });
        check(machineOnly.Observations.All(row => row.Entity.StartsWith("runtime.environment:Machine", StringComparison.Ordinal)) &&
            Get(deniedUser, "CurrentUser", "observedPathEntryCount").Value is null &&
            Get(deniedUser, "CurrentUser", "environmentCoverage").Value is "AccessDenied" &&
            Get(unresolved, "Machine.path:" + machineId.ToString("N"), "approvedPathPresence").Value is "Unresolved" &&
            Get(empty, "Machine.path:" + machineId.ToString("N"), "approvedPathPresence").Value is "NotInCompleteSample",
            "Omitted scopes, denied PATH, unexpanded descriptors and observed absence do not collapse into one case.");
        var conflicted = Project(machine, [allowed[0]], machineSample with
            { Keys = [.. fullKeys, new(RuntimeEnvironmentKey.DotNetRoot, EnvironmentKeyPresence.Absent)] });
        var capped = Project(machine, [allowed[0]], machineSample with { PathEntries = new string[129] });
        check(Get(conflicted, "Machine", "DotNetRootPresence").Value is "Ambiguous" &&
            Get(capped, "Machine", "environmentCoverage").Value is "LimitExceeded" &&
            Project(machine, [allowed[0] with { LiteralPath = @"\\synthetic\share" }], machineSample) is
                { ErrorCode: "RuntimeEnvironmentScopeOrLimit", Observations.Count: 0 },
            "Ambiguous key observations and unsupported or oversized path payloads fail closed.");
        var directory = Directory.CreateTempSubdirectory("emi-approved-runtime-environment-");
        try
        {
            var scan = new ScanReport("0.1.0", "0.1.0", Guid.NewGuid(), "fixture", "custom", now, now, valid.Status,
                [new(Guid.NewGuid(), new("31", ".NET Runtime"), now, now, 0, valid)]);
            ReportWriter.Write(scan, directory);
            var validator = ReportValidator.LoadSnapshot(directory);
            string html = File.ReadAllText(Path.Combine(directory.FullName, "index.html"));
            string json = JsonSerializer.Serialize(validator.Report, ReportWriter.Json);
            check(validator is { Validation.Valid: true, Classification: DataClassification.Restricted } &&
                html.Contains("approvedPathPresence", StringComparison.Ordinal) &&
                html.Contains("No raw environment values", StringComparison.Ordinal) &&
                new[] { "Program Files", "SyntheticUser", "UnapprovedFixturePath", scope.ToString("N") }
                    .All(marker => !html.Contains(marker, StringComparison.Ordinal) && !json.Contains(marker, StringComparison.Ordinal)),
                "Standard reports show approved path categories and keep all path text and environment values out.");
        }
        finally { directory.Delete(recursive: true); }
    }
    private static void CheckApprovedRuntimeFootprint(Action<bool, string> check)
    {
        Guid scope = Guid.NewGuid(), root = Guid.NewGuid(), sdkId = Guid.NewGuid(), runtimeId = Guid.NewGuid(), toolId = Guid.NewGuid();
        var now = new DateTimeOffset(2026, 12, 10, 0, 0, 0, TimeSpan.FromHours(3.5));
        var directory = Directory.CreateTempSubdirectory("emi-runtime-footprint-");
        try
        {
            // Owned inert files are tested by exact name only; no process execution or directory enumeration.
            string marker = Path.Combine(directory.FullName, "fixture-sdk.marker");
            string descriptor = Path.Combine(directory.FullName, "fixture-sdk.descriptor");
            File.WriteAllText(marker, "synthetic marker");
            File.WriteAllText(descriptor, "synthetic descriptor");
            var approval = new RuntimeFootprintApproval(scope, root, RuntimeFootprintArchitecture.X64);
            RuntimeFootprintClaim[] claims =
            [
                new(sdkId, RuntimeFootprintKind.Sdk, "10.0.100", File.Exists(marker), File.Exists(descriptor)),
                new(runtimeId, RuntimeFootprintKind.NetCoreRuntime, "10.0.1", true, true),
                new(toolId, RuntimeFootprintKind.Tool, "10.0.1", true, true, RuntimeFootprintTool.DotNetFormat)
            ];
            var footprints = new SuppliedRuntimeFootprint(scope, root, RuntimeFootprintArchitecture.X64,
                now, RuntimeFootprintCoverage.Complete, claims);
            var installer = new SuppliedRuntimeInstallerEvidence(scope, root, RuntimeFootprintArchitecture.X64,
                now.AddMinutes(-1), RuntimeFootprintCoverage.Complete, [new(RuntimeFootprintKind.Sdk, "10.0.100")]);
            Collection Project(SuppliedRuntimeFootprint? supplied, SuppliedRuntimeInstallerEvidence? registry) =>
                ApprovedRuntimeFootprintReport.Project(approval, supplied, registry, now);
            Observation Get(Collection report, Guid? id, string field) => report.Observations.Single(row =>
                row.Entity == (id is Guid reference ? "runtime.footprint:" + reference.ToString("N") : "runtime.footprint") &&
                row.Field == field);

            var matched = Project(footprints, installer);
            check(matched.Status == RunStatus.Success &&
                Get(matched, sdkId, "footprintState").Value is "CorroboratedSuppliedFootprint" &&
                Get(matched, sdkId, "registrationState").Value is "MatchingRegistration" &&
                Get(matched, runtimeId, "registrationState").Value is "NoMatchingRegistrationInCompleteScope" &&
                Get(matched, toolId, "knownTool").Value is "DotNetFormat" &&
                Get(matched, toolId, "registrationState").Value is "NotApplicable" &&
                Get(matched, runtimeId, "registrationState").ObservedAtUtc == installer.ObservedAt.ToUniversalTime(),
                "Exact authorized footprint and installer evidence preserve known SDK, runtime and tool distinctions.");
            var partial = Project(footprints, installer with { Coverage = RuntimeFootprintCoverage.Truncated });
            var otherArch = Project(footprints, installer with { Architecture = RuntimeFootprintArchitecture.Arm64 });
            var otherRoot = Project(footprints, installer with { Root = Guid.NewGuid() });
            var stale = Project(footprints, installer with { ObservedAt = now.AddHours(-1) });
            check(Get(partial, sdkId, "registrationState").Value is "MatchingRegistration" &&
                new[] { partial, otherArch, otherRoot, stale }.All(report => report.Status == RunStatus.Partial &&
                    Get(report, runtimeId, "registrationState").Value is "Unresolved") &&
                Get(otherArch, null, "installerCoverage").Value is "ScopeMismatch",
                "Partial, foreign or stale installation evidence cannot classify a runtime as unregistered.");
            File.Delete(descriptor);
            var incomplete = Project(footprints with { Claims = [claims[0] with { DescriptorPresent = File.Exists(descriptor) },
                claims[1], claims[1] with { Version = "10.0.2" }] }, installer);
            var denied = Project(footprints with { Coverage = RuntimeFootprintCoverage.Denied, Claims = [] }, installer);
            check(Get(incomplete, sdkId, "footprintState").Value is "InsufficientMarkers" &&
                Get(incomplete, sdkId, "registrationState").Value is "Unresolved" &&
                Get(incomplete, runtimeId, "footprintState").Value is "Ambiguous" &&
                Get(denied, null, "observedFootprintCount").Value is null,
                "A single layout marker, duplicated contradictory identity or denied sample does not establish installation.");

            var artifacts = directory.CreateSubdirectory("report");
            var scan = new ScanReport("0.1.0", "0.1.0", Guid.NewGuid(), "fixture", "custom", now, now, matched.Status,
                [new(Guid.NewGuid(), new("31", ".NET Runtime"), now, now, 0, matched)]);
            ReportWriter.Write(scan, artifacts);
            var validator = ReportValidator.LoadSnapshot(artifacts);
            string html = File.ReadAllText(Path.Combine(artifacts.FullName, "index.html"));
            string json = JsonSerializer.Serialize(validator.Report, ReportWriter.Json);
            check(validator is { Validation.Valid: true, Classification: DataClassification.Restricted } &&
                html.Contains("NoMatchingRegistrationInCompleteScope", StringComparison.Ordinal) &&
                html.Contains("No directory search", StringComparison.Ordinal) &&
                new[] { scope.ToString("N"), root.ToString("N"), "fixture-sdk.marker", "fixture-sdk.descriptor" }
                    .All(markerText => !html.Contains(markerText, StringComparison.Ordinal) && !json.Contains(markerText, StringComparison.Ordinal)),
                "Standard exports keep scoped statuses without shipping local paths or approval references.");
        }
        finally { directory.Delete(recursive: true); }
    }
}
