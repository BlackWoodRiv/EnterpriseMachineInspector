using System.Text.Json;
using System.Text.Json.Serialization;
using EMI.Application.Analysis;
using EMI.Infrastructure.Windows.Collectors;
using EMI.Domain;

internal static class LocalContainerEngineEvidenceTests
{
    internal static void Run(Action<bool, string> check)
    {
        CheckNativeDockerAsync(check).GetAwaiter().GetResult();
        CheckScopedLoggingDeclarationsAsync(check).GetAwaiter().GetResult();
        CheckDeclaredConfigurationProjection(check);
        var id = Guid.Parse("247a0feb-42f3-4848-bccf-92397390d34b");
        var otherId = Guid.Parse("956e3194-b535-4029-a724-d5d37b049f6c");
        const LocalContainerEngine podman = LocalContainerEngine.Podman;
        var scope = new LocalContainerEvidenceScope(id, podman);
        var version = new EngineVersionEvidence(id, podman, EngineVersionCoverage.Observed, new Version(5, 2, 1));
        var denied = new EngineDaemonEvidence(id, podman, EngineDaemonAccess.AccessDenied);

        check(LocalContainerEngineEvidence.Summarize(scope, version, denied) is
            { VersionCoverage: EngineVersionCoverage.Observed, DaemonAccess: EngineDaemonAccess.AccessDenied } known &&
            known.ObservedVersion == new Version(5, 2, 1),
            "An observed engine version does not imply access to its local daemon");
        check(LocalContainerEngineEvidence.Summarize(scope) is { ObservedVersion: null,
                VersionCoverage: EngineVersionCoverage.NotCollected, DaemonAccess: EngineDaemonAccess.NotAttempted } &&
            LocalContainerEngineEvidence.Summarize(scope,
                daemon: denied with { Access = EngineDaemonAccess.ObservedAccessible }) is
                { ObservedVersion: null, DaemonAccess: EngineDaemonAccess.ObservedAccessible },
            "Missing metadata is not an implicit version or denial; independent daemon evidence remains visible");
        // A negative-result fixture supplies only typed inputs. It has no daemon or environment adapter.
        var unsupportedProvider = LocalContainerEngineEvidence.Summarize(scope,
            new(id, podman, EngineVersionCoverage.AccessDenied),
            new(id, podman, EngineDaemonAccess.Unsupported));
        var deniedProvider = LocalContainerEngineEvidence.Summarize(scope,
            new(id, podman, EngineVersionCoverage.Unavailable),
            new(id, podman, EngineDaemonAccess.AccessDenied));
        check(unsupportedProvider is { VersionCoverage: EngineVersionCoverage.AccessDenied,
                ObservedVersion: null, DaemonAccess: EngineDaemonAccess.Unsupported } &&
            deniedProvider is { VersionCoverage: EngineVersionCoverage.Unavailable,
                ObservedVersion: null, DaemonAccess: EngineDaemonAccess.AccessDenied },
            "Negative observations for version and daemon are distinct and never imply permission or a discovered engine");

        var json = new JsonSerializerOptions(JsonSerializerDefaults.Web)
        {
            Converters = { new JsonStringEnumConverter() }
        };
        var shape = JsonSerializer.SerializeToElement(unsupportedProvider, json);
        check(shape.EnumerateObject().Select(item => item.Name).ToHashSet(StringComparer.Ordinal).SetEquals(
                ["engine", "versionCoverage", "observedVersion", "daemonAccess"]) &&
            shape.GetProperty("observedVersion").ValueKind == JsonValueKind.Null &&
            shape.GetProperty("daemonAccess").GetString() == "Unsupported" &&
            !shape.GetRawText().Contains(id.ToString(), StringComparison.OrdinalIgnoreCase),
            "Only the bounded negative-result contract can leave the fixture; no scope ID, environment or endpoint is emitted");

        check(Rejected(() => LocalContainerEngineEvidence.Summarize(scope, version with { AuthorizationScopeId = otherId })) &&
            Rejected(() => LocalContainerEngineEvidence.Summarize(scope, daemon: denied with { Engine = LocalContainerEngine.Docker })) &&
            Rejected(() => LocalContainerEngineEvidence.Summarize(scope, version with { Coverage = EngineVersionCoverage.AccessDenied })) &&
            Rejected(() => LocalContainerEngineEvidence.Summarize(scope with { AuthorizationScopeId = Guid.Empty })),
            "Different scopes, engines and contradictory evidence are rejected instead of merged");
    }

    private static void CheckDeclaredConfigurationProjection(Action<bool, string> check)
    {
        var at = DateTimeOffset.UnixEpoch;
        var observed = new Collection(RunStatus.Partial, "Observed", [
            new("container.engine", "defaultLoggingDriver", "JsonFile", "Local API", at)
        ]);
        var declaration = new Collection(RunStatus.Partial, "Supplied", [
            new("container.approved", "cpuLimitEvidenceCount", 3, "Fixture", at),
            new("container.approved", "loggingMemberDeclaredOverrideCount", 1, "Fixture", at),
            new("container.approved", "loggingDeclarationCoverage", "CompleteSourceSample", "Fixture", at),
            new("container.approved", "approvedDefaultLoggingCategory", "PRIVATE_CANARY", "Fixture", at),
            new("container.approved", "inventoryMatchedMetadataCount", 3, "Fixture", at),
            new("container.reportMember.1", "containerState", "Running", "Fixture", at)
        ]);
        var combined = ContainerDeclaredConfigurationReport.Combine(observed, declaration, at);
        check(combined.Observations.Any(o => o is { Entity: "container.engine", Field: "defaultLoggingDriver", Value: "JsonFile" }) &&
            combined.Observations.Any(o => o is { Entity: "container.suppliedConfiguration", Field: "cpuLimitEvidenceCount", Value: 3 }) &&
            combined.Observations.Any(o => o is { Entity: "container.suppliedConfiguration", Field: "loggingMemberDeclaredOverrideCount", Value: 1 }) &&
            combined.Observations.Any(o => o is { Entity: "container.suppliedConfiguration", Field: "loggingDeclarationCoverage", Value: "CompleteSourceSample" }) &&
            combined.Observations.Any(o => o is { Field: "runtimeAssociation", Value: "NotAttempted" }) &&
            combined.Observations.All(o => o.Value is not "PRIVATE_CANARY" &&
                o.Field is not ("inventoryMatchedMetadataCount" or "containerState")),
            "Only safe independent declaration fields are combined; no live member identity match is inferred");
    }

    private static async Task CheckNativeDockerAsync(Action<bool, string> check)
    {
        string id = new('a', 64), image = "sha256:" + new string('b', 64);
        var now = new DateTimeOffset(2026, 12, 12, 0, 0, 0, TimeSpan.Zero);
        var clock = new DockerFixtureClock(now);
        var calls = new List<string>();
        Task<ApprovedDockerInventoryCollector.Reply> Read(string path, CancellationToken token)
        {
            token.ThrowIfCancellationRequested();
            calls.Add(path);
            object? payload = path switch
            {
                "/version" => new { Version = "27.5.1" },
                "/containers/json?all=1" => new[] { new { Id = id, State = "running", ImageID = image,
                    Ports = new[] { new { PrivatePort = 8080, PublicPort = 8081, Type = "tcp", IP = "EMI_PRIVATE_IP" } },
                    Mounts = new[] { new { Type = "bind", RW = false, Source = "EMI_PRIVATE_PATH" } } } },
                "/images/json?all=1" => new[] { new { Id = image, Size = 123L } },
                "/info" => new { LoggingDriver = "json-file" },
                _ => new { memory_stats = new { usage = 12L, limit = 100L }, cpu_stats = new { cpu_usage = new { total_usage = 3L } } }
            };
            return Task.FromResult(new ApprovedDockerInventoryCollector.Reply("Observed", JsonSerializer.SerializeToElement(payload)));
        }
        var collector = new ApprovedDockerInventoryCollector(now, clock, Read, () => true);
        var result = await collector.CollectAsync(default);
        check(result.Observations.Any(r => r is { Field: "engineVersion", Value: "27.5.1" }) &&
            result.Observations.Any(r => r.Field == "containerId" && Equals(r.Value, id)) &&
            result.Observations.Any(r => r.Field == "imageId" && Equals(r.Value, image)),
            "Authorized engine, container and image identity metadata is projected");
        check(result.Observations.Any(r => r is { Field: "publishedPort", Value: 8081L }) &&
            result.Observations.Any(r => r is { Field: "mountType", Value: "bind" }) &&
            result.Observations.Any(r => r is { Field: "memoryUsageBytes", Value: 12L }) &&
            result.Observations.Any(r => r is { Field: "defaultLoggingDriver", Value: "JsonFile" }),
            "Bounded port, mount, usage and engine-default logging metadata is independent");
        check(result.Observations.All(r => r.Classification == DataClassification.Restricted &&
              r.Value is not ("EMI_PRIVATE_IP" or "EMI_PRIVATE_PATH")) &&
            calls.All(ApprovedDockerInventoryCollector.AllowedRequest) &&
            !ApprovedDockerInventoryCollector.AllowedRequest("/containers/" + id + "/json") &&
            !ApprovedDockerInventoryCollector.AllowedRequest("/containers/" + id + "/logs"),
            "No endpoint address, mount path, inspect or logs are used");
        var denied = await new ApprovedDockerInventoryCollector(now, clock,
            (path, token) => path == "/version" ? Task.FromResult(new ApprovedDockerInventoryCollector.Reply("NotAccessible"))
                : Read(path, token), () => true).CollectAsync(default);
        check(denied.Observations.Any(r => r is { Field: "daemonAccessCoverage", Value: "NotAccessible" }) &&
            denied.Observations.Any(r => r.Field == "imageId"), "Denied version does not erase independent inventory");
        var oversized = await new ApprovedDockerInventoryCollector(now, clock,
            (path, token) => path == "/containers/json?all=1"
                ? Task.FromResult(new ApprovedDockerInventoryCollector.Reply("Observed",
                    JsonSerializer.SerializeToElement(Enumerable.Repeat(new { Id = id }, 257))))
                : Read(path, token), () => true).CollectAsync(default);
        check(oversized.Observations.Any(r => r is { Entity: "container.inventory", Field: "sourceCoverage", Value: "LimitExceeded" }) &&
            oversized.Observations.All(r => r.Field != "containerId"), "Oversized inventory fails closed");
        var incomplete = await new ApprovedDockerInventoryCollector(now, clock,
            (path, token) => path.EndsWith("/stats?stream=false&one-shot=true", StringComparison.Ordinal)
                ? Task.FromResult(new ApprovedDockerInventoryCollector.Reply("Observed",
                    JsonSerializer.SerializeToElement(new { memory_stats = new { usage = -1L, limit = 0L },
                        cpu_stats = new { cpu_usage = new { total_usage = 3L } } })))
                : Read(path, token), () => true).CollectAsync(default);
        check(incomplete.Observations.Any(r => r is { Field: "resourceUsageCoverage", Value: "Partial" }) &&
            incomplete.Observations.Any(r => r is { Field: "resourceSamplingCoverage", Value: "Partial" }) &&
            incomplete.Observations.Any(r => r is { Field: "resourceSamplingCompleteCount", Value: 0 }) &&
            incomplete.Observations.Any(r => r is { Field: "reportedCpuUsageCounter", Value: 3L }),
            "Invalid memory counters do not certify a complete sample or erase valid CPU evidence");
        var windows = await new ApprovedDockerInventoryCollector(now, clock,
            (path, token) => path.EndsWith("/stats?stream=false&one-shot=true", StringComparison.Ordinal)
                ? Task.FromResult(new ApprovedDockerInventoryCollector.Reply("Observed",
                    JsonSerializer.SerializeToElement(new { memory_stats = new { privateworkingset = 0L,
                        commitbytes = 11L, commitpeakbytes = 21L },
                        cpu_stats = new { cpu_usage = new { total_usage = 3L } } })))
                : Read(path, token), () => true).CollectAsync(default);
        check(windows.Observations.Any(r => r is { Field: "privateWorkingSetBytes", Value: 0L }) &&
            windows.Observations.Any(r => r is { Field: "committedMemoryBytes", Value: 11L }) &&
            windows.Observations.Any(r => r is { Field: "peakCommittedMemoryBytes", Value: 21L }) &&
            windows.Observations.Any(r => r is { Field: "reportedMemoryLimitBytes", Value: null }) &&
            windows.Observations.Any(r => r is { Field: "resourceSamplingCompleteCount", Value: 1 }),
            "Windows memory counters retain measured zero and do not invent a limit");
        var conflicting = await new ApprovedDockerInventoryCollector(now, clock,
            (path, token) => path.EndsWith("/stats?stream=false&one-shot=true", StringComparison.Ordinal)
                ? Task.FromResult(new ApprovedDockerInventoryCollector.Reply("Observed",
                    JsonSerializer.SerializeToElement(new { memory_stats = new { usage = 1L, limit = 2L,
                        privateworkingset = 0L, commitbytes = 11L, commitpeakbytes = 21L },
                        cpu_stats = new { cpu_usage = new { total_usage = 3L } } })))
                : Read(path, token), () => true).CollectAsync(default);
        check(conflicting.Observations.Any(r => r is { Field: "reportedMemoryCounterShape", Value: "ConflictingCounterShapes" }) &&
            conflicting.Observations.Any(r => r is { Field: "memoryUsageBytes", Value: null }) &&
            conflicting.Observations.Any(r => r is { Field: "committedMemoryBytes", Value: null }) &&
            conflicting.Observations.Any(r => r is { Field: "reportedCpuUsageCounter", Value: 3L }),
            "Mixed memory counter shapes are not merged and do not hide CPU evidence");
        var inaccessible = await new ApprovedDockerInventoryCollector(now, clock,
            (path, token) => path.EndsWith("/stats?stream=false&one-shot=true", StringComparison.Ordinal)
                ? Task.FromResult(new ApprovedDockerInventoryCollector.Reply("NotAccessible"))
                : Read(path, token), () => true).CollectAsync(default);
        check(inaccessible.Observations.Any(r => r is { Field: "resourceSamplingAttemptedCount", Value: 1 }) &&
            inaccessible.Observations.Any(r => r is { Field: "resourceSamplingCompleteCount", Value: 0 }) &&
            inaccessible.Observations.Any(r => r is { Field: "resourceSamplingCoverage", Value: "Partial" }),
            "A denied attempt is not a successful resource sample");
        int before = calls.Count;
        clock.Utc = now.AddMinutes(2);
        check((await collector.CollectAsync(default)).Status == RunStatus.Skipped && calls.Count == before,
            "Expired approval invokes no local daemon request");
    }


    private static async Task CheckScopedLoggingDeclarationsAsync(Action<bool, string> check)
    {
        var now = new DateTimeOffset(2026, 12, 12, 0, 0, 0, TimeSpan.Zero);
        var clock = new DockerFixtureClock(now);
        Guid first = Guid.NewGuid(), second = Guid.NewGuid();
        var scope = new ApprovedContainerInventoryScope(Guid.NewGuid(), Guid.NewGuid(),
            LocalContainerEngine.Docker, now.AddMinutes(-1), now.AddMinutes(1))
        { ApprovedLoggingMembers = [first, second] };
        SuppliedContainerCapture<T> Capture<T>(T evidence) => new(scope.Scope, scope.Snapshot, scope.Engine, now, evidence);
        var inventory = Capture(new SuppliedContainerInventory(ContainerInventoryCoverage.Observed,
            [new(first, ScopedContainerState.Running), new(second, ScopedContainerState.Running)]));
        var overrideClaim = new SuppliedContainerLoggingDeclaration(first, ContainerInventoryCoverage.Observed, ScopedContainerLogging.File)
        { DeclarationKind = ScopedLoggingDeclarationKind.ExplicitOverride };
        var inheritedClaim = new SuppliedContainerLoggingDeclaration(second, ContainerInventoryCoverage.Observed, ScopedContainerLogging.File)
        { DeclarationKind = ScopedLoggingDeclarationKind.InheritedDefault };
        var input = new SuppliedContainerInputs(Containers: inventory,
            EngineDefaultLogging: Capture(ScopedContainerLogging.File),
            MemberLogging: Capture(new SuppliedContainerLoggingInventory(ContainerInventoryCoverage.Observed,
                [overrideClaim, inheritedClaim])));
        var collector = new ScopedContainerInventoryCollector(scope, (_, _) => ValueTask.FromResult(input), clock);
        var result = await collector.CollectAsync(default);
        check(result.Observations.Any(r => r is { Field: "loggingMemberDeclaredOverrideCount", Value: 1 }) &&
            result.Observations.Any(r => r is { Field: "loggingMemberCorroboratedInheritanceCount", Value: 1 }) &&
            result.Observations.Any(r => r is { Field: "loggingDeclarationCoverage", Value: "CompleteSourceSample" }),
            "An explicitly declared override may equal the engine default without implying inheritance.");
        input = input with { MemberLogging = Capture(new SuppliedContainerLoggingInventory(ContainerInventoryCoverage.Observed,
            [overrideClaim, inheritedClaim with { Category = ScopedContainerLogging.Disabled }])) };
        result = await collector.CollectAsync(default);
        check(result.Observations.Any(r => r is { Field: "loggingMemberContradictoryDeclarationCount", Value: 1 }) &&
            result.Observations.Any(r => r is { Field: "loggingDeclarationCoverage", Value: "PartialEvidence" }),
            "An inherited category conflicting with the observed default cannot certify coverage.");
        input = input with { EngineDefaultLogging = null };
        result = await collector.CollectAsync(default);
        check(result.Observations.Any(r => r is { Field: "loggingMemberUnresolvedDeclarationCount", Value: 1 }) &&
            result.Observations.Any(r => r is { Field: "loggingMemberDeclaredOverrideCount", Value: 1 }),
            "Missing default metadata preserves separately declared overrides.");
        var oldDefault = Capture(ScopedContainerLogging.File) with { CapturedAt = now.AddMinutes(-11) };
        input = input with { EngineDefaultLogging = oldDefault,
            MemberLogging = Capture(new SuppliedContainerLoggingInventory(ContainerInventoryCoverage.Observed,
                [overrideClaim, inheritedClaim])) };
        var wider = new ScopedContainerInventoryCollector(scope with { StartsAt = now.AddMinutes(-20) },
            (_, _) => ValueTask.FromResult(input), clock);
        result = await wider.CollectAsync(default);
        check(result.Observations.Any(r => r is { Field: "loggingMemberOutsideDefaultWindowCount", Value: 2 }) &&
            result.Observations.Any(r => r is { Field: "loggingMemberCorroboratedInheritanceCount", Value: 0 }) &&
            result.Observations.All(r => r.Field != "loggingMemberSameDefaultCategoryCount"),
            "Old default captures cannot corroborate current member categories.");
        input = input with { EngineDefaultLogging = Capture(ScopedContainerLogging.File),
            Containers = inventory with { CapturedAt = now.AddMinutes(-11) } };
        result = await wider.CollectAsync(default);
        check(result.Observations.Any(r => r is { Field: "loggingMemberOutsideInventoryWindowCount", Value: 2 }) &&
            result.Observations.Any(r => r is { Field: "perContainerLoggingCoverage", Value: "PartialEvidence" }),
            "Old inventory cannot establish contemporaneous member coverage.");
    }

    private sealed class DockerFixtureClock(DateTimeOffset utc) : TimeProvider
    {
        public DateTimeOffset Utc { get; set; } = utc;
        public override DateTimeOffset GetUtcNow() => Utc;
    }

    private static bool Rejected(Action operation)
    {
        try { operation(); }
        catch (ArgumentException) { return true; }
        return false;
    }
}
