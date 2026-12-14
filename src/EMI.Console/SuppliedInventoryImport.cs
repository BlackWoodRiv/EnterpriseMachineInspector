using System.Security.Cryptography;
using System.Text.Json;
using EMI.Abstractions;
using EMI.Application.Analysis;
using EMI.Domain;

internal static class SuppliedInventoryImport
{
    internal const int MaximumBytes = 65536;
    internal const int MaximumMembers = 128;

    // Input contains fixed categories and one supplied timestamp, never host identities or arbitrary metadata.
    internal static async Task<Collection> ReadAsync(string module, Stream input, TimeProvider clock, CancellationToken token,
        LocalContainerEngine? expectedContainerEngine = null)
    {
        if (module is not ("06" or "08" or "09" or "10" or "14" or "29")) throw new ArgumentException("Unsupported module.");
        var buffer = new byte[MaximumBytes + 1];
        try
        {
            int received = 0;
            while (received < buffer.Length)
            {
                int count = await input.ReadAsync(buffer.AsMemory(received), token).ConfigureAwait(false);
                if (count == 0) break;
                received += count;
            }
            if (received > MaximumBytes) throw new FormatException("Input limit exceeded.");
            int start = buffer.AsSpan(0, received).StartsWith(new byte[] { 0xef, 0xbb, 0xbf }) ? 3 : 0;
            using var document = JsonDocument.Parse(buffer.AsMemory(start, received - start),
                new JsonDocumentOptions { MaxDepth = 8 });
            var root = document.RootElement;
            RequireShape(root, module switch
            {
                "06" => ["capturedAt", "proxy", "vpnProfile", "remoteAccessPolicy"],
                "08" => ["capturedAt", "installedPackages", "enabledFeatures", "portableMarkers"],
                "09" => ["capturedAt", "members"],
                "10" => ["capturedAt", "startedAt", "durationTicks", "captureComplete", "droppedEvents", "events"],
                "14" => ["capturedAt", "instances", "databases", "schemas", "objects", "files"],
                _ when root.ValueKind == JsonValueKind.Object && root.TryGetProperty("topology", out _) =>
                    ["capturedAt", "engine", "defaultLogging", "members", "topology"],
                _ => ["capturedAt", "engine", "defaultLogging", "members"]
            });
            var now = clock.GetUtcNow();
            if (!root.GetProperty("capturedAt").TryGetDateTimeOffset(out var captured) ||
                captured > now || captured < now.AddDays(-1))
                throw new FormatException("Invalid supplied capture timestamp.");
            if (module == "06")
                return Label(await ReadNetworkConfigurationAsync(root, captured, now, clock, token).ConfigureAwait(false));
            if (module == "08")
                return Label(await ReadSoftwareAsync(root, captured, now, clock, token).ConfigureAwait(false));
            if (module == "10")
                return Label(await ReadProcessTrafficAsync(root, captured, now, clock, token).ConfigureAwait(false));
            if (module == "14")
                return Label(await ReadDatabaseAsync(root, captured, now, clock, token).ConfigureAwait(false));
            var members = root.GetProperty("members");
            if (members.ValueKind != JsonValueKind.Array || members.GetArrayLength() is < 1 or > MaximumMembers)
                throw new FormatException("Invalid member count.");
            var scope = Guid.NewGuid();
            var snapshot = Guid.NewGuid();
            var ids = Enumerable.Range(0, members.GetArrayLength()).Select(_ => Guid.NewGuid()).ToArray();
            var expires = now.AddMinutes(2);
            ICollector collector = module == "09" ? Services() : Containers();
            var result = await collector.CollectAsync(token).ConfigureAwait(false);
            return Label(result);

            ICollector Services()
            {
                var catalogs = new List<SuppliedServiceOrigin<bool>>();
                var publishers = new List<SuppliedServiceOrigin<SuppliedServicePublisher>>();
                var enumeration = new List<SuppliedServiceEnumeration>();
                int index = 0;
                foreach (var member in members.EnumerateArray())
                {
                    token.ThrowIfCancellationRequested();
                    RequireShape(member, ["catalog", "publisher", "standard", "elevated"]);
                    var id = ids[index++];
                    var catalog = ReadEnum<CatalogCategory>(member, "catalog");
                    var publisher = ReadEnum<PublisherCategory>(member, "publisher");
                    catalogs.Add(new(scope, snapshot, id, captured, catalog switch
                    {
                        CatalogCategory.Listed or CatalogCategory.NotListed => ServiceOriginCoverage.Observed,
                        CatalogCategory.AccessDenied => ServiceOriginCoverage.AccessDenied,
                        CatalogCategory.Unsupported => ServiceOriginCoverage.Unsupported,
                        _ => ServiceOriginCoverage.NotCollected
                    }, catalog is CatalogCategory.Listed or CatalogCategory.NotListed ? catalog == CatalogCategory.Listed : null));
                    publishers.Add(new(scope, snapshot, id, captured, publisher switch
                    {
                        PublisherCategory.Windows or PublisherCategory.Other => ServiceOriginCoverage.Observed,
                        PublisherCategory.AccessDenied => ServiceOriginCoverage.AccessDenied,
                        PublisherCategory.Unsupported => ServiceOriginCoverage.Unsupported,
                        _ => ServiceOriginCoverage.NotCollected
                    }, publisher switch
                    {
                        PublisherCategory.Windows => SuppliedServicePublisher.Windows,
                        PublisherCategory.Other => SuppliedServicePublisher.Other,
                        _ => null
                    }));
                    enumeration.Add(new(scope, snapshot, id, captured, ServiceEnumerationScopes.Standard,
                        ReadEnum<ServiceEnumerationOutcome>(member, "standard")));
                    enumeration.Add(new(scope, snapshot, id, captured, ServiceEnumerationScopes.Elevated,
                        ReadEnum<ServiceEnumerationOutcome>(member, "elevated")));
                }
                var approval = new ApprovedSuppliedServiceScope(scope, snapshot, ids[0], captured, expires)
                {
                    AdditionalOriginServices = Array.AsReadOnly(ids[1..]),
                    EnumerationScopes = ServiceEnumerationScopes.Standard | ServiceEnumerationScopes.Elevated
                };
                var evidence = new SuppliedServiceScanInputs(catalogs.AsReadOnly(), publishers.AsReadOnly())
                { Enumeration = enumeration.AsReadOnly() };
                return new ScopedServiceEvidenceCollector(approval, (_, _) => ValueTask.FromResult(evidence), clock);
            }

            ICollector Containers()
            {
                var engine = ReadEnum<LocalContainerEngine>(root, "engine");
                if (expectedContainerEngine is { } expected && engine != expected)
                    throw new FormatException("Unexpected container engine for this configuration snapshot.");
                var defaultLogging = ReadEnum<ScopedContainerLogging>(root, "defaultLogging");
                var states = new List<SuppliedContainerState>();
                var logging = new List<SuppliedContainerLoggingDeclaration>();
                var resources = new List<SuppliedContainerMetadata>();
                int index = 0;
                foreach (var member in members.EnumerateArray())
                {
                    token.ThrowIfCancellationRequested();
                    bool hasResources = member.ValueKind == JsonValueKind.Object &&
                        member.TryGetProperty("resourceLimits", out _);
                    RequireShape(member, hasResources
                        ? ["state", "coverage", "logging", "declaration", "resourceLimits"]
                        : ["state", "coverage", "logging", "declaration"]);
                    var id = ids[index++];
                    states.Add(new(id, ReadEnum<ScopedContainerState>(member, "state")));
                    var coverage = ReadEnum<ContainerInventoryCoverage>(member, "coverage");
                    var category = ReadEnum<ScopedContainerLogging>(member, "logging");
                    var declaration = ReadEnum<ScopedLoggingDeclarationKind>(member, "declaration");
                    if (coverage == ContainerInventoryCoverage.Observed && category == ScopedContainerLogging.Unknown ||
                        coverage != ContainerInventoryCoverage.Observed &&
                        (category != ScopedContainerLogging.Unknown || declaration != ScopedLoggingDeclarationKind.Unknown))
                        throw new FormatException("Contradictory logging evidence.");
                    logging.Add(new(id, coverage, category == ScopedContainerLogging.Unknown ? null : category)
                    { DeclarationKind = declaration });
                    if (hasResources)
                    {
                        var resourceLimits = member.GetProperty("resourceLimits");
                        if (resourceLimits.ValueKind != JsonValueKind.Null)
                        {
                            RequireShape(resourceLimits, ["cpuMillicores", "memoryBytes"]);
                            var cpu = ReadPositiveLimit(resourceLimits, "cpuMillicores", 1_024_000L);
                            var memory = ReadPositiveLimit(resourceLimits, "memoryBytes", 1L << 50);
                            if (!cpu.HasValue && !memory.HasValue)
                                throw new FormatException("At least one resource limit must be supplied.");
                            resources.Add(new(id, (int?)cpu, memory,
                                coverage == ContainerInventoryCoverage.Observed ? category : ScopedContainerLogging.Unknown));
                        }
                    }
                }
                SuppliedContainerCapture<T> Capture<T>(T evidence) => new(scope, snapshot, engine, captured, evidence);
                bool hasTopology = root.TryGetProperty("topology", out var topology);
                if (hasTopology) RequireShape(topology, ["mounts", "bindings"]);
                var approval = new ApprovedContainerInventoryScope(scope, snapshot, engine, captured, expires)
                {
                    ApprovedLoggingMembers = Array.AsReadOnly(ids),
                    ApproveAggregateTopology = hasTopology
                };
                var evidence = new SuppliedContainerInputs(
                    Containers: Capture(new SuppliedContainerInventory(ContainerInventoryCoverage.Observed, states.AsReadOnly())),
                    Metadata: resources.Count == 0 ? null : Capture(new SuppliedContainerMetadataInventory(
                        ContainerInventoryCoverage.Observed, resources.AsReadOnly())),
                    EngineDefaultLogging: defaultLogging == ScopedContainerLogging.Unknown ? null : Capture(defaultLogging),
                    MemberLogging: Capture(new SuppliedContainerLoggingInventory(ContainerInventoryCoverage.Observed, logging.AsReadOnly())))
                {
                    MountCounts = hasTopology ? ReadTopology(topology.GetProperty("mounts"), "readOnly", "writable", "unknown") : null,
                    BindingCounts = hasTopology ? ReadTopology(topology.GetProperty("bindings"), "tcp", "udp", "other") : null
                };
                return new ScopedContainerInventoryCollector(approval, (_, _) => ValueTask.FromResult(evidence), clock);

                static long? ReadPositiveLimit(JsonElement limits, string name, long maximum)
                {
                    var value = limits.GetProperty(name);
                    if (value.ValueKind == JsonValueKind.Null) return null;
                    if (value.ValueKind != JsonValueKind.Number || !value.TryGetInt64(out long units) ||
                        units < 1 || units > maximum)
                        throw new FormatException("Invalid supplied resource limit.");
                    return units;
                }

                SuppliedContainerCapture<SuppliedContainerTopologyCounts>? ReadTopology(JsonElement source,
                    string first, string second, string other)
                {
                    if (source.ValueKind == JsonValueKind.Null) return null;
                    RequireShape(source, ["coverage", first, second, other]);
                    var coverage = ReadEnum<ContainerInventoryCoverage>(source, "coverage");
                    return Capture(new SuppliedContainerTopologyCounts(coverage, ReadCount(first), ReadCount(second), ReadCount(other)));

                    int? ReadCount(string field)
                    {
                        var value = source.GetProperty(field);
                        if (coverage == ContainerInventoryCoverage.Observed &&
                            value.ValueKind == JsonValueKind.Number && value.TryGetInt32(out int count) && count >= 0)
                            return count;
                        if (coverage != ContainerInventoryCoverage.Observed && value.ValueKind == JsonValueKind.Null)
                            return null;
                        throw new FormatException("Invalid topology count for supplied coverage.");
                    }
                }
            }
        }
        finally { CryptographicOperations.ZeroMemory(buffer); }
    }

    private static Task<Collection> ReadProcessTrafficAsync(JsonElement root, DateTimeOffset captured,
        DateTimeOffset now, TimeProvider clock, CancellationToken token)
    {
        if (!root.GetProperty("startedAt").TryGetDateTimeOffset(out var start) || start >= captured)
            throw new FormatException("Invalid supplied traffic window.");
        var length = root.GetProperty("durationTicks");
        long wallTicks = (captured - start).Ticks;
        if (length.ValueKind != JsonValueKind.Number || !length.TryGetInt64(out long ticks) || ticks <= 0 ||
            ticks > ProcessSamplingWindow.MaximumWindowTicks || wallTicks > ProcessSamplingWindow.MaximumWindowTicks ||
            Math.Abs(wallTicks - ticks) > TimeSpan.TicksPerSecond)
            throw new FormatException("Invalid supplied traffic duration.");
        var complete = root.GetProperty("captureComplete");
        if (complete.ValueKind is not (JsonValueKind.True or JsonValueKind.False))
            throw new FormatException("Expected explicit traffic capture coverage.");
        var dropped = root.GetProperty("droppedEvents");
        int? droppedEvents = dropped.ValueKind switch
        {
            JsonValueKind.Null => null,
            JsonValueKind.Number when dropped.TryGetInt32(out int n) && n >= 0 => n,
            _ => throw new FormatException("Invalid dropped event count.")
        };

        var supplied = root.GetProperty("events");
        if (supplied.ValueKind != JsonValueKind.Array || supplied.GetArrayLength() > ProcessTrafficWindow.MaximumEvents)
            throw new FormatException("Invalid supplied traffic event count.");
        var scope = Guid.NewGuid();
        var snapshot = Guid.NewGuid();
        var timebase = Guid.NewGuid();
        var process = Guid.NewGuid();
        var events = new List<NormalizedProcessTraffic>();
        foreach (var item in supplied.EnumerateArray())
        {
            token.ThrowIfCancellationRequested();
            bool hasProtocol = item.ValueKind == JsonValueKind.Object && item.TryGetProperty("protocol", out _);
            RequireShape(item, hasProtocol
                ? ["association", "offsetTicks", "direction", "bytes", "protocol"]
                : ["association", "offsetTicks", "direction", "bytes"]);
            var protocol = hasProtocol ? ReadEnum<ProcessTrafficProtocol>(item, "protocol") : ProcessTrafficProtocol.Unknown;
            Guid? instance = ReadEnum<ProcessAssociation>(item, "association") == ProcessAssociation.SelectedInstance
                ? process : null;
            var offset = item.GetProperty("offsetTicks");
            var bytes = item.GetProperty("bytes");
            if (offset.ValueKind != JsonValueKind.Number || !offset.TryGetInt64(out long at) || at < 0 || at >= ticks ||
                bytes.ValueKind != JsonValueKind.Number || !bytes.TryGetUInt32(out uint amount))
                throw new FormatException("Invalid supplied traffic event.");
            events.Add(new(instance, at, ReadEnum<ProcessTrafficDirection>(item, "direction"), amount, protocol));
        }
        var approval = new ApprovedProcessTrafficScope(scope, snapshot, timebase, process, start, now.AddMinutes(2));
        var window = new SuppliedProcessTrafficWindow(scope, snapshot, timebase, start, captured, 0, ticks,
            complete.GetBoolean(), droppedEvents, events.AsReadOnly());
        return new ScopedProcessTrafficCollector(approval,
            (_, _) => ValueTask.FromResult<SuppliedProcessTrafficWindow?>(window), clock).CollectAsync(token);
    }

    private enum ProcessAssociation { SelectedInstance, Unattributed }

    private static Collection Label(Collection result) =>
        new(result.Status, "Inert caller-supplied snapshot; timestamps and categories are not independently verified. " +
            result.Coverage, result.Observations, result.ErrorCode);

    private static Task<Collection> ReadNetworkConfigurationAsync(JsonElement root, DateTimeOffset captured,
        DateTimeOffset now, TimeProvider clock, CancellationToken token)
    {
        var scope = Guid.NewGuid();
        var snapshot = Guid.NewGuid();
        var sources = ApprovedNetworkConfigurationSource.None;
        var evidence = new SuppliedNetworkConfigurationInputs(
            ReadClaim("proxy", ApprovedNetworkConfigurationSource.Proxy),
            ReadClaim("vpnProfile", ApprovedNetworkConfigurationSource.VpnProfile),
            ReadClaim("remoteAccessPolicy", ApprovedNetworkConfigurationSource.RemoteAccessPolicy));
        if (sources == ApprovedNetworkConfigurationSource.None)
            throw new FormatException("At least one snapshot channel is required.");
        var approval = new ApprovedNetworkConfigurationScope(scope, snapshot, captured, now.AddMinutes(2), sources);
        return new ScopedNetworkConfigurationCollector(approval, (_, _) => ValueTask.FromResult(evidence), clock)
            .CollectAsync(token);

        SuppliedNetworkConfigurationClaim? ReadClaim(string field, ApprovedNetworkConfigurationSource source)
        {
            token.ThrowIfCancellationRequested();
            var entry = root.GetProperty(field);
            if (entry.ValueKind == JsonValueKind.Null) return null;
            RequireShape(entry, ["coverage", "declaration"]);
            var coverage = ReadEnum<NetworkConfigurationCoverage>(entry, "coverage");
            var value = entry.GetProperty("declaration");
            SuppliedNetworkDeclaration? declaration = coverage == NetworkConfigurationCoverage.Observed
                ? ReadEnum<SuppliedNetworkDeclaration>(entry, "declaration")
                : value.ValueKind == JsonValueKind.Null ? null
                : throw new FormatException("A declaration requires observed coverage.");
            sources |= source;
            return new(scope, snapshot, source, captured, coverage, declaration);
        }
    }

    private static Task<Collection> ReadSoftwareAsync(JsonElement root, DateTimeOffset captured,
        DateTimeOffset now, TimeProvider clock, CancellationToken token)
    {
        const int maxCount = 8192;
        var scope = Guid.NewGuid();
        var snapshot = Guid.NewGuid();
        var packages = ReadCount("installedPackages");
        var features = ReadCount("enabledFeatures");
        var sample = root.GetProperty("portableMarkers");
        SuppliedPortableMarkerBatch? portable = null;
        if (sample.ValueKind != JsonValueKind.Null)
        {
            if (sample.ValueKind != JsonValueKind.Array || sample.GetArrayLength() is < 1 or > MaximumMembers)
                throw new FormatException("Invalid portable marker sample size.");
            var markers = new List<SuppliedPortableMarker>();
            foreach (var item in sample.EnumerateArray())
            {
                token.ThrowIfCancellationRequested();
                RequireShape(item, ["state"]);
                markers.Add(new(Guid.NewGuid(), ReadEnum<PortableMarkerState>(item, "state")));
            }
            portable = new(scope, snapshot, captured, markers.AsReadOnly());
        }
        var approval = new ApprovedSoftwareInventoryScope(scope, snapshot, captured, now.AddMinutes(2),
            ApprovedSoftwareInventorySources.InstalledPackages | ApprovedSoftwareInventorySources.EnabledFeatures |
            ApprovedSoftwareInventorySources.PortableMarkers);
        var evidence = new SuppliedSoftwareInventoryInputs(EnabledFeatures: features, InstalledPackages: packages,
            PortableMarkerBatch: portable);
        return new ScopedSoftwareInventoryCollector(approval, (_, _) => ValueTask.FromResult(evidence), clock)
            .CollectAsync(token);

        SuppliedInventoryCount? ReadCount(string field)
        {
            var entry = root.GetProperty(field);
            if (entry.ValueKind == JsonValueKind.Null) return null;
            RequireShape(entry, ["coverage", "count"]);
            var coverage = ReadEnum<SuppliedInventoryCountCoverage>(entry, "coverage");
            var count = entry.GetProperty("count");
            if (coverage == SuppliedInventoryCountCoverage.Observed)
            {
                if (count.ValueKind != JsonValueKind.Number || !count.TryGetInt32(out int value) ||
                    value < 0 || value > maxCount)
                    throw new FormatException("Invalid observed inventory count.");
                return new(scope, snapshot, captured, coverage, value);
            }
            if (count.ValueKind != JsonValueKind.Null)
                throw new FormatException("A count requires observed coverage.");
            return new(scope, snapshot, captured, coverage);
        }
    }

    private static Task<Collection> ReadDatabaseAsync(JsonElement root, DateTimeOffset captured,
        DateTimeOffset now, TimeProvider clock, CancellationToken token)
    {
        const int maxRows = 256;
        var scope = Guid.NewGuid();
        var snapshot = Guid.NewGuid();
        var channels = ScopedDatabaseChannels.None;
        var instances = Count("instances", ScopedDatabaseChannels.ObservedInstances);
        var databases = Count("databases", ScopedDatabaseChannels.DatabaseCatalog);
        var schemas = Count("schemas", ScopedDatabaseChannels.SchemaCatalog);
        var objects = Count("objects", ScopedDatabaseChannels.ObjectCatalog);

        ScopedDatabaseSource<ScopedDatabaseFileMetadata>? files = null;
        var fileSource = root.GetProperty("files");
        if (fileSource.ValueKind != JsonValueKind.Null)
        {
            RequireShape(fileSource, ["status", "roles"]);
            var status = SourceStatus(fileSource);
            var roles = fileSource.GetProperty("roles");
            List<ScopedDatabaseFileMetadata>? rows = null;
            if (status == ScopedDatabaseReadStatus.Supplied)
            {
                if (roles.ValueKind != JsonValueKind.Array || roles.GetArrayLength() > maxRows)
                    throw new FormatException("Invalid supplied file role count.");
                rows = [];
                foreach (var role in roles.EnumerateArray())
                {
                    token.ThrowIfCancellationRequested();
                    RequireShape(role, ["role"]);
                    var kind = ReadEnum<ScopedDatabaseFileRole>(role, "role");
                    if (kind == ScopedDatabaseFileRole.Unspecified)
                        throw new FormatException("A supplied file requires a normalized role.");
                    rows.Add(new(Guid.NewGuid(), kind));
                }
            }
            else if (roles.ValueKind != JsonValueKind.Null)
                throw new FormatException("File roles require supplied coverage.");
            channels |= ScopedDatabaseChannels.FileMetadata;
            files = new(scope, snapshot, captured, ScopedDatabaseChannels.FileMetadata, status, rows?.AsReadOnly());
        }
        if (channels == ScopedDatabaseChannels.None)
            throw new FormatException("At least one snapshot channel is required.");
        var approval = new ApprovedScopedDatabaseInventory(scope, snapshot, captured, now.AddMinutes(2), channels);
        var evidence = new ScopedDatabaseInputs(ObservedInstances: instances, Databases: databases,
            Schemas: schemas, Objects: objects, FileMetadata: files);
        return new ScopedDatabaseInventoryCollector(approval, (_, _) => ValueTask.FromResult(evidence), clock)
            .CollectAsync(token);

        ScopedDatabaseSource<Guid>? Count(string field, ScopedDatabaseChannels channel)
        {
            token.ThrowIfCancellationRequested();
            var entry = root.GetProperty(field);
            if (entry.ValueKind == JsonValueKind.Null) return null;
            RequireShape(entry, ["status", "count"]);
            var status = SourceStatus(entry);
            var count = entry.GetProperty("count");
            Guid[]? rows = null;
            if (status == ScopedDatabaseReadStatus.Supplied)
            {
                if (count.ValueKind != JsonValueKind.Number || !count.TryGetInt32(out int value) ||
                    value < 0 || value > maxRows)
                    throw new FormatException("Invalid supplied aggregate count.");
                rows = Enumerable.Range(0, value).Select(_ => Guid.NewGuid()).ToArray();
            }
            else if (count.ValueKind != JsonValueKind.Null)
                throw new FormatException("A count requires supplied coverage.");
            channels |= channel;
            return new(scope, snapshot, captured, channel, status, rows);
        }

        static ScopedDatabaseReadStatus SourceStatus(JsonElement entry)
        {
            var status = ReadEnum<ScopedDatabaseReadStatus>(entry, "status");
            return status != ScopedDatabaseReadStatus.Unspecified ? status :
                throw new FormatException("A snapshot channel requires explicit coverage.");
        }
    }

    private static void RequireShape(JsonElement element, string[] fields)
    {
        if (element.ValueKind != JsonValueKind.Object) throw new FormatException("Expected an object.");
        var remaining = new HashSet<string>(fields, StringComparer.Ordinal);
        foreach (var property in element.EnumerateObject())
            if (!remaining.Remove(property.Name)) throw new FormatException("Unknown or duplicate property.");
        if (remaining.Count != 0) throw new FormatException("Required property missing.");
    }

    private static T ReadEnum<T>(JsonElement element, string field) where T : struct, Enum
    {
        var property = element.GetProperty(field);
        if (property.ValueKind != JsonValueKind.String ||
            !Enum.TryParse<T>(property.GetString(), false, out var value) ||
            !Enum.IsDefined(value) || value.ToString() != property.GetString())
            throw new FormatException("Invalid categorical value.");
        return value;
    }

    private enum CatalogCategory { Listed, NotListed, AccessDenied, Unsupported, NotCollected }
    private enum PublisherCategory { Windows, Other, AccessDenied, Unsupported, NotCollected }
}
