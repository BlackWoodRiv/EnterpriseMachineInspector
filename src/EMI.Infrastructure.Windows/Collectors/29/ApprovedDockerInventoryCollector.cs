using System.IO.Pipes;
using System.Net;
using System.Net.Http;
using System.Text.Json;
using EMI.Abstractions;
using EMI.Domain;

namespace EMI.Infrastructure.Windows.Collectors;

/// <summary>Explicit, read-only Docker inventory over the fixed local Windows engine pipe.
/// No daemon discovery, remote endpoint, inspect, environment, logs or workload actions.</summary>
public sealed class ApprovedDockerInventoryCollector : ICollector
{
    public const int MaximumRows = 256;
    public const int MaximumResponseBytes = 4 * 1024 * 1024;
    public const int MaximumStats = 16;
    private const int MaximumMemberMetadata = 64;
    private const string Source = "Approved local Docker Engine API";
    internal sealed record Reply(string Coverage, JsonElement? Body = null);
    private readonly DateTimeOffset approved;
    private readonly TimeProvider clock;
    private readonly Func<string, CancellationToken, Task<Reply>> request;
    private readonly Func<bool> supported;

    public ApprovedDockerInventoryCollector(DateTimeOffset approved)
        : this(approved, TimeProvider.System, ReadLocalAsync, OperatingSystem.IsWindows) { }

    internal ApprovedDockerInventoryCollector(DateTimeOffset approved, TimeProvider clock,
        Func<string, CancellationToken, Task<Reply>> request, Func<bool> supported)
    {
        this.approved = approved;
        this.clock = clock;
        this.request = request;
        this.supported = supported;
    }

    public CollectorDescriptor Descriptor { get; } = new("29", "Containers");

    public async Task<Collection> CollectAsync(CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        var rows = new List<Observation>();
        var last = approved;
        if (!Active()) return new(RunStatus.Skipped, "Explicit active Docker approval required.", [], "DockerScopeExpired");
        if (!supported())
            return new(RunStatus.NotSupported, "The local Windows Docker pipe is unsupported on this platform.", []);

        var version = await Read("/version").ConfigureAwait(false);
        var versionText = StringField(version.Body, "Version");
        bool validVersion = versionText is { Length: > 0 and <= 64 } &&
            versionText.All(c => char.IsAsciiLetterOrDigit(c) || c is '.' or '-' or '+') &&
            Version.TryParse(versionText.Split('-', '+')[0], out _);
        Add("container.engine", "engineVersionCoverage", version.Coverage == "Observed" && !validVersion ? "InvalidEvidence" : version.Coverage);
        Add("container.engine", "engineVersion", validVersion && version.Coverage == "Observed" ? versionText : null);
        Add("container.engine", "daemonAccessCoverage", version.Coverage == "Observed" ? "ObservedAccessible" : version.Coverage);
        var containers = await Read("/containers/json?all=1").ConfigureAwait(false);
        var ids = ProjectList(containers, false);
        var images = await Read("/images/json?all=1").ConfigureAwait(false);
        _ = ProjectList(images, true);

        var info = await Read("/info").ConfigureAwait(false);
        string? logging = StringField(info.Body, "LoggingDriver");
        string? category = logging switch
        {
            "json-file" => "JsonFile", "local" => "Local", "journald" => "Journald",
            "none" => "Disabled", "syslog" => "Syslog", "etwlogs" => "Etw",
            "fluentd" or "gelf" or "awslogs" or "splunk" or "gcplogs" => "OtherKnown",
            _ => null
        };
        Add("container.engine", "defaultLoggingDriver", info.Coverage == "Observed" ? category : null);
        Add("container.engine", "defaultLoggingCoverage", info.Coverage == "Observed" && category is null ? "Unresolved" : info.Coverage);
        Add("container.engine", "perContainerLoggingCoverage", "NotCollected");
        int attempted = 0, completeSamples = 0;
        bool expired = false;
        foreach (var (id, entity) in ids.Take(MaximumStats))
        {
            var stats = await Read("/containers/" + id + "/stats?stream=false&one-shot=true").ConfigureAwait(false);
            if (stats.Coverage == "ApprovalExpired")
            {
                Add(entity, "resourceUsageCoverage", stats.Coverage);
                expired = true;
                break;
            }
            var memoryStats = ObjectField(stats.Body, "memory_stats");
            long? memory = IntegerField(memoryStats, "usage");
            long? limit = IntegerField(memoryStats, "limit");
            long? privateWorkingSet = IntegerField(memoryStats, "privateworkingset");
            long? commit = IntegerField(memoryStats, "commitbytes");
            long? peakCommit = IntegerField(memoryStats, "commitpeakbytes");
            long? cpu = IntegerField(ObjectField(ObjectField(stats.Body, "cpu_stats"), "cpu_usage"), "total_usage");
            bool observed = stats.Coverage == "Observed";
            bool usageShape = ObjectField(memoryStats, "usage") is not null || ObjectField(memoryStats, "limit") is not null;
            bool windowsShape = ObjectField(memoryStats, "privateworkingset") is not null ||
                ObjectField(memoryStats, "commitbytes") is not null || ObjectField(memoryStats, "commitpeakbytes") is not null;
            bool validMemory = observed && !windowsShape && memory is >= 0;
            bool validLimit = observed && !windowsShape && limit is > 0;
            bool validWorkingSet = observed && !usageShape && privateWorkingSet is >= 0;
            bool validCommit = observed && !usageShape && commit is >= 0;
            bool validPeak = observed && !usageShape && peakCommit is >= 0 &&
                (!validCommit || peakCommit >= commit);
            bool validCpu = observed && cpu is >= 0;
            bool complete = validCpu && ((validMemory && validLimit) || (validWorkingSet && validCommit));
            Add(entity, "reportedMemoryCounterShape", observed ? (usageShape, windowsShape) switch
            {
                (true, true) => "ConflictingCounterShapes",
                (true, false) => "UsageAndLimitCounters",
                (false, true) => "WindowsCommitAndWorkingSetCounters",
                _ => "Unresolved"
            } : null);
            Add(entity, "memoryUsageBytes", validMemory ? memory : null, "bytes");
            Add(entity, "reportedMemoryLimitBytes", validLimit ? limit : null, "bytes");
            Add(entity, "privateWorkingSetBytes", validWorkingSet ? privateWorkingSet : null, "bytes");
            Add(entity, "committedMemoryBytes", validCommit ? commit : null, "bytes");
            Add(entity, "peakCommittedMemoryBytes", validPeak ? peakCommit : null, "bytes");
            Add(entity, "reportedCpuUsageCounter", validCpu ? cpu : null);
            Add(entity, "resourceUsageCoverage", observed && !complete ? "Partial" : stats.Coverage);
            attempted++;
            if (complete) completeSamples++;
        }
        Add("container.engine", "resourceSamplingAttemptedCount", attempted, "count");
        Add("container.engine", "resourceSamplingCompleteCount", completeSamples, "count");
        Add("container.engine", "resourceSamplingCoverage",
            expired ? "ApprovalExpired" : ids.Count > MaximumStats ? "LimitExceeded" :
            ids.Count == 0 ? "NotCollected" : completeSamples < ids.Count ? "Partial" : "SelectedSample");
        return new(RunStatus.Partial, "Approved Docker local pipe metadata. No environment, inspect, logs, remote endpoint or workload actions. Default logging driver is not per-container configuration.", rows.AsReadOnly());

        bool Active()
        {
            token.ThrowIfCancellationRequested();
            var now = clock.GetUtcNow();
            if (approved == default || now < last || now < approved || now - approved >= TimeSpan.FromMinutes(2)) return false;
            last = now;
            return true;
        }

        async Task<Reply> Read(string path)
        {
            if (!Active()) return new("ApprovalExpired");
            Reply reply;
            try { reply = await request(path, token).ConfigureAwait(false); }
            catch (UnauthorizedAccessException) { reply = new("NotAccessible"); }
            catch (NotSupportedException) { reply = new("NotSupported"); }
            catch (Exception ex) when (ex is IOException or HttpRequestException or JsonException)
            { reply = new("Unavailable"); }
            return Active() ? reply : new("ApprovalExpired");
        }

        List<(string Id, string Entity)> ProjectList(Reply reply, bool image)
        {
            var found = new List<(string, string)>();
            string group = image ? "container.images" : "container.inventory";
            if (reply.Coverage != "Observed" || reply.Body is not { ValueKind: JsonValueKind.Array } array)
            {
                Add(group, "sourceCoverage", reply.Coverage == "Observed" ? "InvalidEvidence" : reply.Coverage);
                return found;
            }
            if (array.GetArrayLength() > MaximumRows)
            {
                Add(group, "sourceCoverage", "LimitExceeded");
                return found;
            }
            var candidates = new Dictionary<string, JsonElement>(StringComparer.Ordinal);
            var duplicates = new HashSet<string>(StringComparer.Ordinal);
            bool partial = false;
            foreach (var item in array.EnumerateArray())
            {
                token.ThrowIfCancellationRequested();
                string? id = StringField(item, "Id");
                if (!ValidId(id, image)) { partial = true; continue; }
                if (!candidates.TryAdd(id!, item)) { duplicates.Add(id!); partial = true; }
            }
            foreach (var (id, item) in candidates.OrderBy(pair => pair.Key, StringComparer.Ordinal))
            {
                if (!Active()) { Add(group, "sourceCoverage", "ApprovalExpired"); return found; }
                if (duplicates.Contains(id)) continue;
                string entity = group + ":" + (found.Count + 1).ToString(System.Globalization.CultureInfo.InvariantCulture);
                found.Add((id, entity));
                Add(entity, image ? "imageId" : "containerId", id);
                if (image)
                {
                    long? size = IntegerField(item, "Size");
                    Add(entity, "reportedImageSizeBytes", size >= 0 ? size : null, "bytes");
                    continue;
                }
                string? state = StringField(item, "State");
                Add(entity, "containerState", state is "created" or "running" or "paused" or "restarting" or "removing" or "exited" or "dead" ? state : null);
                string? imageId = StringField(item, "ImageID");
                Add(entity, "associatedImageId", ValidId(imageId, true) ? imageId : null);
                var ports = ObjectField(item, "Ports");
                var mounts = ObjectField(item, "Mounts");
                Add(entity, "portMetadataCount", BoundedArrayCount(ports), "count");
                Add(entity, "mountMetadataCount", BoundedArrayCount(mounts), "count");
                if (BoundedArrayCount(ports) is int)
                {
                    int ordinal = 0;
                    foreach (var port in ports!.Value.EnumerateArray())
                    {
                        string portEntity = entity + ":port:" + (++ordinal).ToString(System.Globalization.CultureInfo.InvariantCulture);
                        long? privatePort = IntegerField(port, "PrivatePort"), publicPort = IntegerField(port, "PublicPort");
                        string? protocol = StringField(port, "Type");
                        Add(portEntity, "privatePort", privatePort is >= 1 and <= 65535 ? privatePort : null);
                        Add(portEntity, "publishedPort", publicPort is >= 1 and <= 65535 ? publicPort : null);
                        Add(portEntity, "protocol", protocol is "tcp" or "udp" or "sctp" ? protocol : null);
                    }
                }
                if (BoundedArrayCount(mounts) is int)
                {
                    int ordinal = 0;
                    foreach (var mount in mounts!.Value.EnumerateArray())
                    {
                        string mountEntity = entity + ":mount:" + (++ordinal).ToString(System.Globalization.CultureInfo.InvariantCulture);
                        string? type = StringField(mount, "Type");
                        Add(mountEntity, "mountType", type is "bind" or "volume" or "tmpfs" or "npipe" or "cluster" ? type : null);
                        var rw = ObjectField(mount, "RW");
                        Add(mountEntity, "readWrite", rw is { ValueKind: JsonValueKind.True or JsonValueKind.False } flag ? flag.GetBoolean() : null);
                    }
                }
            }
            Add(group, "observedCount", found.Count, "count");
            Add(group, "sourceCoverage", partial ? "Partial" : found.Count == 0 ? "ObservedEmpty" : "Observed");
            return found;
        }

        void Add(string entity, string field, object? value, string? unit = null) =>
            rows.Add(new(entity, field, value, Source, clock.GetUtcNow().ToUniversalTime(), Unit: unit,
                ValueStatus: value is null ? "NotCollected" : "Present", EvidenceType: value is null ? "NotChecked" : "Observed",
                Classification: DataClassification.Restricted));
    }

    private static bool ValidId(string? value, bool image)
    {
        if (value is null) return false;
        if (image)
        {
            if (!value.StartsWith("sha256:", StringComparison.Ordinal)) return false;
            value = value[7..];
        }
        return value.Length == 64 && value.All(c => c is >= '0' and <= '9' or >= 'a' and <= 'f');
    }

    private static JsonElement? ObjectField(JsonElement? element, string property) =>
        element is { ValueKind: JsonValueKind.Object } obj && obj.TryGetProperty(property, out var value) ? value : null;
    private static string? StringField(JsonElement? element, string property) =>
        ObjectField(element, property) is { ValueKind: JsonValueKind.String } value ? value.GetString() : null;
    private static long? IntegerField(JsonElement? element, string property) =>
        ObjectField(element, property) is { ValueKind: JsonValueKind.Number } value && value.TryGetInt64(out long n) ? n : null;
    private static int? BoundedArrayCount(JsonElement? element) =>
        element is { ValueKind: JsonValueKind.Array } array && array.GetArrayLength() <= MaximumMemberMetadata
            ? array.GetArrayLength() : null;

    internal static bool AllowedRequest(string path) =>
        path is "/version" or "/containers/json?all=1" or "/images/json?all=1" or "/info" ||
        (path.StartsWith("/containers/", StringComparison.Ordinal) &&
         path.EndsWith("/stats?stream=false&one-shot=true", StringComparison.Ordinal) &&
         path.Length == "/containers/".Length + 64 + "/stats?stream=false&one-shot=true".Length &&
         ValidId(path.Substring("/containers/".Length, 64), false));

    private static async Task<Reply> ReadLocalAsync(string path, CancellationToken token)
    {
        if (!OperatingSystem.IsWindows()) return new("NotSupported");
        if (!AllowedRequest(path)) return new("InvalidEvidence");
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(token);
        deadline.CancelAfter(TimeSpan.FromSeconds(5));
        try
        {
            using var handler = new SocketsHttpHandler
            {
                UseProxy = false, AllowAutoRedirect = false, UseCookies = false,
                ConnectCallback = async (_, ct) =>
                {
                    var pipe = new NamedPipeClientStream(".", "docker_engine", PipeDirection.InOut, PipeOptions.Asynchronous);
                    try { await pipe.ConnectAsync(ct).ConfigureAwait(false); return pipe; }
                    catch { pipe.Dispose(); throw; }
                }
            };
            using var client = new HttpClient(handler) { BaseAddress = new Uri("http://localhost"), Timeout = Timeout.InfiniteTimeSpan };
            using var response = await client.GetAsync(path, HttpCompletionOption.ResponseHeadersRead, deadline.Token).ConfigureAwait(false);
            if (!response.IsSuccessStatusCode)
                return new(response.StatusCode is HttpStatusCode.Forbidden or HttpStatusCode.Unauthorized ? "NotAccessible" :
                    response.StatusCode is HttpStatusCode.NotFound or HttpStatusCode.NotImplemented ? "NotSupported" : "Unavailable");
            if (response.Content.Headers.ContentLength > MaximumResponseBytes) return new("LimitExceeded");
            await using var stream = await response.Content.ReadAsStreamAsync(deadline.Token).ConfigureAwait(false);
            using var data = new MemoryStream();
            var buffer = new byte[8192];
            try
            {
                int count;
                while ((count = await stream.ReadAsync(buffer.AsMemory(), deadline.Token).ConfigureAwait(false)) > 0)
                {
                    if (data.Length + count > MaximumResponseBytes) return new("LimitExceeded");
                    data.Write(buffer, 0, count);
                }
                data.Position = 0;
                using var document = JsonDocument.Parse(data, new JsonDocumentOptions { MaxDepth = 32 });
                return new("Observed", document.RootElement.Clone());
            }
            finally
            {
                Array.Clear(buffer);
                if (data.TryGetBuffer(out var bytes)) Array.Clear(bytes.Array!, bytes.Offset, bytes.Count);
            }
        }
        catch (OperationCanceledException) when (!token.IsCancellationRequested) { return new("Timeout"); }
        catch (HttpRequestException ex) when (ex.InnerException is UnauthorizedAccessException) { return new("NotAccessible"); }
        catch (UnauthorizedAccessException) { return new("NotAccessible"); }
        catch (Exception ex) when (ex is HttpRequestException or IOException or JsonException) { return new("Unavailable"); }
    }
}
