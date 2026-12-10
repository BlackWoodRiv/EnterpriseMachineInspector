using System.Text.Json;
using EMI.Application;
using EMI.Application.Analysis;
using EMI.Domain;

if (!OperatingSystem.IsWindows() ||
    !string.Equals(Environment.GetEnvironmentVariable("GITHUB_ACTIONS"), "true", StringComparison.Ordinal) ||
    !string.Equals(Environment.GetEnvironmentVariable("GITHUB_RUN_ATTEMPT"), "1", StringComparison.Ordinal) ||
    args is not ["EMI-M10B-01-source-discovery-v1"])
    return 2;

try
{
    await VerifyAsync();
    Console.WriteLine("EMI_APPROVED_CONFIGURATION_DISCOVERY_PASSED");
    return 0;
}
catch (Exception error)
{
    // Do not emit exception text because filesystem errors can contain paths.
    Console.Error.WriteLine("EMI_CONFIGURATION_DISCOVERY_FAILED: " + error.GetType().Name);
    return 1;
}

static async Task VerifyAsync()
{
    using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(30));
    var token = deadline.Token;
    var owned = Directory.CreateTempSubdirectory("emi-approved-config-discovery-");
    string first = Path.Combine(owned.FullName, "appsettings.json");
    string second = Path.Combine(owned.FullName, "application.properties");
    bool madeFirst = false, madeSecond = false;
    try
    {
        var minimumWriteTime = DateTime.UtcNow.AddSeconds(-5);
        using (new FileStream(first, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            madeFirst = true;
        using (new FileStream(second, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            madeSecond = true;

        var root = Guid.NewGuid();
        var foreign = Guid.NewGuid();
        var appOwner = Guid.NewGuid();
        var otherOwner = Guid.NewGuid();
        var now = TimeProvider.System.GetUtcNow();
        var approval = new ApprovedConfigurationOwnershipScope(Guid.NewGuid(), Guid.NewGuid(),
            now.AddSeconds(-1), now.AddSeconds(25), [root]);
        int discoveries = 0;
        var collector = ScopedConfigurationOwnershipCollector.ForDiscovery(approval, Probe, TimeProvider.System);
        var scan = await new Scanner(new CollectorRegistry([collector]), TimeProvider.System)
            .ScanAsync("fixture", "custom", [collector.Descriptor], token);
        var rows = scan.Runs.Single().Result.Observations;
        string Entity(string family) => rows.Single(row => row.Field == "sourceFamily" && Equals(row.Value, family)).Entity;
        Require(discoveries == 1 && rows.Any(row => row is { Field: "rootEvidence", Value: "SourcesReported" }));
        Require(rows.Any(row => row.Entity == Entity("DotNet") && row is { Field: "ownershipState", Value: "Owned" }));
        Require(rows.Any(row => row.Entity == Entity("Java") && row is { Field: "ownershipState", Value: "Ambiguous" }));
        var json = JsonSerializer.Serialize(scan);
        Require(new[] { owned.Name, Path.GetFileName(first), Path.GetFileName(second), root.ToString("N"),
            appOwner.ToString("N"), otherOwner.ToString("N") }.All(marker =>
                !json.Contains(marker, StringComparison.OrdinalIgnoreCase)));

        var outside = ScopedConfigurationOwnershipCollector.ForDiscovery(approval, (request, _) =>
        {
            var captured = TimeProvider.System.GetUtcNow();
            return ValueTask.FromResult<SuppliedConfigurationRootDiscovery?>(new(request.Scope, request.Snapshot,
                foreign, captured, ConfigurationRootEvidenceState.Enumerated,
                [new(new(foreign, Guid.NewGuid(), appOwner), "appsettings.json", captured)]));
        }, TimeProvider.System);
        var rejected = await outside.CollectAsync(token);
        Require(discoveries == 1 &&
            rejected.Observations.Any(row => row is { Field: "rootEvidence", Value: "InvalidRootEvidence" }) &&
            rejected.Observations.All(row => row.Field != "sourceFamily"));

        ValueTask<SuppliedConfigurationRootDiscovery?> Probe(ConfigurationMetadataProbeRequest request,
            CancellationToken probeToken)
        {
            probeToken.ThrowIfCancellationRequested();
            Require(request.Scope == approval.Scope && request.Snapshot == approval.Snapshot && request.Root == root &&
                request.ExpiresAt == approval.ExpiresAt && request.EntryLimit >= 3);
            discoveries++;
            var entries = Directory.EnumerateFiles(owned.FullName, "*", SearchOption.TopDirectoryOnly).Take(3).ToArray();
            Require(entries.Length == 2 && entries.ToHashSet(StringComparer.OrdinalIgnoreCase).SetEquals([first, second]));
            var markers = new List<SuppliedConfigurationSourceMarker>();
            foreach (var path in entries)
            {
                probeToken.ThrowIfCancellationRequested();
                var metadata = new FileInfo(path);
                Require(metadata.Length == 0 && metadata.LastWriteTimeUtc >= minimumWriteTime &&
                    metadata.LastWriteTimeUtc <= DateTime.UtcNow.AddSeconds(1));
                var observedAt = TimeProvider.System.GetUtcNow();
                var source = Guid.NewGuid();
                var leaf = Path.GetFileName(path);
                markers.Add(new(new(root, source, appOwner), leaf, observedAt));
                // The second marker has two synthetic owner claims; the file itself declares neither.
                if (string.Equals(path, second, StringComparison.OrdinalIgnoreCase))
                    markers.Add(new(new(root, source, otherOwner), leaf, observedAt));
            }
            return ValueTask.FromResult<SuppliedConfigurationRootDiscovery?>(new(request.Scope, request.Snapshot, root,
                TimeProvider.System.GetUtcNow(), ConfigurationRootEvidenceState.Enumerated, markers));
        }
    }
    finally
    {
        try
        {
            if (madeFirst)
                File.Delete(first);
        }
        finally
        {
            try
            {
                if (madeSecond)
                    File.Delete(second);
            }
            finally { owned.Delete(recursive: false); }
        }
    }
}

static void Require(bool condition)
{
    if (!condition)
        throw new InvalidOperationException("Unexpected bounded discovery outcome.");
}
