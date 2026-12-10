using System.Text.Json;
using EMI.Application;
using EMI.Application.Analysis;
using EMI.Domain;

if (!OperatingSystem.IsWindows() ||
    !string.Equals(Environment.GetEnvironmentVariable("GITHUB_ACTIONS"), "true", StringComparison.Ordinal) ||
    args is not ["WIN-13-W100-048-one-shot-v1"])
    return 2;

var folder = Directory.CreateTempSubdirectory("emi-approved-config-source-");
var dotnetName = Path.Combine(folder.FullName, "appsettings.json");
var javaName = Path.Combine(folder.FullName, "application.properties");
bool dotnetCreated = false, javaCreated = false;
try
{
    var floor = DateTime.UtcNow.AddSeconds(-5);
    using (new FileStream(dotnetName, FileMode.CreateNew, FileAccess.Write, FileShare.None))
        dotnetCreated = true;
    using (new FileStream(javaName, FileMode.CreateNew, FileAccess.Write, FileShare.None))
        javaCreated = true;

    var root = Guid.NewGuid();
    var foreign = Guid.NewGuid();
    var owner = Guid.NewGuid();
    var start = TimeProvider.System.GetUtcNow();
    var approval = new ApprovedConfigurationOwnershipScope(Guid.NewGuid(), Guid.NewGuid(),
        start.AddSeconds(-1), start.AddMinutes(1), [root]);
    var sourceDotnet = Guid.NewGuid();
    var sourceJava = Guid.NewGuid();
    ValueTask<SuppliedConfigurationOwnershipSnapshot?> Supply(
        ApprovedConfigurationOwnershipScope scope, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        Require(scope.Scope == approval.Scope && scope.Snapshot == approval.Snapshot &&
                scope.ApprovedRoots.SequenceEqual([root]), "UnexpectedScope");

        // Exactly two new paths are inspected; their contents are never opened.
        ValidateEmptyMetadata(dotnetName, floor);
        ValidateEmptyMetadata(javaName, floor);
        var at = TimeProvider.System.GetUtcNow();
        return ValueTask.FromResult<SuppliedConfigurationOwnershipSnapshot?>(new(
            scope.Scope, scope.Snapshot, at,
            [new(new(root, sourceDotnet, owner), ConfigurationSourceFamily.DotNet),
             new(new(root, sourceJava, null), ConfigurationSourceFamily.Java),
             new(new(foreign, Guid.NewGuid(), owner), ConfigurationSourceFamily.Generic)])
        {
            RootEvidence = [new(root, at, ConfigurationRootEvidenceState.Enumerated)]
        });
    }

    var collector = new ScopedConfigurationOwnershipCollector(approval, Supply, TimeProvider.System);
    var scanner = new Scanner(new CollectorRegistry([collector]), TimeProvider.System);
    var scan = await scanner.ScanAsync("fixture", "custom", [collector.Descriptor], default);
    var rows = scan.Runs.Single().Result.Observations;
    Require(rows.Any(row => row is { Field: "rootEvidence", Value: "SourcesReported" }) &&
            rows.Any(row => row is { Field: "excludedClaimCount", Value: 1 }), "RootCoverage");
    foreach (var (family, state) in new[] { ("DotNet", "Owned"), ("Java", "Unresolved") })
    {
        var entity = rows.Single(row => row.Field == "sourceFamily" && Equals(row.Value, family)).Entity;
        Require(rows.Any(row => row.Entity == entity && row.Field == "ownershipState" && Equals(row.Value, state)),
            "SourceAttribution");
    }

    var json = JsonSerializer.Serialize(scan);
    Require(new[] { folder.Name, "appsettings.json", "application.properties", root.ToString("N"),
            sourceDotnet.ToString("N"), sourceJava.ToString("N"), owner.ToString("N"), foreign.ToString("N") }
        .All(value => !json.Contains(value, StringComparison.OrdinalIgnoreCase)), "RawFixtureMetadataInReport");
}
finally
{
    try
    {
        if (dotnetCreated)
            File.Delete(dotnetName);
    }
    finally
    {
        try
        {
            if (javaCreated)
                File.Delete(javaName);
        }
        finally { folder.Delete(recursive: false); }
    }
}

Console.WriteLine("EMI_APPROVED_CONFIGURATION_OWNERSHIP_PASSED");
return 0;

static void ValidateEmptyMetadata(string path, DateTime earliest)
{
    var metadata = new FileInfo(path);
    Require(metadata.Length == 0 && metadata.LastWriteTimeUtc >= earliest &&
        metadata.LastWriteTimeUtc <= DateTime.UtcNow.AddSeconds(1), "UnexpectedFixtureMetadata");
}

static void Require(bool passed, string failure)
{
    if (!passed)
        throw new InvalidOperationException(failure);
}
