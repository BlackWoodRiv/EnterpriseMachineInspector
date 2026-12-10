using System.Text;
using System.Text.Json;
using EMI.Application;
using EMI.Application.Analysis;
using EMI.Domain;

if (args is not ["--from-isolated-evidence", "1", "2", "1", var topologyBase64, var redirectionBase64] ||
    topologyBase64.Length > 8192 || redirectionBase64.Length > 4096)
    return 2;

var topology = Encoding.UTF8.GetString(Convert.FromBase64String(topologyBase64));
var redirection = Encoding.UTF8.GetString(Convert.FromBase64String(redirectionBase64));
const string endOfApplication = "</application>";
if (topology.IndexOf(endOfApplication, StringComparison.Ordinal) < 0 ||
    topology.IndexOf(endOfApplication, StringComparison.Ordinal) != topology.LastIndexOf(endOfApplication, StringComparison.Ordinal))
    return 2;
var conflict = topology.Replace(endOfApplication,
    """<virtualDirectory path="/assets"/>""" + endOfApplication, StringComparison.Ordinal);

var time = TimeProvider.System;
var start = time.GetUtcNow();
var approval = new IisConfigurationCollectionScope(Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(),
    start.AddMinutes(1)) { StartsAt = start.AddSeconds(-1) };
SuppliedIisObservation<T> InScope<T>(T evidence) where T : struct =>
    new(approval.Scope, approval.Snapshot, approval.ServerReference, start, evidence);

async Task Verify(string xml, int conflicts, int presentDirectories)
{
    var inputs = new SuppliedIisConfigurationInputs(InScope(IisInstallationEvidence.Installed),
        InScope(IisConfigurationSource.Local),
        InScope(new SuppliedIisEffectiveRead(IisConfigurationRead.Readable, IisConfigurationSource.Local)))
    {
        LocalTopology = InScope(new SuppliedIisInertTopology(xml)),
        SharedConfiguration = InScope(new SuppliedIisInertSharedConfiguration(redirection))
    };
    var collector = new ScopedIisConfigurationCollector(approval, (_, _) => ValueTask.FromResult(inputs), time);
    var scan = await new Scanner(new CollectorRegistry([collector]), time)
        .ScanAsync("fixture", "custom", [collector.Descriptor], default);
    var result = scan.Runs.Single().Result;
    bool Has(string field, object value) => result.Observations.Any(row => row.Field == field && Equals(row.Value, value));
    if (result.Status != (conflicts == 0 ? RunStatus.Success : RunStatus.Partial) ||
        !Has("sharedConfigurationDeclaration", "DeclaredEnabled") || !Has("declaredSniCount", 1) ||
        !Has("linkedVirtualDirectoryCount", 2) || !Has("directoryDeclarationConflictCount", conflicts) ||
        !Has("directoryPathPresentCount", presentDirectories) || !Has("observedEffectiveSource", "Local"))
        throw new InvalidOperationException("The product scanner did not preserve independent IIS evidence.");
    var json = JsonSerializer.Serialize(scan);
    if (new[] { "EMI_SHARE_TARGET_CANARY", "EMI_IIS_FIXTURE_CANARY", "/assets", "emi-fixture.invalid",
        approval.Scope.ToString("D"), approval.Snapshot.ToString("D"), approval.ServerReference.ToString("D") }
        .Any(value => json.Contains(value, StringComparison.OrdinalIgnoreCase)))
        throw new InvalidOperationException("The IIS scan exposed an internal fixture value.");
}

await Verify(topology, 0, 2);
await Verify(conflict, 1, 1);
Console.WriteLine("EMI_NORMALIZED_SHARED_IIS_SCAN_PASSED");
return 0;
