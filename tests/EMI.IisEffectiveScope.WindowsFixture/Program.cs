using System.Text.Json;
using EMI.Application;
using EMI.Application.Analysis;
using EMI.Domain;

if (args is not ["--from-isolated-evidence", "1", "0", "0", "0", "1", "1"])
    return 2;

var now = TimeProvider.System.GetUtcNow();
var approval = new IisConfigurationCollectionScope(Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(), now.AddMinutes(1))
    { StartsAt = now.AddSeconds(-1) };
var site = Guid.NewGuid();
SuppliedIisObservation<T> InScope<T>(T evidence) where T : struct =>
    new(approval.Scope, approval.Snapshot, approval.ServerReference, now, evidence);

var basis = new SuppliedIisConfigurationInputs(InScope(IisInstallationEvidence.Installed),
    InScope(IisConfigurationSource.Local),
    InScope(new SuppliedIisEffectiveRead(IisConfigurationRead.Readable, IisConfigurationSource.Local)));

async Task Inspect(bool declared, bool effective, IisAutoStartDeclarationKind kind, string expected)
{
    var inputs = basis with
    {
        AutoStartDeclaration = InScope(new SuppliedIisAutoStartDeclaration(site, kind, declared)),
        EffectiveAutoStart = InScope(new SuppliedIisAutoStartRead(site, IisConfigurationRead.Readable, effective))
    };
    var collector = new ScopedIisConfigurationCollector(approval, (_, _) => ValueTask.FromResult(inputs), TimeProvider.System);
    var scan = await new Scanner(new CollectorRegistry([collector]), TimeProvider.System)
        .ScanAsync("fixture", "custom", [collector.Descriptor], default);
    var result = scan.Runs.Single().Result;
    bool Has(string field, object value) => result.Observations.Any(row => row.Field == field && Equals(row.Value, value));
    if (result.Status != RunStatus.Success || !Has("roleEvidence", "Installed") ||
        !Has("declaredAutoStart", declared) || !Has("effectiveAutoStart", effective) ||
        !Has("autoStartComparison", expected))
        throw new InvalidOperationException("The product scanner did not distinguish independently observed IIS settings.");

    var json = JsonSerializer.Serialize(scan);
    if (new[] {site, approval.Scope, approval.Snapshot, approval.ServerReference}.Any(id =>
            json.Contains(id.ToString("D"), StringComparison.OrdinalIgnoreCase) ||
            json.Contains(id.ToString("N"), StringComparison.OrdinalIgnoreCase)))
        throw new InvalidOperationException("The IIS report exposed an internal reference.");
}
await Inspect(args[3] == "1", args[4] == "1", IisAutoStartDeclarationKind.InheritedDefault,
    "InheritedDefaultMatchesEffective");
await Inspect(args[5] == "1", args[6] == "1", IisAutoStartDeclarationKind.ExplicitSite,
    "ExplicitDeclarationMatchesEffective");
Console.WriteLine("EMI_NORMALIZED_EFFECTIVE_IIS_SCAN_PASSED");
return 0;
