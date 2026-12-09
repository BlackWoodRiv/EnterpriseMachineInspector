using System.Text.Json;
using EMI.Application.Analysis;

if (args.Length != 0)
{
    HostedObservationCases.Run(args);
    return;
}

var ids = Enumerable.Range(0, 12).Select(i => new Guid(1, 0, 0, new byte[8] {0, 0, 0, 0, 0, 0, 0, (byte)i})).ToArray();
var (site, otherSite, pool, app, otherApp) = (ids[0], ids[1], ids[2], ids[3], ids[4]);
IisVirtualDirectoryClaim[] directories = [new(ids[5], app), new(ids[6], app), new(ids[7], otherApp)];
IisApplicationPlacement[] applications = [new(app, site, pool), new(otherApp, otherSite, pool)];

void Check(bool ok, string description)
{
    if (!ok) throw new InvalidOperationException(description);
}

var complete = IisVirtualDirectoryCoverage.Summarize(directories, applications, [site, otherSite], [pool]);
Check(complete == new IisVirtualDirectoryCounts(3, 0, 0, 0, false), "Two distinct directories in one application and two sites sharing one pool.");
Check(IisVirtualDirectoryCoverage.Summarize([.. directories, directories[0]],
    [.. applications, applications[0]], [site, otherSite], [pool]) == complete, "Exact duplicate claims do not create ambiguity.");
Check(IisVirtualDirectoryCoverage.Summarize([new(ids[5], null), new(ids[6], app), new(ids[7], otherApp)],
    [new(app, site, null), new(otherApp, otherSite, pool)], [site], [pool]) is
    { Linked: 0, Incomplete: 3, Ambiguous: 0 }, "Missing owner, missing pool and unobserved site are incomplete.");
Check(IisVirtualDirectoryCoverage.Summarize([.. directories, new(ids[5], otherApp)],
    [.. applications, new(app, otherSite, pool)], [site, otherSite], [pool]) is
    { Linked: 1, Incomplete: 0, Ambiguous: 2 }, "Conflicting directory ownership and conflicting application placement stay ambiguous.");
Check(IisVirtualDirectoryCoverage.Summarize([new(ids[5], app)], [new(app, site, pool), new(app, null, pool)],
    [site], [pool]) is { Linked: 0, Incomplete: 1 }, "A partial placement alongside a full claim is not silently discarded.");
Check(IisVirtualDirectoryCoverage.Summarize([new(ids[5], app), new(ids[5], Guid.Empty)],
    applications, [site, otherSite], [pool]) is { Linked: 0, Incomplete: 1, InvalidRows: 1 }, "Malformed evidence cannot establish a link.");
Check(IisVirtualDirectoryCoverage.Summarize([], [], [], []) == default, "Empty input does not establish links.");
Check(IisVirtualDirectoryCoverage.Summarize(Enumerable.Repeat(directories[0],
    IisVirtualDirectoryCoverage.MaximumRowsPerInput + 1).ToArray(), [], [], []) is
    { Linked: 0, Incomplete: 0, Ambiguous: 0, LimitExceeded: true }, "Over-budget inputs do not emit partial counts.");
Check(JsonSerializer.Serialize(complete).IndexOf(site.ToString(), StringComparison.Ordinal) < 0,
    "Aggregate output does not contain evidence identifiers.");
Console.WriteLine("IIS virtual-directory fixture: 9 checks passed.");
Console.WriteLine($"IIS configuration and SNI fixture: {ConfigurationCases.Run(Check)} checks passed.");
Console.WriteLine($"IIS pool and worker fixture: {PoolWorkerCases.Run(Check)} checks passed.");
ScopedTopologyCases.Run(Check);
Console.WriteLine($"IIS pool lifecycle fixture: {PoolLifecycleCases.Run(Check)} checks passed.");
