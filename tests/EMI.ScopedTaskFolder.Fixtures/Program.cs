using System.Text.Json;
using EMI.Application;
using EMI.Application.Analysis;
using EMI.Domain;
using EMI.Reporting;
using Coverage = EMI.Application.Analysis.TaskFolderCoverage;

int checks = 0;
void Check(bool ok, string description)
{
    if (!ok) throw new InvalidOperationException(description);
    checks++;
}
var now = new DateTimeOffset(2026, 12, 9, 15, 0, 0, TimeSpan.Zero);
var root = Guid.NewGuid();
var denied = Guid.NewGuid();
var hidden = Guid.NewGuid();
var unknown = Guid.NewGuid();
var child = Guid.NewGuid();
var inaccessibleGrandchild = Guid.NewGuid();
var deep = Guid.NewGuid();
var outside = Guid.NewGuid();
TaskFolderClaim[] claims =
[
    new(root, null, Coverage.Visible), new(denied, root, Coverage.AccessDenied), new(hidden, root, Coverage.Hidden),
    new(unknown, root, Coverage.Unavailable), new(child, root, Coverage.Visible),
    new(inaccessibleGrandchild, denied, Coverage.Visible), new(deep, child, Coverage.Visible),
    new(outside, null, Coverage.Visible)
];
Collection Make(TaskFolderClaim[] rows, int depth = 1) => ScopedTaskFolderEvidence.Project([root], rows, depth, now);
int Count(Collection report, string name) => (int)report.Observations.Single(item => item.Field == name).Value!;

var bounded = Make(claims);
Check(bounded.Status == RunStatus.Partial && Count(bounded, "visibleFolderCount") == 2 &&
    Count(bounded, "hiddenFolderCount") == 1 && Count(bounded, "accessDeniedFolderCount") == 1 &&
    Count(bounded, "unavailableFolderCount") == 1, "Hidden, denied and unavailable folder branches remain distinct.");
Check(Count(bounded, "depthLimitedVisibleBranches") == 1 && Count(bounded, "unvisitedClaimedFolders") == 3,
    "No descent past the explicit depth, through denial or into unapproved roots.");
Check(Count(Make(claims, 2), "visibleFolderCount") == 3 &&
    Count(Make(claims, 2), "unvisitedClaimedFolders") == 2, "Broader depth cannot bypass access or roots.");
Check(Make(claims.Concat(claims).Reverse().ToArray()).Observations.SequenceEqual(bounded.Observations),
    "Duplicate identical claims and input order do not alter counts.");
var conflict = Make(claims.Append(new(child, outside, Coverage.Visible)).ToArray(), 3);
Check(Count(conflict, "ambiguousFolderCount") == 1 && Count(conflict, "visibleFolderCount") == 1,
    "Conflicting parents suppress the ambiguous branch.");
var missing = Make([new(child, root, Coverage.Visible)], 3);
Check(Count(missing, "unavailableFolderCount") == 1 && Count(missing, "unvisitedClaimedFolders") == 1 &&
    Count(missing, "visibleFolderCount") == 0, "A missing root cannot establish child coverage.");
Check(ScopedTaskFolderEvidence.Project([root, root], claims, 1, now).ErrorCode == "InvalidTaskFolderScope" &&
    Make(Enumerable.Repeat(claims[0], 1025).ToArray()).ErrorCode == "TaskFolderEvidenceLimitExceeded",
    "The scope and input budgets are explicit.");

var clock = new FixtureClock(now);
var empty = Guid.NewGuid();
var approved = new ApprovedTaskFolderScope(Guid.NewGuid(), Guid.NewGuid(), now.AddMinutes(-1), now.AddMinutes(1),
    [root, empty], 1);
ApprovedTaskFolderEdge[] relationships =
[
    new(root, child), new(root, denied), new(root, hidden), new(root, unknown),
    new(denied, inaccessibleGrandchild), new(child, deep)
];
var calls = new List<Guid>();
ValueTask<SuppliedTaskFolderDiscovery?> Probe(TaskFolderDiscoveryRequest request, CancellationToken token)
{
    token.ThrowIfCancellationRequested();
    calls.Add(request.Folder);
    if (request.Scope != approved.Scope || request.Snapshot != approved.Snapshot || request.ExpiresAt != approved.ExpiresAt)
        throw new InvalidOperationException("The exact discovery scope must reach the provider.");
    if (request.Folder == denied)
        throw new UnauthorizedAccessException();
    var children = request.Folder == root ? new[] {child, denied, hidden, outside, child} :
        request.Folder == child ? [deep] : Array.Empty<Guid>();
    return ValueTask.FromResult<SuppliedTaskFolderDiscovery?>(new(request.Scope, request.Snapshot, request.Folder,
        now, request.Folder == hidden ? Coverage.Hidden : Coverage.Visible, children));
}
var discovered = ScopedTaskFolderCollector.ForDiscovery(approved, relationships, Probe, clock);
relationships[0] = new(root, outside);
var discoveredScan = await new Scanner(new CollectorRegistry([discovered]), clock)
    .ScanAsync("fixture", "custom", [discovered.Descriptor], default);
var discovery = discoveredScan.Runs.Single().Result;
Check(calls.ToHashSet().SetEquals([root, empty, child, denied, hidden]) && calls.Count == 5,
    "The provider receives only observed, authorized children and selected roots; duplicate, missing, foreign, denied branches and depth overflow cannot expand scope.");
Check(Count(discovery, "visibleFolderCount") == 3 && Count(discovery, "hiddenFolderCount") == 1 &&
    Count(discovery, "accessDeniedFolderCount") == 1 && Count(discovery, "unavailableFolderCount") == 1 &&
    Count(discovery, "depthLimitedVisibleBranches") == 1,
    "Standard discovery retains visible empty, hidden, denied, missing and depth-limited outcomes.");
var malformed = ScopedTaskFolderCollector.ForDiscovery(approved, [new(child, outside), new(outside, child)], Probe, clock);
Check((await malformed.CollectAsync(default)).ErrorCode == "TaskFolderEvidenceNotCollected" && calls.Count == 5,
    "A foreign cycle cannot invoke metadata callbacks.");
var missingSource = ScopedTaskFolderCollector.ForDiscovery(approved, [], (request, _) =>
    ValueTask.FromResult<SuppliedTaskFolderDiscovery?>(new(Guid.NewGuid(), request.Snapshot, request.Folder,
        now, Coverage.Visible, [])), clock);
Check(Count(await missingSource.CollectAsync(default), "unavailableFolderCount") == 2,
    "Foreign snapshot evidence remains unavailable, never a successful empty folder.");
int expiredCalls = 0;
var expiring = ScopedTaskFolderCollector.ForDiscovery(approved, [], (request, _) =>
{
    expiredCalls++;
    clock.Now = approved.ExpiresAt;
    return ValueTask.FromResult<SuppliedTaskFolderDiscovery?>(new(request.Scope, request.Snapshot, request.Folder,
        now, Coverage.Visible, []));
}, clock);
Check((await expiring.CollectAsync(default)).ErrorCode == "TaskFolderScopeExpired" && expiredCalls == 1,
    "Expiry during a callback produces no results or additional metadata requests.");
clock.Now = now;

var directory = Directory.CreateTempSubdirectory("emi-task-folders-");
try
{
    ReportWriter.Write(discoveredScan, directory);
    var snapshot = ReportValidator.LoadSnapshot(directory);
    var html = File.ReadAllText(Path.Combine(directory.FullName, "index.html"));
    string exported = JsonSerializer.Serialize(snapshot.Report, ReportWriter.Json);
    Check(snapshot is { Validation.Valid: true, Classification: DataClassification.Restricted } &&
        html.Contains("hiddenFolderCount", StringComparison.Ordinal) &&
        claims.All(item => !html.Contains(item.Folder.ToString(), StringComparison.Ordinal) &&
            !exported.Contains(item.Folder.ToString(), StringComparison.Ordinal)),
        "Validated reports carry coverage counts and never opaque folder identifiers.");
}
finally { directory.Delete(recursive: true); }
Console.WriteLine($"Scoped task folder evidence: {checks} checks passed.");

sealed class FixtureClock(DateTimeOffset now) : TimeProvider
{
    public DateTimeOffset Now { get; set; } = now;
    public override DateTimeOffset GetUtcNow() => Now;
}
