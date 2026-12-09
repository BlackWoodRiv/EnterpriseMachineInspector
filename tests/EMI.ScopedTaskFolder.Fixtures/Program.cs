using System.Text.Json;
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

var scan = new ScanReport("0.1.0", "0.1.0", Guid.NewGuid(), "fixture", "custom", now, now, bounded.Status,
    [new(Guid.NewGuid(), new("20", "Scheduled tasks"), now, now, 0, bounded)]);
var directory = Directory.CreateTempSubdirectory("emi-task-folders-");
try
{
    ReportWriter.Write(scan, directory);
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
