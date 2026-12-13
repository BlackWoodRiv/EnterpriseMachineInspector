using EMI.Infrastructure.Windows.Collectors;
using EMI.Infrastructure.Windows.Security;

internal static class DataDrivePickerTests
{
    internal static void Run(Action<bool, string> check)
    {
        var folders = ProjectInspection.VisibleFolders(@"D:\", new([
            new("Zed", FileAttributes.Directory), new("Api", FileAttributes.Directory),
            new("link", FileAttributes.Directory | FileAttributes.ReparsePoint),
            new("hidden", FileAttributes.Directory | FileAttributes.Hidden),
            new("file.txt", FileAttributes.Normal), new("..", FileAttributes.Directory)], true));
        check(folders.Limited && folders.Paths.SequenceEqual([@"D:\Api", @"D:\Zed"]), "Picker excludes unsafe entries and sorts folders.");
        string[]? Pick(string input) => ConsoleMenu.ReadProjectFolders([@"D:\", @"E:\"], root => root switch
        {
            @"D:\" => folders,
            @"D:\Api" => new([@"D:\Api\Shop"]),
            @"E:\" => new([@"E:\Tools"]),
            _ => new([], Unavailable: true)
        }, new StringReader(input), TextWriter.Null);
        check(Pick("۳") is [@"E:\Tools"] && Pick("+۱\n١") is [@"D:\Api\Shop"], "Numbering spans drives and supports Persian and Arabic digits.");
        check(Pick("+1\n0\n2") is [@"D:\Zed"] && Pick("+2\n99\n1") is [@"D:\Api"], "Back and failed navigation retain the correct index.");
        check(Pick("") is null && Pick("\n") is [] && Pick("0\n1,4\n9") is null, "EOF cancels, blank skips and invalid numbers never select.");

        check(Pick("۱,۳") is [@"D:\Api", @"E:\Tools"] && Pick("1,1") is null, "Multi-select rejects duplicates and supports localized digits.");
        var shared = ProjectInspection.Combine([
            new("CompletedWithinScope", Enumerable.Range(1,64).Select(n => new WindowsExplicitDataText.Selection(@"D:\Api", $"{n}.json", InferenceInput.Json)).ToArray()),
            new("CompletedWithinScope", [new(@"E:\Tools", "config.json", InferenceInput.Json)])]);
        check(shared.Coverage == "CompletedWithinScope" && shared.Files.Count == 65 && shared.Files[1].Root == @"E:\Tools",
            "Projects retain all discovered files in round-robin order.");
        var json5Files = ProjectInspection.Select(@"D:\Api", (_, _, _) => new([
            new("config.JSON5", FileAttributes.Normal),
            new("hidden.json5", FileAttributes.Hidden),
            new("linked.json5", FileAttributes.ReparsePoint)], false), CancellationToken.None);
        check(json5Files.Coverage == "CompletedWithinScope" && json5Files.Files is [{ Name: "config.JSON5", Format: InferenceInput.Json }],
            "JSON5 selection retains existing visible scoped file boundaries.");
        var dockerFiles = ProjectInspection.Select(@"D:\Api", (_, _, _) => new([
            new("Dockerfile", FileAttributes.Normal), new("Dockerfile.dev", FileAttributes.Normal),
            new("worker.dockerfile", FileAttributes.Normal), new("Dockerfile.hidden", FileAttributes.Hidden),
            new("Dockerfile.link", FileAttributes.ReparsePoint)], false), CancellationToken.None);
        check(dockerFiles.Coverage == "CompletedWithinScope" && dockerFiles.Files.Count == 3 &&
            dockerFiles.Files.All(f => f.Format == InferenceInput.Text),
            "Dockerfile recognition does not bypass visible scoped project selection.");
        var scope = Guid.NewGuid();
        var limits = new DataMetadataBudget(3, 1, 2);
        var approvedRoots = new[] { @"D:\Owned" };
        var project = @"D:\Owned\App";
        var request = ProjectInspection.Request(scope, project, approvedRoots, limits);
        var now = DateTimeOffset.UtcNow;
        var grant = new EMI.Domain.OperationApproval(Guid.NewGuid(), request.Scope, request.Budget, now, now.AddMinutes(1));
        var authorizer = new EMI.Application.ScanOperationConsent(scope, [grant], TimeProvider.System);
        int reads = 0;
        ProjectInspection.Batch Provider(string folder, DataMetadataBudget budget, CancellationToken token)
        {
            reads++;
            check(folder == project && budget == limits, "Exact approved project bounds reach metadata provider");
            return new("CompletedWithinScope", []);
        }
        ProjectInspection.Batch Run(string folder, DataMetadataBudget budget) =>
            ProjectInspection.DiscoverAuthorizedCore(authorizer, scope, folder, approvedRoots, budget, default, Provider);
        check(Run(@"D:\Other", limits).Coverage == "ScopeRejected" &&
            Run(@"D:\Owned\Sibling", limits).Coverage == "MetadataConsentRequiresConsent" &&
            Run(project, limits with { Depth = 2 }).Coverage == "MetadataConsentRequiresConsent" &&
            Run(project, limits with { Entries = 4 }).Coverage == "MetadataConsentBudgetExceeded" && reads == 0,
            "Unapproved folders and expanded limits cannot call the project provider");
        check(Run(project, limits).Coverage == "CompletedWithinScope" &&
            Run(project, limits).Coverage == "MetadataConsentBudgetExceeded" && reads == 1,
            "Project metadata approval is cumulative and single-use");
        var orchestrationClock = new ProjectClock();
        var startsAt = orchestrationClock.GetUtcNow();
        var projectGrant = grant with { ApprovedAt = startsAt, ExpiresAt = startsAt.AddMinutes(3) };
        var firstConsent = new EMI.Application.ScanOperationConsent(scope, [projectGrant], orchestrationClock);
        var delayedConsent = new EMI.Application.ScanOperationConsent(scope, [projectGrant], orchestrationClock);
        var immediately = ProjectInspection.DiscoverAuthorizedCore(firstConsent, scope, project,
            approvedRoots, limits, default, Provider);
        orchestrationClock.Advance(TimeSpan.FromMinutes(3));
        var afterLongScan = ProjectInspection.DiscoverAuthorizedCore(delayedConsent, scope, project,
            approvedRoots, limits, default, Provider);
        check(immediately.Coverage == "CompletedWithinScope" &&
            afterLongScan.Coverage == "MetadataConsentOutsideApprovalWindow" && reads == 2,
            "Discovery can use a fresh grant before inventory collection, but cannot open the project after the original grant expires.");

        int calls = 0;
        var bounded = ProjectInspection.Select(project, (relative, cap, token) =>
        {
            calls++;
            check(relative == "" && cap == 3, "Reduced budget is applied before opening a directory");
            return new([new("nested", FileAttributes.Directory), new("config.json", FileAttributes.Normal),
                new("ignored.bin", FileAttributes.Normal)], false);
        }, default, limits);
        check(bounded.Coverage == "PartialCoverage" && bounded.Files.Count == 1 && calls == 1 &&
            bounded.Limits == (ProjectInspection.DiscoveryLimit.EntryBudget | ProjectInspection.DiscoveryLimit.Depth),
            "Depth and candidate limits preserve partial metadata without descending");
        var clock = new ProjectClock();
        int delayedCalls = 0;
        var timed = ProjectInspection.Select(project, (relative, cap, token) =>
        {
            delayedCalls++;
            clock.Advance(TimeSpan.FromSeconds(2));
            return new([new("nested", FileAttributes.Directory)], false);
        }, default, limits, clock);
        check(timed.Coverage == "PartialCoverage" && delayedCalls == 1 && timed.Files.Count == 0,
            "Project metadata deadline prevents subsequent reads and late result acceptance");
        check(timed.Limits == ProjectInspection.DiscoveryLimit.Time,
            "The discovery deadline is distinct from file or directory caps.");
        var childProblems = ProjectInspection.Select(project, (relative, _, _) => relative switch
        {
            "" => new([new("denied", FileAttributes.Directory), new("missing", FileAttributes.Directory),
                new("settings.json", FileAttributes.Normal)], false),
            "denied" => throw new UnauthorizedAccessException(),
            _ => throw new IOException()
        }, default);
        var cappedDirectory = ProjectInspection.Select(project, (_, _, _) => new([], true), default);
        var combined = ProjectInspection.Combine([childProblems, cappedDirectory]);
        check(childProblems.Files.Count == 1 && childProblems.Limits ==
                (ProjectInspection.DiscoveryLimit.ChildAccessDenied | ProjectInspection.DiscoveryLimit.ChildUnavailable) &&
            cappedDirectory.Limits == ProjectInspection.DiscoveryLimit.DirectoryCandidateLimit &&
            combined.Coverage == "PartialCoverage" && combined.Limits == (childProblems.Limits | cappedDirectory.Limits),
            "Directory cap, child denial and child unavailability are distinct and retain independent candidates.");
        var deniedRoot = ProjectInspection.Select(project, (_, _, _) => throw new UnauthorizedAccessException(), default);
        check(deniedRoot.Coverage == "AccessDenied" && deniedRoot.Limits == ProjectInspection.DiscoveryLimit.None,
            "A root denial is not mislabeled as partial child access.");
        var metadataRequest = WindowsDataMetadataInventory.Request(scope, project, limits);
        check(metadataRequest.Scope != request.Scope &&
            request.Scope.Operation == EMI.Domain.ScopedOperation.FileMetadata,
            "Project discovery cannot reuse general metadata or exact content approval");
        var roots = DataDrivePicker.SelectCandidates([
            (@"e:\", DriveType.Fixed), (@"C:\", DriveType.Fixed), (@"D:\", DriveType.Fixed),
            (@"Z:\", DriveType.Network), (@"F:\", DriveType.Removable), (@"E:\", DriveType.Fixed),
            (@"X:\folder", DriveType.Fixed)], @"c:\");
        check(roots.SequenceEqual([@"D:\", @"E:\"]) &&
            DataDrivePicker.SelectCandidates([(@"D:\", DriveType.Fixed)], null).Length == 0,
            "The drive picker only lists sorted, unique fixed roots and fails closed if the Windows drive is unknown.");
        var selected = new List<string>();
        check(DataDrivePicker.TryAdd("2,1", roots, selected) && selected.SequenceEqual([@"E:\", @"D:\"]),
            "A comma-separated choice resolves the exact displayed numbers.");
        check(!DataDrivePicker.TryAdd("1", roots, selected) &&
            !DataDrivePicker.TryAdd("1,3", roots, selected) &&
            !DataDrivePicker.TryAdd(@"D:\Sites", roots, selected) && selected.Count == 2,
            "Duplicate, invalid, and overlapping selections are rejected without adding any roots.");
        check(DataDrivePicker.TryAdd(@"G:\Sites With Spaces", roots, selected) && selected.Count == 3 &&
            DataDrivePicker.TryAdd(@"H:\Sites", roots, selected) &&
            !DataDrivePicker.TryAdd(@"I:\Sites", roots, selected) && selected.Count == 4,
            "An explicit folder remains supported and the existing four-root limit is maintained.");
    }

    private sealed class ProjectClock : TimeProvider
    {
        private long ticks;
        public override long TimestampFrequency => TimeSpan.TicksPerSecond;
        public override long GetTimestamp() => ticks;
        public override DateTimeOffset GetUtcNow() => DateTimeOffset.UnixEpoch.AddTicks(ticks);
        public void Advance(TimeSpan duration) => ticks += duration.Ticks;
    }
}
