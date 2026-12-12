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
}
