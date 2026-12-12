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
        string? Pick(string input) => ConsoleMenu.ReadProjectFolder([@"D:\", @"E:\"], root => root switch
        {
            @"D:\" => folders,
            @"D:\Api" => new([@"D:\Api\Shop"]),
            @"E:\" => new([@"E:\Tools"]),
            _ => new([], Unavailable: true)
        }, new StringReader(input), TextWriter.Null);
        check(Pick("۳") == @"E:\Tools" && Pick("+۱\n١") == @"D:\Api\Shop", "Numbering spans drives and supports Persian and Arabic digits.");
        check(Pick("+1\n0\n2") == @"D:\Zed" && Pick("+2\n99\n1") == @"D:\Api", "Back and failed navigation retain the correct index.");
        check(Pick("") is null && Pick("\n") == "" && Pick("0\n1,2\n9") is null, "EOF cancels, blank skips and invalid numbers never select.");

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
