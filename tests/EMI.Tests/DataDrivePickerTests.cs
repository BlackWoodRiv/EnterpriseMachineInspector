internal static class DataDrivePickerTests
{
    internal static void Run(Action<bool, string> check)
    {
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
