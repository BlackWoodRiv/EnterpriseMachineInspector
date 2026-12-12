using System.Globalization;
using EMI.Application;
using EMI.Domain;
using EMI.Infrastructure.Windows.Collectors;

internal static class ConsoleMenu
{
    internal static async Task<int> RunAsync(Func<string[], bool, Task<int>> runCommand)
    {
        while (true)
        {
            WriteHome();
            switch (Console.ReadLine()?.Trim())
            {
                case null or "0":
                    return 0;
                case "1":
                    if (ReadProfile() is string scanProfile)
                        await ConfirmAndScanAsync(runCommand, ["--profile", scanProfile]);
                    break;
                case "2":
                    await runCommand(["modules"], true);
                    if (ReadModules() is string[] modules)
                        await ConfirmAndScanAsync(runCommand, modules);
                    break;
                case "3":
                    if (ReadProfile() is string previewProfile)
                        await runCommand(["plan", "--profile", previewProfile], true);
                    break;
                case "4":
                    if (!ModuleProgressMenu.Show())
                        return 0;
                    break;
                case "5":
                    await runCommand(["permissions"], true);
                    break;
                case "6":
                    Console.Write("Report directory (blank to cancel): ");
                    if (Console.ReadLine()?.Trim() is { Length: > 0 } reportPath)
                        await runCommand(["validate", "--report", reportPath], true);
                    break;
                default:
                    ConsoleTheme.WriteLine("Choose a numbered option.", ConsoleColor.Yellow);
                    break;
            }
        }
    }

    private static void WriteHome()
    {
        Console.WriteLine();
        ConsoleTheme.WriteLine("EMI | Enterprise Machine Inspector", ConsoleColor.Cyan);
        Console.WriteLine("Read-only Windows inventory. Offline reports.\n");
        Console.WriteLine("Scan");
        ConsoleTheme.WriteLine("  1. Quick / Full scan", ConsoleColor.Green);
        Console.WriteLine("""
              2. Scan selected modules
              3. Preview a profile

            Tools
              4. Module delivery progress
              5. Check local permissions
              6. Validate a report

              0. Exit
            """);
        Console.Write("Select an option: ");
    }

    private static string? ReadProfile()
    {
        string[] profiles = ["quick", "full", .. Catalog.NamedProfiles.Where(profile => profile is not ("quick" or "full"))];
        Console.WriteLine();
        ConsoleTheme.WriteLine("Scan profiles", ConsoleColor.Cyan);
        for (int i = 0; i < profiles.Length; i++)
        {
            string profile = profiles[i];
            string title = profile switch
            {
                "quick" => "Quick inventory",
                "full" => "Full scan",
                "deep" => "Deep profile",
                _ => CultureInfo.InvariantCulture.TextInfo.ToTitleCase(profile) + " profile"
            };
            string row = FormattableString.Invariant($"  {i + 1,2}. {title,-17} {Catalog.ForProfile(profile).Count,2} modules");
            if (profile is "quick" or "full") ConsoleTheme.WriteLine(row, ConsoleColor.Green);
            else Console.WriteLine(row);
        }
        Console.WriteLine("Full: all 40 catalog modules; extra data scope requires consent.");
        Console.Write("Profile number (Enter for quick, 0 to cancel): ");
        var input = Console.ReadLine()?.Trim();
        if (input is null or "0") return null;
        if (input.Length == 0) return "quick";
        if (int.TryParse(input, NumberStyles.None, CultureInfo.InvariantCulture, out int index) &&
            index > 0 && index <= profiles.Length)
            return profiles[index - 1];
        Console.WriteLine("Choose the number shown beside a profile.");
        return null;
    }

    private static string[]? ReadModules()
    {
        Console.Write("Module IDs, separated by spaces or commas (blank to cancel): ");
        var ids = Console.ReadLine()?.Split([' ', ',', '\t'], StringSplitOptions.RemoveEmptyEntries);
        if (ids is not { Length: > 0 })
            return null;
        if (ids.Any(id => !Catalog.All.Any(module => module.Id == id)))
        {
            Console.WriteLine("Enter module IDs from the list.");
            return null;
        }

        return ids.SelectMany(id => new[] { "--module", id }).ToArray();
    }

    private static string[]? ReadDataRoots()
    {
        var candidates = DataDrivePicker.ReadCandidates();
        if (candidates.Length > 0)
        {
            Console.WriteLine("Local fixed-drive candidates (Windows system drive omitted):");
            for (int i = 0; i < candidates.Length; i++)
                Console.WriteLine(FormattableString.Invariant($"  {i + 1}. {candidates[i]}"));
            Console.WriteLine("Enter drive numbers separated by commas (e.g. 1,3), or type a full folder path.");
        }
        var selected = new List<string>();
        while (selected.Count < WindowsDataMetadataInventory.MaximumRoots)
        {
            Console.Write("Data drive or folder (blank to finish): ");
            string? input = Console.ReadLine()?.Trim();
            if (input is null) return null;
            if (input.Length == 0) break;
            if (!DataDrivePicker.TryAdd(input, candidates, selected))
                Console.WriteLine("Choose listed numbers or enter a valid, non-overlapping local path (maximum four roots).");
        }
        if (selected.Count > 0)
            Console.WriteLine("Selected for metadata-only inspection: " + string.Join(", ", selected));
        return selected.SelectMany(root => new[] { "--data-root", root }).ToArray();
    }

    internal static string[]? ReadProjectFolders(string[] roots, Func<string, ProjectInspection.FolderList> list,
        TextReader input, TextWriter output)
    {
        var history = new Stack<string[]>();
        var choices = new List<string>();
        foreach (var root in roots)
        {
            if (ProjectInspection.InScope(root, roots)) choices.Add(root);
            choices.AddRange(Children(root));
        }
        string[] current = choices.ToArray();
        while (true)
        {
            output.WriteLine("Project folders: select up to four by number (1,3), +number opens subfolders, 0 goes back.");
            for (int i = 0; i < current.Length; i++)
                output.WriteLine(FormattableString.Invariant($"  {i + 1}. {current[i]}"));
            if (current.Length == 0) output.WriteLine("No folders listed. Enter a full path or go back.");
            while (true)
            {
                output.Write("Project folder under a selected root (number or full path, blank for metadata only): ");
                var value = input.ReadLine()?.Trim();
                if (value is null) return null;
                if (value.Length == 0) return [];
                var digits = new string(value.Select(c => c switch
                {
                    >= '۰' and <= '۹' => (char)('0' + c - '۰'),
                    >= '٠' and <= '٩' => (char)('0' + c - '٠'),
                    _ => c
                }).ToArray());
                if (digits == "0" && history.TryPop(out var previous))
                {
                    current = previous;
                    break;
                }
                if (digits.Length > 0 && char.IsAsciiDigit(digits[0]) && digits.Contains(','))
                {
                    var picked = new List<string>();
                    if (DataDrivePicker.TryAdd(digits, current, picked)) return picked.ToArray();
                    output.WriteLine("Choose up to four distinct, non-overlapping folder numbers.");
                    continue;
                }
                bool browse = digits.StartsWith('+');
                if (int.TryParse(digits.AsSpan(browse ? 1 : 0), NumberStyles.None, CultureInfo.InvariantCulture,
                        out int index) && index >= 1 && index <= current.Length)
                {
                    string selected = current[index - 1];
                    if (!browse) return [selected];
                    var children = Children(selected);
                    if (children.Length == 0)
                    {
                        output.WriteLine("No subfolders listed. The current numbers still apply.");
                        continue;
                    }
                    history.Push(current);
                    current = children;
                    break;
                }
                if (WindowsDataMetadataInventory.TryNormalizeRoot(value.Trim('"'), out var folder) &&
                    ProjectInspection.InScope(folder, roots)) return [folder];
                output.WriteLine("Choose a project directory inside a selected root by number or path.");
            }
        }

        string[] Children(string parent)
        {
            var result = list(parent);
            if (result.Unavailable) output.WriteLine("Cannot list folders under " + parent);
            if (result.Limited) output.WriteLine("Partial list under " + parent + ". Enter a full path for missing folders.");
            return result.Paths.Where(path => ProjectInspection.InScope(path, roots)).ToArray();
        }
    }

    private static async Task ConfirmAndScanAsync(Func<string[], bool, Task<int>> runCommand, string[] selection)
    {
        if (await runCommand(["plan", .. selection], true) != 0)
            return;

        bool includeData = false;
        if (selection is ["--profile", "full"])
        {
            ConsoleTheme.WriteLine("Full scan covers the catalog, not the entire disk or every system capability.", ConsoleColor.Yellow);
            Console.WriteLine("Module 19 | Selected roots will list folder names for the picker. Leave blank to skip.");
            Console.WriteLine(FormattableString.Invariant(
                $"Up to {WindowsDataMetadataInventory.MaximumEntries:N0} entries and {WindowsDataMetadataInventory.MaximumDepth} levels per root. Optional project discovery collects metadata only."));
            var roots = ReadDataRoots();
            if (roots is null) return;
            if (roots.Length > 0)
            {
                selection = [.. selection, .. roots];
                if (await runCommand(["scan", .. selection, "--dry-run"], true) != 0) return;
                includeData = true;
                Console.WriteLine("Optional project discovery lists metadata only; it does not read discovered file contents.");
                Console.WriteLine(FormattableString.Invariant(
                    $"Each separately selected project has its own cap of {WindowsDataMetadataInventory.MaximumEntries} entries, {WindowsDataMetadataInventory.MaximumDepth} levels and {WindowsDataMetadataInventory.MaximumTraversalSeconds} seconds."));
                Console.Write("Allow a bounded folder picker within the selected roots? [y/N]: ");
                if (string.Equals(Console.ReadLine()?.Trim(), "y", StringComparison.OrdinalIgnoreCase))
                {
                    var approvedRoots = roots.Where((_, i) => i % 2 == 1).ToArray();
                    int remainingPickerCalls = 16;
                    var pickerStart = TimeProvider.System.GetTimestamp();
                    var folders = ReadProjectFolders(approvedRoots, folder =>
                        remainingPickerCalls-- > 0 &&
                        TimeProvider.System.GetElapsedTime(pickerStart) < TimeSpan.FromSeconds(30) &&
                        approvedRoots.Any(root => folder == root || ProjectInspection.InScope(folder, [root]))
                            ? ProjectInspection.ListFolders(folder) : new([], Unavailable: true),
                        Console.In, Console.Out);
                    if (folders is null) return;
                    foreach (var folder in folders)
                    {
                        Console.WriteLine("Project metadata scope: " + folder);
                        selection = [.. selection, "--interactive-project", folder];
                    }
                }
            }
        }
        Console.WriteLine("Report location: " + AppContext.BaseDirectory + "EMI-<scan-id>");
        Console.Write("Start this local read-only scan? [y/N]: ");
        if (!string.Equals(Console.ReadLine()?.Trim(), "y", StringComparison.OrdinalIgnoreCase))
            return;

        if (includeData) selection = [.. selection, "--confirm-data-metadata"];
        await runCommand(["scan", .. selection], true);
    }
}
