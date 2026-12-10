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
            ConsoleTheme.WriteLine(ConsoleTheme.Decorated ? "╔════════════════════════════════════════════════════════╗" : "+--------------------------------------------------------+", ConsoleColor.Cyan);
            ConsoleTheme.WriteLine("  EMI  |  Enterprise Machine Inspector", ConsoleColor.Cyan);
            Console.WriteLine("  Local Windows inventory · Read-only collection · Offline reports");
            ConsoleTheme.WriteLine(ConsoleTheme.Decorated ? "╚════════════════════════════════════════════════════════╝" : "+--------------------------------------------------------+", ConsoleColor.Cyan);
            ConsoleTheme.WriteLine("  SCAN AND PREVIEW", ConsoleColor.Yellow);
            Console.WriteLine("""
                  1. Scan a profile            Choose from numbered profiles
                  2. Scan selected modules     Preview and confirm a custom scope
                  3. Preview a profile         Show the scope without scanning
                """);
            ConsoleTheme.WriteLine("  INSPECT", ConsoleColor.Yellow);
            Console.WriteLine("""
                  4. Module delivery progress  Show evidence across all 40 modules
                  5. Check local permissions   Show current access and capabilities
                  7. Files & folders           Choose inventory or text content checks
                  8. Check selected text files  Choose project folders and confirm exact files
                """);
            ConsoleTheme.WriteLine("  SAVED REPORTS", ConsoleColor.Yellow);
            Console.WriteLine("""
                  6. Validate an existing report  Check the saved files and hashes
                  0. Exit
                """);
            Console.Write("Select an option: ");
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
                case "7":
                    await InspectFilesAndFoldersAsync(runCommand);
                    break;
                case "8":
                    await ConfirmSelectedTextAsync(runCommand);
                    break;
                default:
                    Console.WriteLine("Choose a numbered option.");
                    break;
            }
        }
    }

    private static string? ReadProfile()
    {
        string[] profiles = ["quick", "full", .. Catalog.NamedProfiles.Where(profile => profile is not ("quick" or "full"))];
        ConsoleTheme.WriteLine("SCAN PROFILES", ConsoleColor.Cyan);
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
            ConsoleTheme.WriteLine(FormattableString.Invariant(
                $"  {i + 1,2}. {title,-21} {Catalog.ForProfile(profile).Count,2} modules"),
                profile == "full" ? ConsoleColor.Yellow : ConsoleColor.Cyan);
        }
        Console.WriteLine("Full scan selects all 40 catalog modules. It runs available read-only collectors and labels unsupported or denied coverage.");
        Console.WriteLine("Full can include the data roots you explicitly select and confirm. It does not enable network probes or extra permissions.");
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

    private static async Task InspectFilesAndFoldersAsync(Func<string[], bool, Task<int>> runCommand)
    {
        while (true)
        {
            ConsoleTheme.WriteLine("FILES & FOLDERS · MODULE 19", ConsoleColor.Cyan);
            Console.WriteLine("  1. Inventory a drive or folder   Counts and file types only; no contents");
            Console.WriteLine("  2. Check text file contents      Enter project folders and confirm exact JSON, TXT or CONFIG files");
            Console.WriteLine("  0. Back");
            Console.Write("Inspection type: ");
            switch (Console.ReadLine()?.Trim())
            {
                case "1":
                    await ConfirmDataInventoryAsync(runCommand);
                    return;
                case "2":
                    await ConfirmSelectedTextAsync(runCommand);
                    return;
                case null or "" or "0":
                    return;
                default:
                    Console.WriteLine("Choose 1 for inventory, 2 for content checks, or 0 to go back.");
                    break;
            }
        }
    }

    private static async Task ConfirmDataInventoryAsync(Func<string[], bool, Task<int>> runCommand)
    {
        Console.WriteLine(FormattableString.Invariant(
            $"Module 19 - Data drive inspection: {WindowsDataMetadataInventory.MaximumEntries:N0} entries and {WindowsDataMetadataInventory.MaximumDepth} levels at most per selected root."));
        Console.WriteLine("Windows volume, links and protected folders are excluded. File contents are never opened.");
        string[]? roots = ReadDataRoots();
        if (roots is not { Length: > 0 }) return;
        string[] selection = ["--module", "19", .. roots];
        if (await runCommand(["scan", .. selection, "--dry-run"], true) != 0)
            return;
        Console.Write("Start metadata-only inspection of these data roots? [y/N]: ");
        if (!string.Equals(Console.ReadLine()?.Trim(), "y", StringComparison.OrdinalIgnoreCase))
            return;
        Console.Write("Existing output directory (Enter for the default): ");
        string? output = Console.ReadLine()?.Trim();
        if (output is null) return;
        await runCommand(output.Length == 0
            ? ["scan", .. selection, "--confirm-data-metadata"]
            : ["scan", .. selection, "--confirm-data-metadata", "--output", output], true);
    }

    private static async Task ConfirmSelectedTextAsync(Func<string[], bool, Task<int>> runCommand)
    {
        Console.WriteLine(FormattableString.Invariant(
            $"Enter up to {WindowsExplicitDataText.MaximumFolders} project folders, not entire drives. Only exact files entered below are read."));
        var folders = new List<string>();
        while (true)
        {
            Console.Write("Project folder (blank to finish): ");
            var input = Console.ReadLine()?.Trim();
            if (input is null) return;
            if (input.Length == 0) break;
            if (folders.Count >= WindowsExplicitDataText.MaximumFolders)
            {
                Console.WriteLine("Folder limit reached. Press Enter to continue or close the prompt to cancel.");
                continue;
            }
            if (!WindowsDataMetadataInventory.TryNormalizeRoot(input, out var folder) || folder.Length <= 3 ||
                folders.Contains(folder, StringComparer.OrdinalIgnoreCase))
            {
                Console.WriteLine("Enter a distinct, complete project folder path, not a drive letter.");
                continue;
            }
            folders.Add(folder);
        }
        if (folders.Count == 0) return;
        List<string> selection = ["--module", "19", .. folders.SelectMany(folder => new[] { "--data-config-folder", folder })];
        var files = new List<string>();
        for (int i = 0; i < WindowsExplicitDataText.MaximumFiles; i++)
        {
            Console.Write("Full path of an exact text file (blank to finish): ");
            var path = Console.ReadLine()?.Trim();
            if (path is null) return;
            if (path.Length == 0) break;
            files.Add(path);
            selection.Add("--data-config-file");
            selection.Add(path);
        }
        if (files.Count == 0)
        {
            Console.WriteLine("No files selected. No contents were checked.");
            return;
        }
        selection.Add("--confirm-data-config-files");
        if (await runCommand(["scan", .. selection, "--dry-run"], true) != 0) return;

        Console.WriteLine(FormattableString.Invariant(
            $"Only these file contents will be checked (up to {WindowsExplicitDataText.MaximumFiles} files, maximum {ExplicitTextSelectionLimits.MaximumFileBytes / 1024} KiB each):"));
        foreach (var file in files) Console.WriteLine("  " + file);
        Console.Write("Read these exact files and include only normalized criterion results? [y/N]: ");
        if (!string.Equals(Console.ReadLine()?.Trim(), "y", StringComparison.OrdinalIgnoreCase)) return;
        Console.Write("Existing output directory (Enter for the default): ");
        var output = Console.ReadLine()?.Trim();
        if (output is null) return;
        await runCommand(output.Length == 0 ? ["scan", .. selection] : ["scan", .. selection, "--output", output], true);
    }

    private static string[]? ReadDataRoots()
    {
        var candidates = DataDrivePicker.ReadCandidates();
        if (candidates.Length > 0)
        {
            Console.WriteLine("Local fixed-drive candidates (Windows system drive omitted):");
            for (int i = 0; i < candidates.Length; i++)
                ConsoleTheme.WriteLine(FormattableString.Invariant($"  {i + 1}. {candidates[i]}"), ConsoleColor.Cyan);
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

    private static string[]? ReadFullTextBatch(string[] rootArguments)
    {
        if (rootArguments.Length == 0) return [];
        var roots = rootArguments.Where((_, index) => index % 2 == 1)
            .Select(root => root.TrimEnd('\\') + "\\").ToArray();
        Console.WriteLine("Optional text checks: select files in Explorer, use Copy as path, and paste the list here.");
        Console.WriteLine("Only exact eligible files under the selected data roots will be read after confirmation.");
        var files = new List<string>();
        var folders = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        while (true)
        {
            Console.Write("Paste file paths (blank line to finish): ");
            string? path = Console.ReadLine()?.Trim();
            if (path is null) return null;
            if (path.Length == 0) break;
            if (path.Length > 1 && path[0] == '"' && path[^1] == '"') path = path[1..^1];
            if (files.Count >= WindowsExplicitDataText.MaximumFiles)
            {
                Console.WriteLine("File limit reached. Press Enter to continue; further paths are ignored.");
                continue;
            }
            if (path.EndsWith('\\') || !WindowsDataMetadataInventory.TryNormalizeRoot(path, out var full) ||
                !roots.Any(root => full.StartsWith(root, StringComparison.OrdinalIgnoreCase)))
            {
                Console.WriteLine("Skipped: enter an exact file path under one of the selected roots.");
                continue;
            }
            var parent = full[..full.LastIndexOf('\\')];
            if (!WindowsExplicitDataText.TrySelect(full, [parent], out _) ||
                files.Contains(full, StringComparer.OrdinalIgnoreCase))
            {
                Console.WriteLine("Skipped: expected a distinct supported text file in a project folder, not at a drive root.");
                continue;
            }
            if (folders.TryGetValue(parent, out var existing) && !string.Equals(existing, parent, StringComparison.Ordinal))
            {
                Console.WriteLine("Skipped: use the same path spelling for files in the same project folder.");
                continue;
            }
            folders.Add(parent);
            files.Add(full);
        }
        if (files.Count == 0) return [];

        var approved = new List<string>();
        foreach (var file in files)
        {
            Console.WriteLine("File: " + file);
            Console.Write("Read this exact file and add normalized results? [y/N]: ");
            var consent = Console.ReadLine()?.Trim();
            if (consent is null) return null;
            if (string.Equals(consent, "y", StringComparison.OrdinalIgnoreCase))
                approved.Add(file);
        }
        if (approved.Count == 0)
        {
            Console.WriteLine("No content checks approved. Full scan can continue with metadata only.");
            return [];
        }

        Console.WriteLine("Match these numbers to the selected-file rows in the HTML report:");
        for (int i = 0; i < approved.Count; i++)
            Console.WriteLine(FormattableString.Invariant($"  Selected file {i + 1}: {approved[i]}"));
        return [.. approved.Select(file => file[..file.LastIndexOf('\\')]).Distinct(StringComparer.Ordinal)
                .SelectMany(folder => new[] { "--data-config-folder", folder }),
            .. approved.SelectMany(file => new[] { "--data-config-file", file }), "--confirm-data-config-files"];
    }

    private static async Task ConfirmAndScanAsync(Func<string[], bool, Task<int>> runCommand, string[] selection)
    {
        if (await runCommand(["plan", .. selection], true) != 0)
            return;

        bool includeData = false;
        if (selection is ["--profile", "full"])
        {
            ConsoleTheme.WriteLine("Full scan covers the catalog, not the entire disk or every system capability.", ConsoleColor.Yellow);
            Console.WriteLine("Optional file and folder inventory: only selected non-Windows data roots; no contents. Leave blank to skip.");
            var roots = ReadDataRoots();
            if (roots is null) return;
            if (roots.Length > 0)
            {
                selection = [.. selection, .. roots];
                if (await runCommand(["scan", .. selection, "--dry-run"], true) != 0) return;
                includeData = true;
                Console.WriteLine("Confirming below includes metadata-only inventory of those selected roots in this Full scan.");
                var textBatch = ReadFullTextBatch(roots);
                if (textBatch is null) return;
                if (textBatch.Length > 0)
                {
                    selection = [.. selection, .. textBatch];
                    if (await runCommand(["scan", .. selection, "--dry-run"], true) != 0) return;
                }
            }
        }
        Console.Write("Start this local read-only scan? [y/N]: ");
        if (!string.Equals(Console.ReadLine()?.Trim(), "y", StringComparison.OrdinalIgnoreCase))
            return;

        Console.Write("Existing output directory (Enter for the default): ");
        var output = Console.ReadLine()?.Trim();
        if (output is null)
            return;

        if (includeData) selection = [.. selection, "--confirm-data-metadata"];
        await runCommand(output.Length == 0 ? ["scan", .. selection] : ["scan", .. selection, "--output", output],
            true);
    }
}
