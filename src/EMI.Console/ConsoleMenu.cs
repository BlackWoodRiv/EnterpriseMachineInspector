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

        Console.WriteLine("Review the batch. File numbers match the HTML report. Only normalized findings are exported.");
        for (int i = 0; i < files.Count; i++)
            Console.WriteLine(FormattableString.Invariant($"  Selected file {i + 1}: {files[i]}"));
        Console.Write("Check all listed files in this scan? [y/N]: ");
        var consent = Console.ReadLine();
        if (consent is null) return null;
        if (!string.Equals(consent.Trim(), "y", StringComparison.OrdinalIgnoreCase))
        {
            Console.WriteLine("No content checks approved. Full scan can continue with metadata only.");
            return [];
        }

        return [.. files.Select(file => file[..file.LastIndexOf('\\')]).Distinct(StringComparer.Ordinal)
                .SelectMany(folder => new[] { "--data-config-folder", folder }),
            .. files.SelectMany(file => new[] { "--data-config-file", file }), "--confirm-data-config-files"];
    }

    private static async Task ConfirmAndScanAsync(Func<string[], bool, Task<int>> runCommand, string[] selection)
    {
        if (await runCommand(["plan", .. selection], true) != 0)
            return;

        bool includeData = false;
        if (selection is ["--profile", "full"])
        {
            ConsoleTheme.WriteLine("Full scan covers the catalog, not the entire disk or every system capability.", ConsoleColor.Yellow);
            Console.WriteLine("Module 19 | Optional recursive inventory on non-Windows data roots. Leave blank to skip.");
            Console.WriteLine(FormattableString.Invariant(
                $"Up to {WindowsDataMetadataInventory.MaximumEntries:N0} entries and {WindowsDataMetadataInventory.MaximumDepth} levels per root. Content checks require a separate file list."));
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
