using System.Globalization;
using EMI.Application;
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
                  7. Inspect a data drive      Module 19; explicit metadata-only scope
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
                    await ConfirmDataInventoryAsync(runCommand);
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

    private static string[]? ReadDataRoots()
    {
        var selection = new List<string>();
        for (int i = 0; i < WindowsDataMetadataInventory.MaximumRoots; i++)
        {
            Console.Write("Data drive or folder (blank to finish): ");
            string? path = Console.ReadLine()?.Trim();
            if (path is null) return null;
            if (path.Length == 0) break;
            selection.Add("--data-root");
            selection.Add(path);
        }
        return selection.ToArray();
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
