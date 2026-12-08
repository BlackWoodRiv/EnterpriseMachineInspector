using EMI.Application;

internal static class ConsoleMenu
{
    internal static async Task<int> RunAsync(Func<string[], bool, Task<int>> runCommand)
    {
        while (true)
        {
            Console.WriteLine("""

                Enterprise Machine Inspector
                  1. Scan a profile
                  2. Scan selected modules
                  3. Preview a profile
                  4. List modules and availability
                  5. Check local permissions
                  6. Validate an existing report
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
                    await runCommand(["modules"], true);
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
                    Console.WriteLine("Choose a numbered option.");
                    break;
            }
        }
    }

    private static string? ReadProfile()
    {
        Console.WriteLine(string.Join(", ", Catalog.NamedProfiles));
        Console.Write("Profile (Enter for quick): ");
        var input = Console.ReadLine();
        if (input is null)
            return null;

        string profile = input.Trim().ToLowerInvariant();
        if (profile.Length == 0)
            return "quick";
        if (Catalog.IsNamedProfile(profile))
            return profile;

        Console.WriteLine("Unknown profile.");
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

    private static async Task ConfirmAndScanAsync(Func<string[], bool, Task<int>> runCommand, string[] selection)
    {
        if (await runCommand(["plan", .. selection], true) != 0)
            return;

        Console.Write("Start this local read-only scan? [y/N]: ");
        if (!string.Equals(Console.ReadLine()?.Trim(), "y", StringComparison.OrdinalIgnoreCase))
            return;

        Console.Write("Existing output directory (Enter for the default): ");
        var output = Console.ReadLine()?.Trim();
        if (output is null)
            return;

        await runCommand(output.Length == 0 ? ["scan", .. selection] : ["scan", .. selection, "--output", output],
            true);
    }
}
