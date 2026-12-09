using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using EMI.Application;
using EMI.Domain;
using EMI.Infrastructure.Windows;
using EMI.Reporting;

bool isTerminal = !Console.IsInputRedirected && !Console.IsOutputRedirected;
if (args is ["menu"] || (args.Length == 0 && isTerminal))
{
    if (!isTerminal)
    {
        Console.Error.WriteLine("The menu requires an interactive console. Run emi --help for scriptable commands.");
        return 2;
    }

    return await ConsoleMenu.RunAsync(RunCommandAsync);
}
return await RunCommandAsync(args, false);

static async Task<int> RunCommandAsync(string[] args, bool interactive)
{
    const string help = """
    Enterprise Machine Inspector 0.1.0

      emi menu
      emi modules [--profile NAME]
      emi plan [--profile NAME | --module ID ...]
      emi scan [--profile NAME | --module ID ...] [--output EXISTING_LOCAL_DIRECTORY] [--dry-run]
      emi validate --report DIRECTORY
      emi compare --baseline DIRECTORY --current DIRECTORY --confirm-same-machine [--summary-only]
      emi permissions [--json]
      emi version

    Scans collect local Windows metadata only. Reports are written to a new private directory
    under the selected output directory or the current user's Local Application Data directory.
    Plan and dry-run print the selected scope without reading Windows inventory.
    Use --module ID for a custom selection.
    Profiles select modules. They do not enable additional collection permissions.
    """;

    if (args.Length == 0 || args is ["--help"] or ["-h"])
    {
        Console.WriteLine(help);
        Console.WriteLine($"Profiles: {string.Join(", ", Catalog.NamedProfiles)}.");
        return 0;
    }
    if (args is ["version"])
    {
        Console.WriteLine("0.1.0");
        return 0;
    }

    if (args[0] == "validate")
    {
        if (args is not ["validate", "--report", var reportPath] || string.IsNullOrWhiteSpace(reportPath))
            return InvalidArguments();

        ReportValidation validation;
        try
        {
            validation = ReportValidator.Validate(ReportDirectory(reportPath));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or
            System.Security.SecurityException or NotSupportedException)
        {
            validation = new ReportValidation(false, "InvalidReportDirectory");
        }
        Console.WriteLine(interactive ? $"Report integrity: {validation.Code}" :
            JsonSerializer.Serialize(validation, ReportWriter.Json));
        return validation.Valid ? 0 : 4;
    }

    if (args[0] == "compare")
        return CompareReports(args);

    string command = args[0];
    var registry = new CollectorRegistry(WindowsInventory.CreateCollectors());
    if (command == "permissions" && args.Length <= 2 && (args.Length == 1 || args[1] == "--json"))
    {
        if (!OperatingSystem.IsWindows())
            return UnsupportedPlatform();
        var descriptor = Catalog.All.Single(module => module.Id == "01");
        var report = await new Scanner(registry, TimeProvider.System).ScanAsync(
            MachineId(), "permissions", [descriptor], default);
        var context = report.Runs[0].Result;
        if (interactive)
        {
            foreach (var observation in context.Observations)
                Console.WriteLine($"{observation.Field}: {observation.Value ?? observation.ValueStatus}");
            Console.WriteLine(context.Coverage);
        }
        else
        {
            Console.WriteLine(JsonSerializer.Serialize(context, ReportWriter.Json));
        }
        return report.Status == RunStatus.Success ? 0 : 1;
    }

    if (command is not ("scan" or "plan" or "modules"))
        return InvalidArguments();

    string? profile = null;
    string? output = null;
    bool dryRun = false;
    var modules = new List<string>();
    for (int i = 1; i < args.Length; i++)
    {
        switch (args[i])
        {
            case "--profile" when profile is null && i + 1 < args.Length:
                profile = args[++i].ToLowerInvariant();
                break;
            case "--module" when command != "modules" && i + 1 < args.Length:
                modules.Add(args[++i]);
                break;
            case "--output" when command == "scan" && output is null && i + 1 < args.Length:
                output = args[++i];
                break;
            case "--dry-run" when command == "scan" && !dryRun:
                dryRun = true;
                break;
            default:
                return InvalidArguments();
        }
    }

    if ((profile is not null && (!Catalog.IsNamedProfile(profile) || modules.Count > 0)) ||
        modules.Any(id => !Catalog.All.Any(module => module.Id == id)))
        return InvalidArguments();

    var selectedProfile = profile ?? (modules.Count > 0 ? "custom" : command == "modules" ? "full" : "quick");
    var plan = selectedProfile == "custom"
        ? Catalog.All.Where(module => modules.Contains(module.Id)).ToArray()
        : Catalog.ForProfile(selectedProfile);

    if (command != "scan" || dryRun)
    {
        var availability = plan.Select(module =>
        {
            var registered = registry.Find(module.Id);
            var descriptor = registered?.Descriptor ?? module;
            return new
            {
                descriptor.Id, descriptor.Name, descriptor.Version,
                availability = registered is null ? "NotSupported" : "Partial"
            };
        });
        if (interactive)
        {
            foreach (var item in availability)
                Console.WriteLine($"  {item.Id}  {item.Name,-32} {item.availability}");
        }
        else
        {
            Console.WriteLine(JsonSerializer.Serialize(availability, ReportWriter.Json));
        }
        return 0;
    }

    if (!OperatingSystem.IsWindows())
        return UnsupportedPlatform();

    using var cancellation = new CancellationTokenSource();
    ConsoleCancelEventHandler handler = (_, eventArgs) =>
    {
        eventArgs.Cancel = !cancellation.IsCancellationRequested;
        cancellation.Cancel();
    };
    Console.CancelKeyPress += handler;
    try
    {
        var parent = ValidateOutputParent(output ?? Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData));
        var scanner = new Scanner(registry, TimeProvider.System);
        var report = await scanner.ScanAsync(MachineId(), selectedProfile, plan, cancellation.Token);
        var destination = CreatePrivateDirectory(parent, report.ScanId);
        ReportWriter.Write(report, destination);
        if (interactive)
        {
            Console.WriteLine($"Scan status: {report.Status}");
            Console.WriteLine($"Report: {destination.FullName}");
        }
        else
        {
            Console.WriteLine(JsonSerializer.Serialize(new
            {
                report.ScanId, report.Status, output = destination.FullName
            }, ReportWriter.Json));
        }
        return cancellation.IsCancellationRequested ? 130 : report.Status == RunStatus.Success ? 0 : 1;
    }
    catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or
        System.Security.SecurityException or NotSupportedException)
    {
        Console.Error.WriteLine("Could not write the report to a private local directory.");
        return 4;
    }
    finally
    {
        Console.CancelKeyPress -= handler;
    }
}

static int CompareReports(string[] args)
{
    string? baselinePath = null;
    string? currentPath = null;
    bool sameMachineConfirmed = false;
    bool summaryOnly = false;
    for (int i = 1; i < args.Length; i++)
    {
        switch (args[i])
        {
            case "--baseline" when baselinePath is null && i + 1 < args.Length:
                baselinePath = args[++i];
                break;
            case "--current" when currentPath is null && i + 1 < args.Length:
                currentPath = args[++i];
                break;
            case "--confirm-same-machine" when !sameMachineConfirmed:
                sameMachineConfirmed = true;
                break;
            case "--summary-only" when !summaryOnly:
                summaryOnly = true;
                break;
            default:
                return InvalidArguments();
        }
    }

    if (!sameMachineConfirmed || string.IsNullOrWhiteSpace(baselinePath) || string.IsNullOrWhiteSpace(currentPath))
        return InvalidArguments();

    var baseline = TryReportDirectory(baselinePath);
    var current = TryReportDirectory(currentPath);
    SnapshotBundleComparison result = baseline is null
        ? new("InvalidReportDirectory", SnapshotInput.Baseline)
        : current is null
            ? new("InvalidReportDirectory", SnapshotInput.Current)
            : SnapshotBundles.Compare(baseline, current, sameMachineConfirmed);
    if (summaryOnly)
    {
        var summary = result.Changes is { } changes
            ? SnapshotDriftOverview.Summarize(new(SnapshotCompatibilityResult.Eligible, changes.Fields))
            : null;
        Console.WriteLine(JsonSerializer.Serialize(new
        {
            result.Code,
            result.FailedInput,
            Classification = result.Changes?.Classification,
            Summary = summary
        }, ReportWriter.Json));
    }
    else
    {
        Console.WriteLine(JsonSerializer.Serialize(result, ReportWriter.Json));
    }
    return result.Changes is not null ? 0 : 4;
}

static DirectoryInfo? TryReportDirectory(string path)
{
    try
    {
        return ReportDirectory(path);
    }
    catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or
        System.Security.SecurityException or NotSupportedException)
    {
        return null;
    }
}

static DirectoryInfo ReportDirectory(string path) =>
    OperatingSystem.IsWindows() ? ValidateOutputParent(path) : new DirectoryInfo(path);

static int InvalidArguments()
{
    Console.Error.WriteLine("Invalid arguments. Run emi --help.");
    return 2;
}

static int UnsupportedPlatform()
{
    Console.Error.WriteLine("Live collection requires Windows.");
    return 5;
}

static string MachineId() => Convert.ToHexStringLower(
    SHA256.HashData(Encoding.UTF8.GetBytes(Environment.MachineName.ToUpperInvariant())));

[SupportedOSPlatform("windows")]
static DirectoryInfo ValidateOutputParent(string path)
{
    if (string.IsNullOrWhiteSpace(path))
        throw new ArgumentException("An output directory is required.");
    var parent = new DirectoryInfo(Path.GetFullPath(path));
    var root = parent.Root.FullName;
    if (root.Length != 3 || root[1] != ':' || new DriveInfo(root).DriveType != DriveType.Fixed)
        throw new IOException("Reports require a fixed local drive.");
    for (DirectoryInfo? current = parent; current is not null; current = current.Parent)
    {
        if (!current.Exists || current.Attributes.HasFlag(FileAttributes.ReparsePoint))
            throw new IOException("Output directory is missing or is a reparse point.");
    }

    return parent;
}

[SupportedOSPlatform("windows")]
static DirectoryInfo CreatePrivateDirectory(DirectoryInfo parent, Guid scanId)
{
    using var identity = WindowsIdentity.GetCurrent();
    var user = identity.User ?? throw new UnauthorizedAccessException();
    var directory = new DirectoryInfo(Path.Combine(parent.FullName, $"EMI-{scanId:N}"));
    if (Directory.Exists(directory.FullName) || File.Exists(directory.FullName))
        throw new IOException("Report destination already exists.");

    var security = new DirectorySecurity();
    security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
    security.AddAccessRule(new FileSystemAccessRule(user, FileSystemRights.FullControl,
        InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
        PropagationFlags.None, AccessControlType.Allow));
    directory.Create(security);

    var actual = directory.GetAccessControl();
    var rules = actual.GetAccessRules(includeExplicit: true, includeInherited: true,
        targetType: typeof(SecurityIdentifier));
    if (directory.Attributes.HasFlag(FileAttributes.ReparsePoint) || !actual.AreAccessRulesProtected ||
        rules.Count != 1 || rules[0] is not FileSystemAccessRule rule || !rule.IdentityReference.Equals(user) ||
        rule.AccessControlType != AccessControlType.Allow || rule.FileSystemRights != FileSystemRights.FullControl ||
        rule.InheritanceFlags != (InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit))
        throw new UnauthorizedAccessException();

    return directory;
}
