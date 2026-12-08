using EMI.Domain;

namespace EMI.Application;

public static class Catalog
{
    private static readonly string[] Names =
    [
        "Execution context", "Operating system", "Hardware", "Storage", "Windows users and groups",
        "Network infrastructure", "Windows Firewall", "Installed software", "Windows services",
        "Processes and performance", "IIS infrastructure", "Application discovery",
        "Application configuration", "Databases", "Dependencies and packages", "Application logs",
        "Certificates and PKI", "Windows event logs", "File system", "Scheduled tasks", "Startup",
        "Security posture", "Windows Update", "Shared folders", "NTFS permissions", "Drivers",
        "Remote access", "Virtualization", "Containers", "Backup", "Environment",
        "Application health", "Dependency graph", "Vulnerabilities", "System health",
        "Configuration drift", "Licenses", "Time synchronization", "Report comparison", "Compliance"
    ];

    public static IReadOnlyList<CollectorDescriptor> All { get; } = Array.AsReadOnly(
        Names.Select((name, index) => new CollectorDescriptor((index + 1).ToString("D2",
            System.Globalization.CultureInfo.InvariantCulture), name)).ToArray());

    public static IReadOnlyList<string> Implemented { get; } = Array.AsReadOnly(
        new[] { "01", "02", "03", "04", "31", "38" });

    private static readonly string[] Quick = ["01", "02", "03", "04", "06", "08", "09", "35"];

    public static IReadOnlyList<CollectorDescriptor> ForProfile(string profile) => profile switch
    {
        "quick" => All.Where(module => Quick.Contains(module.Id)).ToArray(),
        "full" => All,
        _ => throw new ArgumentException("Unknown profile.", nameof(profile))
    };
}
