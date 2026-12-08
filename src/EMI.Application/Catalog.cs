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

    // Master Plan §5.2. Null selects the full catalog, including pending modules for coverage.
    private static readonly Dictionary<string, string[]?> Profiles = new(StringComparer.Ordinal)
    {
        ["quick"] = ["01", "02", "03", "04", "06", "08", "09", "35"],
        ["standard"] = ["01", "02", "03", "04", "05", "06", "07", "08", "09", "10", "11",
            "17", "18", "20", "21", "22", "23", "26", "27", "31", "35", "38"],
        ["full"] = null,
        ["deep"] = null,
        ["security"] = ["01", "05", "06", "07", "17", "18", "20", "21", "22", "24", "25", "26", "27", "34", "40"],
        ["iis"] = ["01", "06", "10", "11", "12", "13", "14", "15", "16", "17", "18", "32", "33"],
        ["application"] = ["12", "13", "14", "15", "16", "32", "33"],
        ["database"] = ["14", "15", "16", "33"],
        ["network"] = ["06", "07", "10", "24", "27"],
        ["performance"] = ["03", "04", "06", "10", "35"],
        ["filesystem"] = ["04", "19"]
    };

    public static IReadOnlyList<string> NamedProfiles { get; } = Array.AsReadOnly(Profiles.Keys.ToArray());

    public static bool IsNamedProfile(string profile) => Profiles.ContainsKey(profile);

    public static IReadOnlyList<CollectorDescriptor> ForProfile(string profile)
    {
        if (!Profiles.TryGetValue(profile, out var ids))
            throw new ArgumentException("Unknown profile.", nameof(profile));
        return ids is null ? All : All.Where(module => ids.Contains(module.Id)).ToArray();
    }
}
