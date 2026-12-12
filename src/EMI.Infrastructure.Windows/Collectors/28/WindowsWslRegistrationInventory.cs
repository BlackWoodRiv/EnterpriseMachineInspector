using System.Runtime.Versioning;
using System.Security;
using EMI.Domain;
using Microsoft.Win32;

namespace EMI.Infrastructure.Windows.Collectors;

/// <summary>Explicitly approved, current-user registration metadata only.
/// No distribution names, paths, files, guest execution, environment or account identifiers.</summary>
internal static class WindowsWslRegistrationInventory
{
    internal const int MaximumRegistrations = 128;
    private const string RegistryPath = @"Software\Microsoft\Windows\CurrentVersion\Lxss";
    private const string Source = "Current-user WSL registration Version (registry declaration)";
    internal sealed record Registration(int? Generation, string Coverage);
    internal sealed record Sample(string Coverage, IReadOnlyList<Registration> Rows);

    internal static IReadOnlyList<Observation> Read(CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        if (!OperatingSystem.IsWindows()) return Project(new("NotSupported", []), DateTimeOffset.UtcNow, token);
        return Project(ReadCurrentUser(token), DateTimeOffset.UtcNow, token);
    }

    [SupportedOSPlatform("windows")]
    private static Sample ReadCurrentUser(CancellationToken token)
    {
        var rows = new List<Registration>();
        bool partial = false;
        try
        {
            using var root = Registry.CurrentUser.OpenSubKey(RegistryPath, writable: false);
            if (root is null) return new("RegistrationStoreNotFound", []);
            token.ThrowIfCancellationRequested();
            // Avoid materializing an arbitrarily large key inventory when the provider
            // already reports that the budget is exceeded. Never open non-GUID children.
            if (root.SubKeyCount > MaximumRegistrations)
                return new("LimitExceeded", []);
            string[] children = root.GetSubKeyNames();
            if (children.Length > MaximumRegistrations)
                return new("LimitExceeded", []);
            foreach (string child in children.Order(StringComparer.OrdinalIgnoreCase))
            {
                token.ThrowIfCancellationRequested();
                if (!Guid.TryParseExact(child, "B", out var id) || id == Guid.Empty)
                    continue;
                try
                {
                    using var registration = root.OpenSubKey(child, writable: false);
                    if (registration is null)
                    {
                        rows.Add(new(null, "Missing"));
                        partial = true;
                        continue;
                    }
                    // WSL upstream DistributionRegistration.h declares Version as a DWORD.
                    // Do not assume its upstream default when this exact value is missing.
                    object? raw = registration.GetValue("Version", null, RegistryValueOptions.DoNotExpandEnvironmentNames);
                    int? version = NormalizeGeneration(raw);
                    rows.Add(new(version, version.HasValue ? "Present" : "Unresolved"));
                    partial |= !version.HasValue;
                }
                catch (Exception ex) when (ex is UnauthorizedAccessException or SecurityException or IOException)
                {
                    rows.Add(new(null, ex is UnauthorizedAccessException or SecurityException ? "NotAccessible" : "Unresolved"));
                    partial = true;
                }
            }
            token.ThrowIfCancellationRequested();
            // A second name-only observation detects changes even when the count is unchanged.
            if (root.SubKeyCount > MaximumRegistrations)
                return new("Partial", rows.AsReadOnly());
            string[] current = root.GetSubKeyNames();
            if (current.Length > MaximumRegistrations || !children.ToHashSet(StringComparer.OrdinalIgnoreCase)
                .SetEquals(current))
                partial = true;
            return new(partial ? "Partial" : "Observed", rows.AsReadOnly());
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or SecurityException or IOException)
        {
            token.ThrowIfCancellationRequested();
            return rows.Count > 0 ? new("Partial", rows.AsReadOnly()) :
                new(ex is UnauthorizedAccessException or SecurityException ? "AccessDenied" : "Unavailable", []);
        }
    }

    internal static int? NormalizeGeneration(object? raw) => raw is int n && n is 1 or 2 ? n : null;

    internal static IReadOnlyList<Observation> Project(Sample sample, DateTimeOffset at, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        var rows = new List<Observation>();
        bool usable = sample.Coverage is "Observed" or "Partial";
        var entries = usable ? sample.Rows.Take(MaximumRegistrations).ToArray() : [];
        string coverage = sample.Coverage == "Observed" && (sample.Rows.Count > MaximumRegistrations ||
            entries.Any(row => row.Generation is not (1 or 2) || row.Coverage != "Present"))
            ? "Partial" : sample.Coverage;
        const string group = "virtualization:wsl:registrations";
        Add(group, "registrationCoverage", coverage);
        Add(group, "registeredDistributionCount", coverage == "Observed" ? entries.Length : null,
            coverage switch { "Observed" => "Present", "AccessDenied" => "NotAccessible", "NotSupported" => "NotSupported",
                "RegistrationStoreNotFound" => "NotCollected", _ => "Unresolved" }, "count");
        if (usable)
        {
            Add(group, "sampledRegistrationCount", entries.Length, "Present", "count");
            Add(group, "sampledWsl1Count", entries.Count(row => row.Generation == 1 && row.Coverage == "Present"), "Present", "count");
            Add(group, "sampledWsl2Count", entries.Count(row => row.Generation == 2 && row.Coverage == "Present"), "Present", "count");
            Add(group, "sampledUnknownGenerationCount", entries.Count(row => row.Generation is not (1 or 2) ||
                row.Coverage != "Present"), "Present", "count");
        }
        for (int i = 0; i < entries.Length; i++)
        {
            token.ThrowIfCancellationRequested();
            var row = entries[i];
            string id = FormattableString.Invariant($"{group}:{i + 1}");
            bool known = row.Coverage == "Present" && row.Generation is 1 or 2;
            Add(id, "distributionGeneration", known ? row.Generation : null,
                known ? "Present" : row.Coverage is "NotAccessible" or "Missing" ? row.Coverage : "Unresolved");
            // Registration is not runtime state. No WSL command or service activation.
            Add(id, "distributionState", null, "NotCollected");
        }
        return rows.AsReadOnly();

        void Add(string entity, string field, object? value, string status = "Present", string? unit = null) =>
            rows.Add(new(entity, field, value, Source, at.ToUniversalTime(), unit,
                ValueStatus: status, EvidenceType: value is null ? "NotChecked" : "Configured",
                Classification: DataClassification.Restricted));
    }
}
