using System.Runtime.Versioning;
using System.Security;
using EMI.Abstractions;
using EMI.Domain;
using Microsoft.Win32;

namespace EMI.Infrastructure.Windows.Collectors;

public sealed class WindowsSoftwareCollector : ICollector
{
    internal const int MaximumEntriesPerSource = 1024;
    private const int MaximumFieldLength = 4096;
    private const string UninstallPath = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall";

    private readonly Func<bool> isSupported;
    private readonly Func<IReadOnlyList<RegistrySource>> sources;

    public WindowsSoftwareCollector() : this(OperatingSystem.IsWindows, LocalSources)
    {
    }

    internal WindowsSoftwareCollector(Func<bool> isSupported, Func<IReadOnlyList<RegistrySource>> sources)
    {
        this.isSupported = isSupported;
        this.sources = sources;
    }

    public CollectorDescriptor Descriptor { get; } = new("08", "Installed software");

    public Task<Collection> CollectAsync(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (!isSupported())
            return Task.FromResult(new Collection(RunStatus.NotSupported, "Live collection requires Windows.", []));

        var observations = new List<Observation>();
        foreach (var source in sources())
        {
            int scanned = 0;
            int included = 0;
            int unavailable = 0, unnamed = 0;
            bool truncated = false;
            string sourceStatus = "Present";
            try
            {
                foreach (var entry in source.ReadEntries(cancellationToken))
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    if (scanned == MaximumEntriesPerSource)
                    {
                        truncated = true;
                        break;
                    }
                    scanned++;
                    var path = source.Path + "\\" + entry.Key;
                    if (entry.Status != "Present")
                    {
                        unavailable++;
                        observations.Add(new Observation(path, "registration", null, path, DateTimeOffset.UtcNow,
                            ValueStatus: entry.Status, EvidenceType: "Configured"));
                        continue;
                    }
                    if (string.IsNullOrWhiteSpace(entry.DisplayName))
                    {
                        unnamed++;
                        continue;
                    }

                    included++;
                    AddField(path, "displayName", entry.DisplayName);
                    AddField(path, "displayVersion", entry.DisplayVersion);
                    AddField(path, "publisher", entry.Publisher);
                }
            }
            catch (Exception ex) when (ex is UnauthorizedAccessException or SecurityException or IOException)
            {
                sourceStatus = "NotAccessible";
            }

            var now = DateTimeOffset.UtcNow;
            observations.Add(new Observation(source.Path, "readableSoftwareCount", included, source.Path, now, "count"));
            observations.Add(new Observation(source.Path, "entryLimitReached", truncated, source.Path, now));
            observations.Add(new Observation(source.Path, "sourceReadable", sourceStatus == "Present" ? true : null,
                source.Path, now, ValueStatus: sourceStatus));
            bool unreadable = scanned == 0 && sourceStatus != "Present";
            string sampleCoverage = truncated ? "Truncated" : unreadable ? sourceStatus
                : sourceStatus != "Present" || unavailable != 0 ? "Partial" : "Complete";
            observations.Add(new Observation(source.Path, "registrationSampleCoverage", sampleCoverage, source.Path, now,
                EvidenceType: "Inferred"));
            foreach (var (field, count) in new (string, int)[]
                { ("sampledRegistrations", scanned), ("unavailableRegistrations", unavailable), ("unnamedRegistrations", unnamed) })
                observations.Add(new Observation(source.Path, field, unreadable ? null : count, source.Path, now,
                    "count", unreadable ? sourceStatus : "Present", EvidenceType: "Inferred"));
        }

        return Task.FromResult(new Collection(RunStatus.Partial,
            "Named uninstall registrations for the machine and current user only. MSIX and other users are pending.",
            observations));

        void AddField(string path, string field, string? text)
        {
            var status = text is null ? "Missing" : text.Length > MaximumFieldLength ? "Unresolved" : "Present";
            observations.Add(new Observation(path, field, status == "Present" ? text : null, path,
                DateTimeOffset.UtcNow, ValueStatus: status, EvidenceType: "Configured"));
        }
    }

    private static IReadOnlyList<RegistrySource> LocalSources()
    {
        if (!OperatingSystem.IsWindows())
            throw new PlatformNotSupportedException();

        var entries = new List<RegistrySource>
        {
            MakeSource(RegistryHive.LocalMachine, RegistryView.Registry32, "HKLM (32-bit view)"),
            MakeSource(RegistryHive.CurrentUser, RegistryView.Default, "HKCU")
        };
        if (Environment.Is64BitOperatingSystem)
            entries.Insert(0, MakeSource(RegistryHive.LocalMachine, RegistryView.Registry64, "HKLM (64-bit view)"));
        return entries;
    }

    private static RegistrySource MakeSource(RegistryHive hive, RegistryView view, string root) =>
        new($@"Registry:{root}\{UninstallPath}", token => ReadEntries(hive, view, token));

    private static IEnumerable<Registration> ReadEntries(RegistryHive hive, RegistryView view, CancellationToken token)
    {
        if (!OperatingSystem.IsWindows())
            throw new PlatformNotSupportedException();
        using var baseKey = RegistryKey.OpenBaseKey(hive, view);
        using var uninstall = baseKey.OpenSubKey(UninstallPath, writable: false);
        if (uninstall is null)
            yield break;

        foreach (string key in uninstall.GetSubKeyNames().Order(StringComparer.OrdinalIgnoreCase))
        {
            token.ThrowIfCancellationRequested();
            yield return ReadRegistration(uninstall, key);
        }
    }

    [SupportedOSPlatform("windows")]
    private static Registration ReadRegistration(RegistryKey parent, string name)
    {
        // Only read display metadata. Uninstall commands and installation paths are never used.
        try
        {
            using var entry = parent.OpenSubKey(name, writable: false);
            return entry is null ? new Registration(name, null, null, null, "Missing") : new Registration(name,
                entry.GetValue("DisplayName", null, RegistryValueOptions.DoNotExpandEnvironmentNames) as string,
                entry.GetValue("DisplayVersion", null, RegistryValueOptions.DoNotExpandEnvironmentNames) as string,
                entry.GetValue("Publisher", null, RegistryValueOptions.DoNotExpandEnvironmentNames) as string);
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or SecurityException or IOException)
        {
            return new Registration(name, null, null, null, "NotAccessible");
        }
    }

    internal sealed record RegistrySource(string Path, Func<CancellationToken, IEnumerable<Registration>> ReadEntries);

    internal sealed record Registration(string Key, string? DisplayName, string? DisplayVersion, string? Publisher,
        string Status = "Present");
}
