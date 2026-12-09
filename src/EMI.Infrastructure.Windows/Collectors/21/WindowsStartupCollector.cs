using System.Security;
using EMI.Abstractions;
using EMI.Domain;
using Microsoft.Win32;

namespace EMI.Infrastructure.Windows.Collectors;

public sealed class WindowsStartupCollector : ICollector
{
    internal const int MaximumNamesPerKey = 256;
    internal const string StartupPath = @"SOFTWARE\Microsoft\Windows\CurrentVersion";
    private static readonly string[] StartupKeys = ["Run", "RunOnce"];

    private readonly Func<bool> isSupported;
    private readonly Func<StartupSource, string[]?> readNames;
    private readonly bool has64BitRegistryView;

    public WindowsStartupCollector() : this(OperatingSystem.IsWindows, ReadNames, Environment.Is64BitOperatingSystem)
    {
    }

    internal WindowsStartupCollector(Func<bool> isSupported, Func<StartupSource, string[]?> readNames, bool has64BitRegistryView)
    {
        this.isSupported = isSupported;
        this.readNames = readNames;
        this.has64BitRegistryView = has64BitRegistryView;
    }

    public CollectorDescriptor Descriptor { get; } = new("21", "Startup");

    public Task<Collection> CollectAsync(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (!isSupported())
            return Task.FromResult(new Collection(RunStatus.NotSupported, "Live collection requires Windows.", []));

        var observations = new List<Observation>();
        bool limited = false;
        var coverage = new Dictionary<(bool CurrentUser, string Field), int>();
        foreach (var source in Sources())
        {
            cancellationToken.ThrowIfCancellationRequested();
            string registryLocation = $@"Registry:{source.HiveLabel}\{source.Path}";
            var now = DateTimeOffset.UtcNow;
            string[]? names;
            try
            {
                names = readNames(source);
            }
            catch (Exception ex) when (ex is UnauthorizedAccessException or SecurityException or IOException)
            {
                Add(registryLocation, "registrationCount", null, "NotAccessible", "count");
                CountView(source.IsCurrentUser, "deniedViews");
                continue;
            }

            if (names is null)
            {
                Add(registryLocation, "registrationCount", null, "Missing", "count");
                CountView(source.IsCurrentUser, "missingViews");
                continue;
            }

            var namedEntries = names.Where(name => name.Length > 0).Order(StringComparer.OrdinalIgnoreCase)
                .Take(MaximumNamesPerKey + 1).ToArray();
            int count = Math.Min(namedEntries.Length, MaximumNamesPerKey);
            bool sourceLimited = namedEntries.Length > MaximumNamesPerKey;
            limited |= sourceLimited;
            CountView(source.IsCurrentUser, sourceLimited ? "truncatedViews" : count == 0 ? "emptyViews" : "populatedViews");
            Add(registryLocation, "registrationCount", count, "Present", "count");
            Add(registryLocation, "entryLimitReached", sourceLimited, "Present");
            foreach (string name in namedEntries.Take(MaximumNamesPerKey))
            {
                cancellationToken.ThrowIfCancellationRequested();
                Add($"{registryLocation}#{name}", "registrationName", name, "Present");
            }

            void Add(string entity, string field, object? value, string status, string? unit = null) =>
                observations.Add(new Observation(entity, field, value, registryLocation, now, unit, status,
                    EvidenceType: "Configured", Classification: DataClassification.Restricted));
        }

        var summaryTime = DateTimeOffset.UtcNow;
        foreach (bool user in new[] { false, true })
        {
            string entity = user ? "startup:currentUserCoverage" : "startup:machineCoverage";
            foreach (string field in new[] { "populatedViews", "emptyViews", "missingViews", "deniedViews", "truncatedViews" })
                observations.Add(new Observation(entity, field, coverage.GetValueOrDefault((user, field)),
                    "Bounded samples of named Run and RunOnce registry entries", summaryTime, "count",
                    EvidenceType: "Inferred", Classification: DataClassification.Restricted));
        }

        void CountView(bool user, string field) =>
            coverage[(user, field)] = coverage.GetValueOrDefault((user, field)) + 1;

        return Task.FromResult(new Collection(RunStatus.Partial,
            "Named Run and RunOnce registrations for the machine and current user only. Startup folders and command values were not queried.",
            observations, limited ? "StartupInventoryLimit" : null));
    }

    private IEnumerable<StartupSource> Sources()
    {
        foreach (string key in StartupKeys)
        {
            string path = $@"{StartupPath}\{key}";
            if (has64BitRegistryView)
                yield return new StartupSource(path, IsCurrentUser: false, Use64BitView: true);
            yield return new StartupSource(path, IsCurrentUser: false, Use64BitView: false);
            yield return new StartupSource(path, IsCurrentUser: true, Use64BitView: false);
        }
    }

    private static string[]? ReadNames(StartupSource source)
    {
        if (!OperatingSystem.IsWindows())
            throw new PlatformNotSupportedException();

        var hive = source.IsCurrentUser ? RegistryHive.CurrentUser : RegistryHive.LocalMachine;
        var view = source.IsCurrentUser ? RegistryView.Default
            : source.Use64BitView ? RegistryView.Registry64 : RegistryView.Registry32;
        using var root = RegistryKey.OpenBaseKey(hive, view);
        using var key = root.OpenSubKey(source.Path, writable: false);
        // The value names identify registrations. Avoid reading arbitrary command strings.
        return key?.GetValueNames();
    }

    internal sealed record StartupSource(string Path, bool IsCurrentUser, bool Use64BitView)
    {
        public string HiveLabel => IsCurrentUser ? "HKCU" : Use64BitView ? "HKLM (64-bit view)" : "HKLM (32-bit view)";
    }
}
