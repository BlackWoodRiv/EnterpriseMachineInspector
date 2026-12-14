using System.Globalization;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
using System.Runtime.Versioning;
using System.Security;
using EMI.Abstractions;
using EMI.Domain;
using Microsoft.Win32;

namespace EMI.Infrastructure.Windows.Collectors;

public sealed partial class WindowsSoftwareCollector : ICollector
{
    internal const int MaximumEntriesPerSource = 1024;
    private const int MaximumFieldLength = 4096;
    private const int MaximumRegistryKeyNameLength = 255;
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
        var scopes = new Dictionary<RegistrationScope, ScopeViewCounts>();
        var labelEvidence = new Dictionary<string, (HashSet<string> Views, int Rows)>(StringComparer.OrdinalIgnoreCase);
        int readableViews = 0;
        bool incompleteComparison = false;
        foreach (var source in sources())
        {
            int scanned = 0;
            int included = 0;
            int unavailable = 0, deniedRegistrations = 0, otherUnavailableRegistrations = 0, unnamed = 0;
            int versionReported = 0, publisherReported = 0;
            int validInstallDates = 0, blankInstallDates = 0;
            bool truncated = false;
            string sourceStatus = "Present";
            try
            {
                foreach (var entry in source.ReadEntries(cancellationToken))
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    if (entry.SourceNotOpened)
                    {
                        sourceStatus = "NotCollected";
                        break;
                    }
                    if (scanned == MaximumEntriesPerSource || entry.BeyondSampleLimit)
                    {
                        truncated = true;
                        break;
                    }
                    scanned++;
                    var path = source.Path + "\\" + entry.Key;
                    if (entry.Status != "Present")
                    {
                        unavailable++;
                        if (entry.Status == "NotAccessible") deniedRegistrations++;
                        else otherUnavailableRegistrations++;
                        observations.Add(new Observation(path, "registration", null, path, DateTimeOffset.UtcNow,
                            ValueStatus: entry.Status, EvidenceType: "Configured"));
                        continue;
                    }
                    if (entry.DisplayNameReadStatus is { } displayFailure)
                    {
                        unavailable++;
                        if (displayFailure == DisplayTextFailure.NotAccessible) deniedRegistrations++;
                        else otherUnavailableRegistrations++;
                        AddField(path, "displayName", displayFailure);
                        continue;
                    }
                    if (string.IsNullOrWhiteSpace(entry.DisplayName))
                    {
                        unnamed++;
                        continue;
                    }

                    included++;
                    AddField(path, "displayName", entry.DisplayName);
                    if (entry.DisplayName.Length <= MaximumFieldLength)
                    {
                        string label = entry.DisplayName.Trim();
                        if (!labelEvidence.TryGetValue(label, out var aggregate))
                            aggregate = (new HashSet<string>(StringComparer.Ordinal), 0);
                        aggregate.Views.Add(source.Path);
                        labelEvidence[label] = (aggregate.Views, aggregate.Rows + 1);
                    }
                    AddField(path, "displayVersion", entry.DisplayVersion);
                    AddField(path, "publisher", entry.Publisher);
                    if (HasUsableMetadata(entry.DisplayVersion)) versionReported++;
                    if (HasUsableMetadata(entry.Publisher)) publisherReported++;
                    var declaredDate = entry.DeclaredDate ?? new RegistrationDate(null, "Missing");
                    if (declaredDate is { Status: "Present", IsoDate: not null }) validInstallDates++;
                    else if (declaredDate.IsBlank) blankInstallDates++;
                    observations.Add(new Observation(path, "registeredInstallDate", declaredDate.IsoDate,
                        path + "\\InstallDate", DateTimeOffset.UtcNow, ValueStatus: declaredDate.Status, EvidenceType: "Configured"));
                }
            }
            catch (Exception ex) when (ex is UnauthorizedAccessException or SecurityException or IOException)
            {
                sourceStatus = ex is IOException ? "Unresolved" : "NotAccessible";
            }

            var now = DateTimeOffset.UtcNow;
            bool unreadable = scanned == 0 && sourceStatus != "Present";
            string sampleCoverage = truncated ? "Truncated" : unreadable ? sourceStatus
                : sourceStatus != "Present" || unavailable != 0 ? "Partial" : "Complete";
            string sampleValueStatus = unreadable ? sourceStatus : sampleCoverage == "Complete" ? "Present" : "Partial";
            observations.Add(new Observation(source.Path, "readableSoftwareCount", unreadable ? null : included,
                source.Path, now, "count", sampleValueStatus));
            observations.Add(new Observation(source.Path, "entryLimitReached", sourceStatus == "Present" ? truncated : null,
                source.Path, now, ValueStatus: sourceStatus));
            observations.Add(new Observation(source.Path, "sourceReadable", sourceStatus == "Present" ? true : null,
                source.Path, now, ValueStatus: sourceStatus));
            observations.Add(new Observation(source.Path, "registryViewOutcome", sourceStatus switch
            {
                "NotAccessible" => "AccessDenied",
                "Unresolved" => "ReadError",
                "NotCollected" => "SourceKeyNotOpened",
                _ when truncated => "LimitReached",
                _ => "EnumerationCompleted"
            }, source.Path, now, EvidenceType: "Observed"));
            if (!unreadable) readableViews++;
            incompleteComparison |= sampleCoverage != "Complete";
            if (source.Scope is RegistrationScope.Machine or RegistrationScope.CurrentUser)
            {
                var hive = source.Scope;
                var prior = scopes.GetValueOrDefault(hive);
                scopes[hive] = prior with
                {
                    Known = prior.Known + versionReported,
                    Unavailable = prior.Unavailable + included - versionReported,
                    Complete = prior.Complete + (sampleCoverage == "Complete" ? 1 : 0),
                    Incomplete = prior.Incomplete + (!unreadable && sampleCoverage != "Complete" ? 1 : 0),
                    ReadError = prior.ReadError + (unreadable && sourceStatus == "Unresolved" ? 1 : 0),
                    NotOpened = prior.NotOpened + (unreadable && sourceStatus == "NotCollected" ? 1 : 0),
                    Denied = prior.Denied + (unreadable && sourceStatus == "NotAccessible" ? 1 : 0),
                    DeniedWithEvidence = prior.DeniedWithEvidence + (!unreadable && sourceStatus == "NotAccessible" ? 1 : 0),
                    ReadErrorWithEvidence = prior.ReadErrorWithEvidence + (!unreadable && sourceStatus == "Unresolved" ? 1 : 0)
                };
            }
            observations.Add(new Observation(source.Path, "registrationSampleCoverage", sampleCoverage, source.Path, now,
                EvidenceType: "Inferred"));
            foreach (var (field, count) in new (string, int)[]
                {
                    ("sampledRegistrations", scanned), ("unavailableRegistrations", unavailable),
                    ("accessDeniedRegistrationCount", deniedRegistrations),
                    ("otherUnavailableRegistrationCount", otherUnavailableRegistrations),
                    ("unnamedRegistrations", unnamed), ("namedRegistrationsWithVersion", versionReported),
                    ("namedRegistrationsWithoutUsableVersion", included - versionReported),
                    ("namedRegistrationsWithPublisher", publisherReported),
                    ("namedRegistrationsWithoutUsablePublisher", included - publisherReported),
                    ("validDeclaredInstallDateCount", validInstallDates),
                    ("blankDeclaredInstallDateCount", blankInstallDates),
                    ("unavailableDeclaredInstallDateCount", included - validInstallDates - blankInstallDates)
                })
                observations.Add(new Observation(source.Path, field, unreadable ? null : count, source.Path, now,
                    "count", sampleValueStatus, EvidenceType: "Inferred"));
        }

        foreach (var (hive, scope) in scopes.OrderBy(item => item.Key))
        {
            string entity = hive == RegistrationScope.Machine ? "software:machine" : "software:currentUser";
            const string source = "Bounded uninstall registrations across sampled registry views";
            var now = DateTimeOffset.UtcNow;
            int evidenceViews = scope.Complete + scope.Incomplete;
            int noEvidence = scope.ReadError + scope.NotOpened + scope.Denied;
            string coverage = evidenceViews > 0 ? (scope.Incomplete + noEvidence > 0 ? "Partial" : "Complete") :
                scope.ReadError > 0 || (scope.NotOpened > 0 && scope.Denied > 0) ? "Unresolved" :
                scope.NotOpened > 0 ? "NotCollected" : "NotAccessible";
            foreach (var (field, count) in new (string, int)[]
            {
                ("registryViewCount", evidenceViews + noEvidence),
                ("registryCompleteViewCount", scope.Complete),
                ("registryIncompleteViewCount", scope.Incomplete),
                ("registryDeniedAfterEvidenceViewCount", scope.DeniedWithEvidence),
                ("registryReadErrorAfterEvidenceViewCount", scope.ReadErrorWithEvidence),
                ("registryDeniedBeforeEvidenceViewCount", scope.Denied),
                ("registryReadErrorBeforeEvidenceViewCount", scope.ReadError),
                ("registryNotOpenedViewCount", scope.NotOpened)
            })
                observations.Add(new Observation(entity, field, count, source, now, "count", EvidenceType: "Inferred"));
            observations.Add(new Observation(entity, "sampledVersionCoverage", coverage, source, now,
                EvidenceType: "Inferred"));
            // These are registration observations, not deduplicated installations.
            string status = coverage == "Complete" ? "Present" : coverage;
            observations.Add(new Observation(entity, "sampledRegistrationsWithVersion",
                evidenceViews > 0 ? scope.Known : null, source, now, "count", status, EvidenceType: "Inferred"));
            observations.Add(new Observation(entity, "sampledRegistrationsWithoutUsableVersion",
                evidenceViews > 0 ? scope.Unavailable : null, source, now, "count", status, EvidenceType: "Inferred"));
        }

        var possibleDuplicates = labelEvidence.Values.Where(group => group.Views.Count > 1).ToArray();
        const string comparisonSource = "Bounded cross-view uninstall registry display labels; not installation identity";
        var comparedAt = DateTimeOffset.UtcNow;
        string comparisonStatus = readableViews < 2 ? "Unresolved" : incompleteComparison ? "Partial" : "Present";
        observations.Add(new Observation("software:possibleDuplicates", "sameDisplayLabelCrossViewCandidateGroups",
            readableViews < 2 ? null : possibleDuplicates.Length, comparisonSource, comparedAt, "count",
            comparisonStatus, EvidenceType: "Inferred"));
        observations.Add(new Observation("software:possibleDuplicates", "sameDisplayLabelCrossViewCandidateRows",
            readableViews < 2 ? null : possibleDuplicates.Sum(group => group.Rows), comparisonSource, comparedAt, "count",
            comparisonStatus, EvidenceType: "Inferred"));

        return Task.FromResult(new Collection(RunStatus.Partial,
            "Named uninstall registrations for the machine and current user only. MSIX and other users are pending.",
            observations));

        void AddField(string path, string field, object? raw)
        {
            string? text = raw as string;
            var status = raw switch
            {
                null => "Missing",
                DisplayTextFailure failure => failure.ToString(),
                string { Length: <= MaximumFieldLength } => "Present",
                _ => "Unresolved"
            };
            observations.Add(new Observation(path, field, status == "Present" ? text : null, path,
                DateTimeOffset.UtcNow, ValueStatus: status, EvidenceType: "Configured"));
        }
    }

    private static bool HasUsableMetadata(object? value) =>
        value is string { Length: <= MaximumFieldLength } text && !string.IsNullOrWhiteSpace(text);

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
        new($@"Registry:{root}\{UninstallPath}", token => ReadEntries(hive, view, token),
            hive == RegistryHive.LocalMachine ? RegistrationScope.Machine : RegistrationScope.CurrentUser);

    private static IEnumerable<Registration> ReadEntries(RegistryHive hive, RegistryView view, CancellationToken token)
    {
        if (!OperatingSystem.IsWindows())
            throw new PlatformNotSupportedException();
        using var baseKey = RegistryKey.OpenBaseKey(hive, view);
        using var uninstall = baseKey.OpenSubKey(UninstallPath, writable: false);
        if (uninstall is null)
        {
            // No view was sampled. Do not equate an unopened key with an empty inventory.
            yield return new Registration("", null, null, null, SourceNotOpened: true);
            yield break;
        }

        var handle = uninstall.Handle;
        var sample = ReadRegistryKeySample(index => ReadRegistryKeyName(handle, index), token);
        foreach (string key in sample.Keys)
        {
            token.ThrowIfCancellationRequested();
            yield return ReadRegistration(uninstall, key);
        }
        token.ThrowIfCancellationRequested();
        if (sample.HasMore)
            yield return new Registration("", null, null, null, BeyondSampleLimit: true);
        else if (sample.Failure == KeyEnumerationFailure.AccessDenied)
            throw new UnauthorizedAccessException("Uninstall registry view enumeration was denied.");
        else if (sample.Failure == KeyEnumerationFailure.ReadError)
            throw new IOException("Uninstall registry view enumeration was interrupted.");
    }

    internal enum KeyEnumerationFailure { None, AccessDenied, ReadError }

    internal static (IReadOnlyList<string> Keys, bool HasMore, KeyEnumerationFailure Failure) ReadRegistryKeySample(
        Func<uint, (string? Name, KeyEnumerationFailure Failure)> read, CancellationToken token)
    {
        var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        for (uint index = 0; index <= MaximumEntriesPerSource; index++)
        {
            token.ThrowIfCancellationRequested();
            var (name, failure) = read(index);
            if (failure != KeyEnumerationFailure.None || name is null)
                return (Sorted(), false, failure);
            if (name.Length is 0 or > MaximumRegistryKeyNameLength || name.Contains('\0') || name.Contains('\\') ||
                names.Contains(name))
                return (Sorted(), false, KeyEnumerationFailure.ReadError);
            // The one lookahead determines truncation without opening an extra registration.
            if (index == MaximumEntriesPerSource)
                return (Sorted(), true, KeyEnumerationFailure.None);
            names.Add(name);
        }
        return (Sorted(), false, KeyEnumerationFailure.None);

        string[] Sorted() => names.Order(StringComparer.OrdinalIgnoreCase).ToArray();
    }

    private static unsafe (string? Name, KeyEnumerationFailure Failure) ReadRegistryKeyName(SafeRegistryHandle key, uint index)
    {
        Span<char> buffer = stackalloc char[MaximumRegistryKeyNameLength + 1];
        buffer.Clear();
        uint chars = (uint)buffer.Length;
        fixed (char* output = buffer)
        {
            int status = RegEnumKey(key, index, output, ref chars, 0, 0, 0, 0);
            return status switch
            {
                0 when chars is > 0 and <= MaximumRegistryKeyNameLength && buffer[(int)chars] == '\0'
                    => (new string(buffer[..(int)chars]), KeyEnumerationFailure.None),
                259 => (null, KeyEnumerationFailure.None), // ERROR_NO_MORE_ITEMS
                5 => (null, KeyEnumerationFailure.AccessDenied),
                _ => (null, KeyEnumerationFailure.ReadError)
            };
        }
    }

    // https://learn.microsoft.com/en-us/windows/win32/api/winreg/nf-winreg-regenumkeyexw
    [LibraryImport("advapi32.dll", EntryPoint = "RegEnumKeyExW")]
    private static unsafe partial int RegEnumKey(SafeRegistryHandle key, uint index, char* name, ref uint chars,
        nint reserved, nint className, nint classLength, nint lastWriteTime);

    [SupportedOSPlatform("windows")]
    private static Registration ReadRegistration(RegistryKey parent, string name)
    {
        // Only read display metadata and the bounded declared date. Do not read uninstall commands or installation paths.
        try
        {
            using var entry = parent.OpenSubKey(name, writable: false);
            if (entry is null) return new Registration(name, null, null, null, "Missing");
            var display = ReadDisplayText(entry, "DisplayName");
            if (display is DisplayTextFailure failure)
                return new Registration(name, null, null, null, DisplayNameReadStatus: failure);
            if (display is not string label || string.IsNullOrWhiteSpace(label))
                return new Registration(name, null, null, null);
            return new Registration(name, label, ReadDisplayText(entry, "DisplayVersion"),
                ReadDisplayText(entry, "Publisher"), DeclaredDate: ReadDeclaredDate(entry));
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or SecurityException or IOException)
        {
            return new Registration(name, null, null, null, ex is IOException ? "Unresolved" : "NotAccessible");
        }
    }

    internal enum DisplayTextFailure { NotAccessible, Unresolved }

    // Only the three fixed display fields use this reader. Never resize after ERROR_MORE_DATA,
    // expand variables or read any uninstall command or installation path.
    [SupportedOSPlatform("windows")]
    private static unsafe object? ReadDisplayText(RegistryKey key, string name)
    {
        const uint stringTypes = 0x00000002 | 0x00000004;
        const uint noExpandAndClearOnFailure = 0x10000000 | 0x20000000;
        Span<char> buffer = stackalloc char[MaximumFieldLength + 1];
        buffer.Clear();
        try
        {
            uint bytes = (uint)(buffer.Length * sizeof(char));
            fixed (char* output = buffer)
            {
                int status = RegGetValue(key.Handle, null, name, stringTypes | noExpandAndClearOnFailure, 0,
                    output, ref bytes);
                return DecodeDisplayText(status, bytes, buffer);
            }
        }
        finally { buffer.Clear(); }
    }

    internal static object? DecodeDisplayText(int status, uint bytes, ReadOnlySpan<char> buffer)
    {
        if (status == 2) return null;
        if (status == 5) return DisplayTextFailure.NotAccessible;
        if (status != 0 || bytes < sizeof(char) || bytes % sizeof(char) != 0 ||
            bytes / sizeof(char) > Math.Min(buffer.Length, MaximumFieldLength + 1))
            return DisplayTextFailure.Unresolved;
        int terminal = (int)(bytes / sizeof(char)) - 1;
        if (buffer[terminal] != '\0' || buffer[..terminal].Contains('\0'))
            return DisplayTextFailure.Unresolved;
        return new string(buffer[..terminal]);
    }

    internal readonly record struct RegistrationDate(string? IsoDate, string Status, bool IsBlank = false);

    internal static RegistrationDate NormalizeRegistrationDate(string? value)
    {
        if (value is null)
            return new(null, "Missing");
        if (value.Length <= 8 && string.IsNullOrWhiteSpace(value))
            return new(null, "Unresolved", IsBlank: true);
        return value is { Length: 8 } && value.All(char.IsAsciiDigit) &&
            DateOnly.TryParseExact(value, "yyyyMMdd", CultureInfo.InvariantCulture, DateTimeStyles.None, out var date)
            ? new(date.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture), "Present")
            : new(null, "Unresolved");
    }

    // Windows Installer may update InstallDate during servicing; this is a declaration, not a verified first install.
    // https://learn.microsoft.com/windows/win32/msi/uninstall-registry-key
    [SupportedOSPlatform("windows")]
    private static unsafe RegistrationDate ReadDeclaredDate(RegistryKey key)
    {
        const uint restrictToString = 0x00000002;
        const uint clearOnFailure = 0x20000000;
        const int expectedCharacters = 9;
        char* buffer = stackalloc char[expectedCharacters];
        uint bytes = expectedCharacters * sizeof(char);
        int status = RegGetValue(key.Handle, null, "InstallDate", restrictToString | clearOnFailure, 0, buffer, ref bytes);
        return status switch
        {
            0 when bytes is >= sizeof(char) and <= expectedCharacters * sizeof(char) &&
                bytes % sizeof(char) == 0 && buffer[bytes / sizeof(char) - 1] == '\0'
                => NormalizeRegistrationDate(new string(buffer, 0, (int)(bytes / sizeof(char)) - 1)),
            2 => new(null, "Missing"),
            5 => new(null, "NotAccessible"),
            _ => new(null, "Unresolved")
        };
    }

    // https://learn.microsoft.com/windows/win32/api/winreg/nf-winreg-reggetvaluew
    [LibraryImport("advapi32.dll", EntryPoint = "RegGetValueW", StringMarshalling = StringMarshalling.Utf16)]
    private static unsafe partial int RegGetValue(SafeRegistryHandle key, string? subKey, string value,
        uint flags, nint type, char* data, ref uint bytes);

    private readonly record struct ScopeViewCounts(int Known, int Unavailable, int Complete, int Incomplete,
        int ReadError, int NotOpened, int Denied, int DeniedWithEvidence, int ReadErrorWithEvidence);

    internal enum RegistrationScope { Unspecified, Machine, CurrentUser }

    internal sealed record RegistrySource(string Path, Func<CancellationToken, IEnumerable<Registration>> ReadEntries,
        RegistrationScope Scope = RegistrationScope.Unspecified);

    internal sealed record Registration(string Key, string? DisplayName, object? DisplayVersion, object? Publisher,
        string Status = "Present", RegistrationDate? DeclaredDate = null, DisplayTextFailure? DisplayNameReadStatus = null, bool BeyondSampleLimit = false, bool SourceNotOpened = false);
}
