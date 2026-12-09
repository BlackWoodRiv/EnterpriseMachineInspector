using System.Runtime.InteropServices;
using System.Security;
using System.Text.RegularExpressions;
using EMI.Abstractions;
using EMI.Domain;
using Microsoft.Win32;

namespace EMI.Infrastructure.Windows.Collectors;

public sealed class WindowsRuntimeCollector : ICollector
{
    private const string FrameworkKey = @"SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full";
    private const string ReleaseSource = @"Registry:HKLM\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full\Release (32-bit view)";

    // Minimum release DWORDs published in Microsoft Learn's .NET Framework version detection table.
    private static readonly (int MinimumRelease, string Version)[] FrameworkVersions =
    [
        (533320, "4.8.1"), (528040, "4.8"), (461808, "4.7.2"), (461308, "4.7.1"),
        (460798, "4.7"), (394802, "4.6.2"), (394254, "4.6.1"), (393295, "4.6"),
        (379893, "4.5.2"), (378675, "4.5.1"), (378389, "4.5")
    ];

    private const int MaximumVersionsPerSource = 128;
    private static readonly string[] SharedArchitectures = ["x86", "x64", "arm64"];
    private static readonly string[] SharedFrameworks = ["Microsoft.NETCore.App", "Microsoft.AspNetCore.App", "Microsoft.WindowsDesktop.App"];

    private readonly Func<bool> isSupported;
    private readonly Func<object?> readFrameworkRelease;

    private readonly Func<string, bool, string[]?> readVersionNames;
    private readonly bool has64BitRegistryView;

    public WindowsRuntimeCollector() : this(OperatingSystem.IsWindows, ReadFrameworkRelease,
        ReadVersionNames, Environment.Is64BitOperatingSystem)
    {
    }

    internal WindowsRuntimeCollector(Func<bool> isSupported, Func<object?> readFrameworkRelease,
        Func<string, bool, string[]?> readVersionNames, bool has64BitRegistryView)
    {
        this.isSupported = isSupported;
        this.readFrameworkRelease = readFrameworkRelease;
        this.readVersionNames = readVersionNames;
        this.has64BitRegistryView = has64BitRegistryView;
    }

    public CollectorDescriptor Descriptor { get; } = new("31", "Environment");

    public Task<Collection> CollectAsync(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (!isSupported())
            return Task.FromResult(new Collection(RunStatus.NotSupported, "Live collection requires Windows.", []));

        var observations = new List<Observation>
        {
            new("runtime", "framework", RuntimeInformation.FrameworkDescription,
                "RuntimeInformation.FrameworkDescription", DateTimeOffset.UtcNow),
            new("runtime", "processArchitecture", RuntimeInformation.ProcessArchitecture.ToString(),
                "RuntimeInformation.ProcessArchitecture", DateTimeOffset.UtcNow)
        };

        cancellationToken.ThrowIfCancellationRequested();
        int? release = null;
        string status;
        try
        {
            object? raw = readFrameworkRelease();
            release = raw is int dword && dword > 0 ? dword : null;
            status = release is not null ? "Present" : raw is null ? "Missing" : "Unresolved";
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or SecurityException or IOException)
        {
            status = "NotAccessible";
        }

        var observedAt = DateTimeOffset.UtcNow;
        observations.Add(new Observation("dotNetFramework", "fullRelease", release, ReleaseSource, observedAt,
            ValueStatus: status, EvidenceType: "Configured"));
        if (release is int value)
        {
            string? minimumVersion = FrameworkVersions.FirstOrDefault(entry => value >= entry.MinimumRelease).Version;
            observations.Add(new Observation("dotNetFramework", "minimumVersion", minimumVersion,
                ReleaseSource + "; Microsoft .NET Framework release thresholds", observedAt,
                ValueStatus: minimumVersion is null ? "Unresolved" : "Present", EvidenceType: "Inferred"));
        }
        bool limited = CollectSharedRuntimeRegistrations(observations, cancellationToken);
        return Task.FromResult(new Collection(RunStatus.Partial,
            "Current EMI runtime and registered Framework and shared runtime versions. SDKs and unregistered installations are pending.",
            observations, limited ? "SharedRuntimeInventoryLimit" : null));
    }

    private bool CollectSharedRuntimeRegistrations(List<Observation> observations, CancellationToken token)
    {
        bool limited = false;
        bool[] views = has64BitRegistryView ? [false, true] : [false];
        foreach (bool use64BitView in views)
        foreach (string architecture in SharedArchitectures)
        foreach (string framework in SharedFrameworks)
        {
            token.ThrowIfCancellationRequested();
            string path = $@"SOFTWARE\dotnet\Setup\InstalledVersions\{architecture}\sharedfx\{framework}";
            string view = use64BitView ? "64-bit" : "32-bit";
            string source = $@"Registry:HKLM\{path} ({view} view)";
            string entity = $"sharedRuntime:{architecture}/{framework}/{view}";
            var now = DateTimeOffset.UtcNow;
            string[]? names;
            try
            {
                names = readVersionNames(path, use64BitView);
            }
            catch (Exception ex) when (ex is UnauthorizedAccessException or SecurityException or IOException)
            {
                observations.Add(new Observation(entity, "registrationCount", null, source, now, "count",
                    "NotAccessible", EvidenceType: "Configured"));
                continue;
            }

            var validNames = names?.Where(name => name.Length <= 128 && VersionName.IsMatch(name))
                .Order(StringComparer.Ordinal).Take(MaximumVersionsPerSource + 1).ToArray();
            if (validNames?.Length > MaximumVersionsPerSource)
                limited = true;
            int? count = validNames is null ? null : Math.Min(validNames.Length, MaximumVersionsPerSource);
            observations.Add(new Observation(entity, "registrationCount", count, source, now, "count",
                names is null ? "Missing" : "Present", EvidenceType: "Configured"));
            foreach (string version in (validNames ?? []).Take(MaximumVersionsPerSource))
            {
                token.ThrowIfCancellationRequested();
                observations.Add(new Observation($"{entity}/{version}", "registeredVersion", version,
                    source, now, EvidenceType: "Configured"));
            }
        }

        return limited;
    }

    internal const int MaximumSdkRegistrationRows = 256;

    // The Windows SDK installer writes its version as a DWORD name with value 1 under <arch>/sdk.
    // https://github.com/dotnet/installer/blob/c949c4571bf2c334c30d2894f3de87552395c94b/src/redist/packaging/windows/registrykeys.wxs#L5-L9
    // Fixture-only contract: registrations establish installer metadata, not on-disk SDK availability.
    internal static SdkRegistrationAssessment AssessSdkRegistrationFixture(
        IEnumerable<(string? Version, object? Value)>? rows)
    {
        if (rows is null)
            return new("Missing", []);

        var entries = new Dictionary<string, (string Label, bool Registered)>(StringComparer.OrdinalIgnoreCase);
        int examined = 0;
        bool partial = false;
        foreach (var (version, value) in rows)
        {
            if (++examined > MaximumSdkRegistrationRows)
                return new("Truncated", []);
            if (version is null || version.Length > 128 || !VersionName.IsMatch(version))
            {
                partial = true;
                continue;
            }

            // Registry reads expose a DWORD as Int32; do not coerce strings, booleans or QWORDs.
            bool registered = value is 1;
            if (entries.TryGetValue(version, out var previous))
            {
                registered &= previous.Registered;
                string canonical = StringComparer.Ordinal.Compare(version, previous.Label) < 0 ? version : previous.Label;
                entries[version] = (canonical, registered);
            }
            else
                entries.Add(version, (version, registered));
            partial |= !registered;
        }

        return new(partial ? "Partial" : "Complete", Array.AsReadOnly(
            entries.Values.Where(entry => entry.Registered).Select(entry => entry.Label)
                .Order(StringComparer.Ordinal).ToArray()));
    }

    internal sealed record SdkRegistrationAssessment(string Coverage, IReadOnlyList<string> VersionLabels);

    internal enum SdkRegistryArchitecture { X86, X64, Arm64 }
    internal enum SdkRegistryView { Installer32, Native64 }

    internal sealed record SdkRegistrationScopeFixture(SdkRegistryArchitecture Architecture, SdkRegistryView View,
        IReadOnlyList<(string? Version, object? Value)>? Rows);

    internal sealed record SdkScopedAssessment(SdkRegistryArchitecture Architecture, SdkRegistryView View,
        SdkRegistrationAssessment Registration);

    // The documented SDK installer registry component is 32-bit even when the SDK architecture
    // is x64 or arm64. This synthetic contract cannot prove that the declared SDK exists on disk.
    internal static IReadOnlyList<SdkScopedAssessment>? AssessSdkRegistrationScopes(
        IReadOnlyList<SdkRegistrationScopeFixture?> scopes)
    {
        ArgumentNullException.ThrowIfNull(scopes);
        if (scopes.Count > Enum.GetValues<SdkRegistryArchitecture>().Length)
            return null;

        var byArchitecture = new Dictionary<SdkRegistryArchitecture, SdkScopedAssessment>();
        foreach (var scope in scopes)
        {
            if (scope is null || !Enum.IsDefined(scope.Architecture) || scope.View != SdkRegistryView.Installer32 ||
                byArchitecture.ContainsKey(scope.Architecture))
                return null;
            byArchitecture.Add(scope.Architecture,
                new(scope.Architecture, scope.View, AssessSdkRegistrationFixture(scope.Rows)));
        }
        return Array.AsReadOnly(byArchitecture.Values.OrderBy(scope => scope.Architecture).ToArray());
    }

    private static readonly Regex VersionName = new(
        @"\A[0-9]+\.[0-9]+\.[0-9]+(?:-[A-Za-z0-9]+(?:[.-][A-Za-z0-9]+)*)?\z",
        RegexOptions.CultureInvariant | RegexOptions.NonBacktracking);

    private static string[]? ReadVersionNames(string path, bool use64BitView)
    {
        if (!OperatingSystem.IsWindows())
            throw new PlatformNotSupportedException();

        using var machine = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine,
            use64BitView ? RegistryView.Registry64 : RegistryView.Registry32);
        using var key = machine.OpenSubKey(path, writable: false);
        return key?.GetValueNames();
    }

    private static object? ReadFrameworkRelease()
    {
        if (!OperatingSystem.IsWindows())
            throw new PlatformNotSupportedException();
        using var machine = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry32);
        using var key = machine.OpenSubKey(FrameworkKey, writable: false);
        return key?.GetValue("Release");
    }
}
