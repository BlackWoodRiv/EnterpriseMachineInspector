using System.Runtime.InteropServices;
using System.Security;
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

    private readonly Func<bool> isSupported;
    private readonly Func<object?> readFrameworkRelease;

    public WindowsRuntimeCollector() : this(OperatingSystem.IsWindows, ReadFrameworkRelease)
    {
    }

    internal WindowsRuntimeCollector(Func<bool> isSupported, Func<object?> readFrameworkRelease)
    {
        this.isSupported = isSupported;
        this.readFrameworkRelease = readFrameworkRelease;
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
        return Task.FromResult(new Collection(RunStatus.Partial,
            "Current EMI runtime and registered .NET Framework 4 Full release. Installed SDKs and shared runtimes are pending.",
            observations));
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
