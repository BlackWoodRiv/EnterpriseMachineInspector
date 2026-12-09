using System.Security;
using EMI.Abstractions;
using EMI.Domain;
using Microsoft.Win32;

namespace EMI.Infrastructure.Windows.Collectors;

public sealed class WindowsUpdateCollector : ICollector
{
    private static readonly Marker[] Markers =
    [
        new("componentServicingRebootMarker", @"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending"),
        new("windowsUpdateRebootMarker", @"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired"),
        new("pendingFileRenameValuePresent", @"SYSTEM\CurrentControlSet\Control\Session Manager", "PendingFileRenameOperations")
    ];

    private readonly Func<bool> isSupported;
    private readonly Func<Marker, bool> exists;

    public WindowsUpdateCollector() : this(OperatingSystem.IsWindows, MarkerExists)
    {
    }

    internal WindowsUpdateCollector(Func<bool> isSupported, Func<Marker, bool> exists)
    {
        this.isSupported = isSupported;
        this.exists = exists;
    }

    public CollectorDescriptor Descriptor { get; } = new("23", "Windows Update");

    public Task<Collection> CollectAsync(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (!isSupported())
            return Task.FromResult(new Collection(RunStatus.NotSupported, "Live collection requires Windows.", []));

        var observations = new List<Observation>();
        int knownPresent = 0, knownAbsent = 0, unavailable = 0;
        foreach (var marker in Markers)
        {
            cancellationToken.ThrowIfCancellationRequested();
            bool? present = null;
            string status;
            try
            {
                present = exists(marker);
                if (present.Value) knownPresent++;
                else knownAbsent++;
                status = "Present";
            }
            catch (Exception ex) when (ex is UnauthorizedAccessException or SecurityException or IOException)
            {
                unavailable++;
                status = "NotAccessible";
            }

            string source = $@"Registry:HKLM\{marker.Path}";
            if (marker.ValueName is string name)
                source += @"\" + name;

            observations.Add(new Observation("restart", marker.Field, present, source, DateTimeOffset.UtcNow,
                ValueStatus: status));
        }

        const string coverageSource = "Presence of the registry markers observed by this collector";
        var summaryTime = DateTimeOffset.UtcNow;
        foreach (var (field, count) in new (string, int)[]
            { ("markersKnownPresent", knownPresent), ("markersKnownAbsent", knownAbsent), ("markersUnavailable", unavailable) })
            observations.Add(new Observation("restart:coverage", field, count, coverageSource, summaryTime, "count",
                EvidenceType: "Inferred"));

        bool? anyMarker = knownPresent > 0 ? true : unavailable > 0 ? null : false;
        observations.Add(new Observation("restart", "anyCheckedMarkerPresent", anyMarker,
            coverageSource, summaryTime,
            ValueStatus: anyMarker.HasValue ? "Present" : "Unresolved", EvidenceType: "Inferred"));

        return Task.FromResult(new Collection(RunStatus.Partial,
            "Selected local restart markers only. Marker presence does not establish an authoritative reboot requirement.",
            observations));
    }

    private static bool MarkerExists(Marker marker)
    {
        if (!OperatingSystem.IsWindows())
            throw new PlatformNotSupportedException();

        using var machine = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
        using var key = machine.OpenSubKey(marker.Path, writable: false);
        if (key is null)
            return false;

        // Only check the registry value name. The pending file operation paths are not read.
        return marker.ValueName is null || key.GetValueNames().Contains(marker.ValueName, StringComparer.OrdinalIgnoreCase);
    }

    internal sealed record Marker(string Field, string Path, string? ValueName = null);
}
