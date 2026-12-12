using System.Runtime.Versioning;
using System.Security;
using EMI.Abstractions;
using EMI.Domain;
using Microsoft.Win32;

namespace EMI.Infrastructure.Windows.Collectors;

/// <summary>Counts entries in the fixed local SQL Server Database Engine registration key without retrieving names or values.</summary>
public sealed class ApprovedSqlServerRegistrationCollector : ICollector
{
    private const string Key = @"SOFTWARE\Microsoft\Microsoft SQL Server\Instance Names\SQL";
    private const string Source = @"HKLM\" + Key + " (value count only)";
    private readonly ICollector? baseline;
    private readonly DateTimeOffset approval;
    private readonly TimeProvider clock;
    private readonly Func<RegistrationView, Reading> read;

    public ApprovedSqlServerRegistrationCollector(ICollector? baseline, DateTimeOffset approvedAt)
        : this(baseline, approvedAt, TimeProvider.System, ReadLocal) { }

    internal ApprovedSqlServerRegistrationCollector(ICollector? baseline, DateTimeOffset approvedAt,
        TimeProvider clock, Func<RegistrationView, Reading> read)
    {
        if (approvedAt == default) throw new ArgumentOutOfRangeException(nameof(approvedAt));
        this.baseline = baseline;
        approval = approvedAt;
        this.clock = clock;
        this.read = read;
    }

    public CollectorDescriptor Descriptor { get; } = new("14", "Databases");

    public async Task<Collection> CollectAsync(CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        const string guidance = "Approved local SQL Server Database Engine registration entry counts, not active instances or a catalog.";
        var result = baseline is null ? new Collection(RunStatus.Partial, guidance, []) :
            await baseline.CollectAsync(token).ConfigureAwait(false);
        var rows = new List<Observation>(result.Observations);
        foreach (var view in Enum.GetValues<RegistrationView>())
        {
            token.ThrowIfCancellationRequested();
            var before = clock.GetUtcNow();
            var outcome = new Reading("NotCollected");
            if (Active(before))
            {
                try { outcome = read(view); }
                catch (Exception ex) when (ex is UnauthorizedAccessException or SecurityException)
                { outcome = new("NotAccessible"); }
                catch (IOException) { outcome = new("Unresolved"); }
            }
            token.ThrowIfCancellationRequested();
            var after = clock.GetUtcNow();
            if (after < before || !Active(after)) outcome = new("NotCollected");
            if (outcome.Status == "Present" && outcome.Count is not >= 0)
                outcome = new("Unresolved");

            var entity = "database.localSqlServerRegistration." + view;
            rows.Add(new(entity, "registrationCoverage", outcome.Status, Source, after.ToUniversalTime(),
                EvidenceType: "Inferred", Classification: DataClassification.Restricted));
            rows.Add(new(entity, "registrationEntryCount", outcome.Status == "Present" ? outcome.Count : null,
                Source, after.ToUniversalTime(), "count", ValueStatus: outcome.Status,
                EvidenceType: "Observed", Classification: DataClassification.Restricted));
        }

        return result with { Status = RunStatus.Partial, Observations = rows.AsReadOnly(),
            Coverage = baseline is null ? guidance : result.Coverage + " " + guidance };

        bool Active(DateTimeOffset at) => at >= approval && at - approval < TimeSpan.FromMinutes(2);
    }

    internal enum RegistrationView { Registry64, Registry32 }

    internal readonly record struct Reading(string Status, int? Count = null);

    private static Reading ReadLocal(RegistrationView view)
    {
        if (!OperatingSystem.IsWindows() || view == RegistrationView.Registry64 && !Environment.Is64BitOperatingSystem)
            return new("NotSupported");
        return ReadWindows(view);
    }

    [SupportedOSPlatform("windows")]
    private static Reading ReadWindows(RegistrationView view)
    {
        using var machine = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine,
            view == RegistrationView.Registry64 ? RegistryView.Registry64 : RegistryView.Registry32);
        using var registration = machine.OpenSubKey(Key, writable: false);
        return registration is null ? new("Missing") : new("Present", registration.ValueCount);
    }
}
