using EMI.Domain;

namespace EMI.Infrastructure.Windows.Collectors;

public sealed partial class WindowsLocalGroupCollector
{
    internal const int MaximumUserRows = 256;

    [Flags]
    internal enum LocalUserStateFlags { Disabled = 0x0002, Locked = 0x0010 }

    internal enum LocalUserFlagCoverage { Unavailable, AccessDenied, Partial, Observed }

    // The supplied sample contains one row per observed account and only the two approved flag bits.
    // Known flags distinguish a cleared bit from a bit the source could not establish.
    internal readonly record struct LocalUserFlags(LocalUserStateFlags Known, LocalUserStateFlags Set);
    internal sealed record LocalUserFlagSample(LocalUserFlagCoverage Coverage, IReadOnlyList<LocalUserFlags> Rows);

    private static void AddUserFlagCoverage(List<Observation> output, LocalUserFlagSample sample,
        DateTimeOffset observedAt, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        const string entity = "localUsers.supplied";
        const string source = "Supplied normalized local user flag evidence";
        const LocalUserStateFlags supported = LocalUserStateFlags.Disabled | LocalUserStateFlags.Locked;
        string coverage = "InvalidEvidence";
        if (sample.Rows is not null && Enum.IsDefined(sample.Coverage))
        {
            if (sample.Rows.Count > MaximumUserRows)
                coverage = "LimitExceeded";
            else if (sample.Coverage is LocalUserFlagCoverage.Observed or LocalUserFlagCoverage.Partial ||
                sample.Rows.Count == 0)
                coverage = sample.Coverage.ToString();
        }

        int disabled = 0, notDisabled = 0, locked = 0, notLocked = 0;
        bool observed = coverage is nameof(LocalUserFlagCoverage.Observed) or nameof(LocalUserFlagCoverage.Partial);
        if (observed)
        {
            foreach (var row in sample.Rows!)
            {
                token.ThrowIfCancellationRequested();
                if ((row.Known & ~supported) != 0 || (row.Set & ~row.Known) != 0)
                {
                    coverage = "InvalidEvidence";
                    observed = false;
                    break;
                }
                if ((row.Known & LocalUserStateFlags.Disabled) != 0)
                {
                    if ((row.Set & LocalUserStateFlags.Disabled) != 0) disabled++;
                    else notDisabled++;
                }
                if ((row.Known & LocalUserStateFlags.Locked) != 0)
                {
                    if ((row.Set & LocalUserStateFlags.Locked) != 0) locked++;
                    else notLocked++;
                }
            }
        }

        output.Add(new(entity, "sampleCoverage", coverage, source, observedAt,
            Classification: DataClassification.Restricted));
        int count = sample.Rows?.Count ?? 0;
        Add("sampledUserRows", count);
        Add("observedDisabledRows", disabled);
        Add("observedNotDisabledRows", notDisabled);
        Add("disabledFlagUnknownRows", count - disabled - notDisabled);
        Add("observedLockedRows", locked);
        Add("observedNotLockedRows", notLocked);
        Add("lockoutFlagUnknownRows", count - locked - notLocked);

        void Add(string field, int value) =>
            output.Add(new(entity, field, observed ? value : null, source, observedAt, "count",
                observed ? "Present" : coverage == nameof(LocalUserFlagCoverage.AccessDenied) ? "NotAccessible" : "Unresolved",
                EvidenceType: "Inferred", Classification: DataClassification.Restricted));
    }
}
