using EMI.Domain;

namespace EMI.Application.Analysis;

public enum SupplementalOsSource { Runtime, Sdk, OptionalFeature, ServerRole, Regional, System }
public enum SupplementalOsCoverage { Complete, Truncated, Denied, Unsupported, NotCollected }
public enum SupplementalOsItem
{
    DotNet, WindowsDesktopRuntime, AspNetCoreRuntime, DotNetSdk,
    NetFrameworkFeature, HypervisorPlatformFeature, WslFeature,
    WebServerRole, FileServicesRole, HyperVRole,
    FormattingCulture, ResourceCulture, TimeZoneOffsetMinutes,
    FirmwareMode, PageSizeBytes
}
public readonly record struct SupplementalOsFact(SupplementalOsItem Item, string? Value);
public sealed record SuppliedSupplementalOsInventory(Guid Scope, SupplementalOsSource Source,
    DateTimeOffset ObservedAt, SupplementalOsCoverage Coverage, IReadOnlyList<SupplementalOsFact> Facts);

/// <summary>Projects allowlisted facts from approved supplied OS snapshots. Never queries the OS or exports unreviewed labels.</summary>
public static class ApprovedOsSupplementalInventory
{
    private static readonly SupplementalOsSource[] Sources = Enum.GetValues<SupplementalOsSource>();
    private const int MaximumFacts = 64;
    private const string CoverageText = "Approved supplied OS runtime, SDK, feature, role, regional and system observations only. No live Windows collection or installation is inferred.";

    public static Collection Project(Guid approvedScope, IReadOnlyCollection<SupplementalOsSource> selectedSources,
        IReadOnlyCollection<SuppliedSupplementalOsInventory> samples, DateTimeOffset assessedAt)
    {
        ArgumentNullException.ThrowIfNull(selectedSources);
        ArgumentNullException.ThrowIfNull(samples);
        if (approvedScope == Guid.Empty || assessedAt == default || selectedSources.Count == 0 ||
            selectedSources.Count > Sources.Length || samples.Count > Sources.Length * 2 ||
            selectedSources.Any(source => !Enum.IsDefined(source)) || selectedSources.Distinct().Count() != selectedSources.Count)
            return new(RunStatus.Partial, CoverageText, [], "SupplementalOsScopeOrLimit");
        var at = assessedAt.ToUniversalTime();
        var rows = new List<Observation>();
        bool incomplete = false;
        foreach (var source in selectedSources.Order())
        {
            string entity = "os.supplemental." + source;
            string provenance = "Approved supplied OS " + source + " evidence";
            var candidates = samples.Where(sample => sample is not null && sample.Source == source &&
                sample.Scope == approvedScope).Take(2).ToArray();
            var sample = candidates.Length == 1 ? candidates[0] : null;
            var facts = sample?.Facts;
            string state = candidates.Length switch { 0 => "NotCollected", 1 => "InvalidEvidence", _ => "Ambiguous" };
            DateTimeOffset observed = at;
            if (sample is not null && facts is not null && sample.ObservedAt != default && sample.ObservedAt <= assessedAt &&
                Enum.IsDefined(sample.Coverage))
            {
                if (facts.Count > MaximumFacts)
                    state = "LimitExceeded";
                else if (sample.Coverage is SupplementalOsCoverage.Complete or SupplementalOsCoverage.Truncated || facts.Count == 0)
                {
                    state = sample.Coverage.ToString();
                    observed = sample.ObservedAt.ToUniversalTime();
                }
            }

            incomplete |= state != "Complete";
            Add(entity, "sourceCoverage", state);
            if (state is not ("Complete" or "Truncated"))
            {
                Add(entity, "observedFactCount", null, "NotCollected");
                continue;
            }

            int invalid = facts!.Count(fact => !Enum.IsDefined(fact.Item) || SourceOf(fact.Item) != source);
            incomplete |= invalid != 0;
            Add(entity, "rejectedFactCount", invalid);
            Add(entity, "observedFactCount", facts!.Count);
            foreach (var group in facts!.Where(fact => Enum.IsDefined(fact.Item) && SourceOf(fact.Item) == source)
                .GroupBy(fact => fact.Item).OrderBy(group => group.Key))
            {
                var item = group.Key;
                string itemEntity = entity + "." + item;
                var values = group.Select(fact => fact.Value).Distinct(StringComparer.Ordinal).ToArray();
                if (source is SupplementalOsSource.Runtime or SupplementalOsSource.Sdk)
                {
                    var versions = values.Where(ValidVersion).Order(StringComparer.Ordinal).ToArray();
                    incomplete |= versions.Length != values.Length;
                    Add(itemEntity, "validVersionCount", versions.Length);
                    Add(itemEntity, "unresolvedVersionCount", values.Length - versions.Length);
                    for (int i = 0; i < versions.Length; i++)
                        Add(itemEntity, "observedVersion" + (i + 1).ToString(System.Globalization.CultureInfo.InvariantCulture), versions[i]);
                }
                else
                {
                    object? value = values.Length == 1 ? Normalize(item, values[0]) : null;
                    string valueState = values.Length > 1 ? "Ambiguous" :
                        values[0] is null ? "NotCollected" : value is null ? "InvalidEvidence" : "Present";
                    incomplete |= valueState != "Present";
                    Add(itemEntity, "observedValue", value, valueState);
                }
            }

            void Add(string group, string field, object? value, string status = "Present") =>
                rows.Add(new(group, field, value, provenance, observed, ValueStatus: status,
                    Classification: DataClassification.Restricted));
        }
        return new(incomplete ? RunStatus.Partial : RunStatus.Success, CoverageText, rows.AsReadOnly());
    }

    private static bool ValidVersion(string? value) =>
        value is { Length: > 0 and <= 24 } && value.Count(c => c == '.') == 2 &&
        value.All(c => char.IsAsciiDigit(c) || c == '.') && Version.TryParse(value, out _);

    private static SupplementalOsSource SourceOf(SupplementalOsItem item) => item switch
    {
        SupplementalOsItem.DotNet or SupplementalOsItem.WindowsDesktopRuntime or SupplementalOsItem.AspNetCoreRuntime
            => SupplementalOsSource.Runtime,
        SupplementalOsItem.DotNetSdk => SupplementalOsSource.Sdk,
        SupplementalOsItem.NetFrameworkFeature or SupplementalOsItem.HypervisorPlatformFeature or SupplementalOsItem.WslFeature
            => SupplementalOsSource.OptionalFeature,
        SupplementalOsItem.WebServerRole or SupplementalOsItem.FileServicesRole or SupplementalOsItem.HyperVRole
            => SupplementalOsSource.ServerRole,
        SupplementalOsItem.FormattingCulture or SupplementalOsItem.ResourceCulture or SupplementalOsItem.TimeZoneOffsetMinutes
            => SupplementalOsSource.Regional,
        _ => SupplementalOsSource.System
    };

    private static object? Normalize(SupplementalOsItem item, string? value)
    {
        if (value is null || value.Length is 0 or > 32) return null;
        switch (SourceOf(item))
        {
            case SupplementalOsSource.OptionalFeature:
            case SupplementalOsSource.ServerRole:
                return value is "Enabled" or "Disabled" or "Pending" or "NotInstalled" ? value : null;
        }
        return item switch
        {
            SupplementalOsItem.FormattingCulture or SupplementalOsItem.ResourceCulture => value is "Invariant" or "en-US" or "en-GB" or "fa-IR" or "fr-FR" or "de-DE" or "ja-JP" or "zh-CN" or
                "ar-SA" or "es-ES" or "pt-BR" ? value : null,
            SupplementalOsItem.TimeZoneOffsetMinutes => int.TryParse(value, System.Globalization.NumberStyles.AllowLeadingSign,
                System.Globalization.CultureInfo.InvariantCulture, out int offset) && offset is >= -840 and <= 840 ? offset : null,
            SupplementalOsItem.FirmwareMode => value is "BIOS" or "UEFI" ? value : null,
            SupplementalOsItem.PageSizeBytes => int.TryParse(value, System.Globalization.NumberStyles.None,
                System.Globalization.CultureInfo.InvariantCulture, out int size) && size is >= 1024 and <= 1048576 &&
                (size & (size - 1)) == 0 ? size : null,
            _ => null
        };
    }
}
