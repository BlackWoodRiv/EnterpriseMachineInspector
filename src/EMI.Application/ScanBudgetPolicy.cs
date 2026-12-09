namespace EMI.Application;

public readonly record struct ScanBudgetPreset(string Profile, TimeSpan Total, TimeSpan CollectorMaximum);

public enum ScanBudgetPresetState { Resolved, Missing, InvalidPolicy }

public readonly record struct ScanBudgetPresetResolution(ScanBudgetPresetState State, ScanBudgetPreset? Preset);

/// <summary>Resolves an explicit profile planning budget; it never schedules or authorizes a scan.</summary>
public static class ScanBudgetPolicy
{
    public const int MaximumPresets = 12;

    public static ScanBudgetPresetResolution Resolve(string profile, IReadOnlyList<ScanBudgetPreset> presets)
    {
        ArgumentNullException.ThrowIfNull(presets);
        if (!IsProfile(profile) || presets.Count > MaximumPresets)
            return new(ScanBudgetPresetState.InvalidPolicy, null);

        var seen = new HashSet<string>(StringComparer.Ordinal);
        ScanBudgetPreset? matching = null;
        foreach (var preset in presets)
        {
            if (!IsProfile(preset.Profile) || !seen.Add(preset.Profile) ||
                preset.Total <= TimeSpan.Zero || preset.CollectorMaximum <= TimeSpan.Zero ||
                preset.CollectorMaximum > preset.Total)
                return new(ScanBudgetPresetState.InvalidPolicy, null);

            if (string.Equals(profile, preset.Profile, StringComparison.Ordinal))
                matching = preset;
        }

        return matching is { } value
            ? new(ScanBudgetPresetState.Resolved, value)
            : new(ScanBudgetPresetState.Missing, null);
    }

    private static bool IsProfile(string? profile) =>
        profile is not null && (profile == "custom" || Catalog.IsNamedProfile(profile));
}
