using System.Globalization;

namespace EMI.Application.Analysis;

/// <summary>Explicit built-in Windows Event Log levels; no implied fallback for an empty selection.</summary>
[Flags]
public enum WindowsEventLevels
{
    LogAlways = 1 << 0,
    Critical = 1 << 1,
    Error = 1 << 2,
    Warning = 1 << 3,
    Information = 1 << 4,
    Verbose = 1 << 5
}

/// <summary>Builds a fixed-shape Windows Event Log filter; never opens or chooses a channel.</summary>
public static class WindowsEventQueryFilter
{
    private const WindowsEventLevels Supported = WindowsEventLevels.LogAlways | WindowsEventLevels.Critical |
        WindowsEventLevels.Error | WindowsEventLevels.Warning | WindowsEventLevels.Information | WindowsEventLevels.Verbose;

    /// <summary>
    /// Selects the explicit levels in [start, end), using UTC with seven fractional digits.
    /// This bounds the temporal query only, not the number of records returned by a provider.
    /// </summary>
    public static string Build(EventUtcInterval window, WindowsEventLevels levels)
    {
        if (window.StartUtc == default || window.EndUtc <= window.StartUtc ||
            window.EndUtc - window.StartUtc > TimeSpan.FromDays(EventRetentionWindow.MaxDays))
            throw new ArgumentException("Expected a positive query window no longer than 30 days.", nameof(window));

        if (levels == 0 || (levels & ~Supported) != 0)
            throw new ArgumentOutOfRangeException(nameof(levels), "Select at least one supported event level.");

        var clauses = new List<string>(6);
        for (int level = 0; level <= 5; level++)
        {
            // The one-bit masks map to the standard numeric event levels, including level zero.
            if ((levels & (WindowsEventLevels)(1 << level)) != 0)
                clauses.Add("Level = " + level.ToString(CultureInfo.InvariantCulture));
        }

        string start = FormatUtc(window.StartUtc);
        string end = FormatUtc(window.EndUtc);
        return $"*[System[({string.Join(" or ", clauses)}) and TimeCreated[@SystemTime >= '{start}' and @SystemTime < '{end}']]]";
    }

    private static string FormatUtc(DateTimeOffset value) =>
        value.ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss.fffffff'Z'", CultureInfo.InvariantCulture);
}
