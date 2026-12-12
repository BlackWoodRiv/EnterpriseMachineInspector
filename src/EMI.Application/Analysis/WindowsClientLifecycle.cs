namespace EMI.Application.Analysis;

public enum WindowsClientEditionFamily { HomeOrPro, EnterpriseOrEducation }
public enum WindowsClientChannel { GeneralAvailability, LongTermServicing, Unknown }
public enum PublishedServicingState { Unknown, BeforeAvailability, WithinPublishedWindow, PastPublishedEnd }

public readonly record struct WindowsClientLifecycleAssessment(
    PublishedServicingState State, DateOnly? AvailableFrom, DateOnly? EndOfUpdates,
    DateOnly? SourceRevision);

/// <summary>Offline, edition-aware lookup for a deliberately bounded published release table.</summary>
public static class WindowsClientLifecycle
{
    // Microsoft Windows Release Health's Supported versions of Windows client table, 2026-09-29.
    // https://learn.microsoft.com/en-us/windows/release-health/supported-versions-windows-client
    private static readonly DateOnly Revision = new(2026, 9, 29);

    /// <summary>
    /// The final Windows 10 GA release only. Extended Security Updates and LTSC are not assessed.
    /// </summary>
    public static WindowsClientLifecycleAssessment AssessWindows10(
        string? release, int build, WindowsClientEditionFamily? family, WindowsClientChannel channel, DateOnly asOf)
    {
        if (asOf == default || release != "22H2" || build != 19045 ||
            channel != WindowsClientChannel.GeneralAvailability ||
            family is not (WindowsClientEditionFamily.HomeOrPro or WindowsClientEditionFamily.EnterpriseOrEducation))
            return default;

        // Availability/build: https://learn.microsoft.com/en-us/windows/release-health/release-information
        // End of regular updates and announcement revision:
        // https://learn.microsoft.com/en-us/lifecycle/announcements/windows-10-22h2-end-of-support-update
        DateOnly start = new(2022, 10, 18);
        DateOnly end = new(2025, 10, 14);
        var state = asOf < start ? PublishedServicingState.BeforeAvailability :
            asOf > end ? PublishedServicingState.PastPublishedEnd : PublishedServicingState.WithinPublishedWindow;
        return new(state, start, end, new DateOnly(2023, 4, 27));
    }

    /// <summary>
    /// Requires independently established Windows 11 release, build, edition family and servicing
    /// channel. It makes no claim about installed updates, entitlement, ESU, activation or join.
    /// </summary>
    public static WindowsClientLifecycleAssessment AssessWindows11(
        string? release, int build, WindowsClientEditionFamily? family, WindowsClientChannel channel, DateOnly asOf)
    {
        if (asOf == default || channel != WindowsClientChannel.GeneralAvailability ||
            family is not (WindowsClientEditionFamily.HomeOrPro or WindowsClientEditionFamily.EnterpriseOrEducation))
            return default;

        (DateOnly Start, DateOnly HomeEnd, DateOnly EnterpriseEnd)? entry = (release, build) switch
        {
            ("24H2", 26100) => (new(2024, 10, 1), new(2026, 10, 13), new(2027, 10, 12)),
            ("25H2", 26200) => (new(2025, 9, 30), new(2027, 10, 12), new(2028, 10, 10)),
            ("26H1", 28000) => (new(2026, 2, 10), new(2028, 3, 14), new(2029, 3, 13)),
            ("26H2", 26300) => (new(2026, 9, 29), new(2028, 10, 10), new(2029, 10, 9)),
            _ => null
        };
        if (entry is not { } row)
            return default;

        DateOnly end = family == WindowsClientEditionFamily.HomeOrPro ? row.HomeEnd : row.EnterpriseEnd;
        PublishedServicingState state = asOf < row.Start ? PublishedServicingState.BeforeAvailability :
            asOf > end ? PublishedServicingState.PastPublishedEnd : PublishedServicingState.WithinPublishedWindow;
        return new(state, row.Start, end, Revision);
    }
}
