using System.Security;

namespace EMI.Application.Analysis;

/// <summary>Structured fields from an already authorized record; no provider name, channel or message text.</summary>
public readonly record struct WindowsEventRecordFields(long RecordId, int EventId, byte Level, DateTimeOffset Created);

public enum EventMessageAvailability { NotRequested, Available, Unavailable, AccessDenied, Failed }

public readonly record struct WindowsEventRecordEvidence(
    WindowsEventRecordFields Fields, EventMessageAvailability MessageStatus);

/// <summary>Preserves verified fields independently of an optional, separately scoped formatting probe.</summary>
public static class WindowsEventRecordProjection
{
    /// <summary>
    /// Does not choose or open a channel. The optional callback may return whether a message was formattable,
    /// never its text. A native adapter must translate provider-specific formatting errors at its own boundary.
    /// </summary>
    public static WindowsEventRecordEvidence Project(
        WindowsEventRecordFields fields, Func<bool>? probeMessageAvailability = null)
    {
        if (fields.RecordId <= 0 || fields.EventId is < 0 or > ushort.MaxValue || fields.Created == default)
            throw new ArgumentException("Expected valid structured event metadata.", nameof(fields));

        var normalized = fields with { Created = fields.Created.ToUniversalTime() };
        if (probeMessageAvailability is null)
            return new(normalized, EventMessageAvailability.NotRequested);

        EventMessageAvailability status;
        try
        {
            status = probeMessageAvailability() ? EventMessageAvailability.Available : EventMessageAvailability.Unavailable;
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or SecurityException)
        {
            status = EventMessageAvailability.AccessDenied;
        }
        catch (NotSupportedException)
        {
            status = EventMessageAvailability.Unavailable;
        }
        catch (Exception ex) when (ex is IOException or FormatException or InvalidOperationException)
        {
            status = EventMessageAvailability.Failed;
        }

        return new(normalized, status);
    }
}
