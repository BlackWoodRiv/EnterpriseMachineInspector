using System.Security;

namespace EMI.Application.Analysis;

/// <summary>An already scoped reader; adapters must implement cooperative cancellation and their own I/O timeout.</summary>
public interface IWindowsEventRecordCursor : IDisposable
{
    /// <summary>Returns null only after source exhaustion; provider errors must not be reported as empty.</summary>
    WindowsEventRecordFields? ReadNext(CancellationToken cancellationToken);
}

public enum WindowsEventReadOutcome { SourceExhausted, RecordLimitReached, AccessDenied, SourceUnavailable, InvalidRecord }

public sealed record WindowsEventReadResult(WindowsEventReadOutcome Outcome, IReadOnlyList<WindowsEventRecordEvidence> Records);

/// <summary>Enforces a per-read budget over an injected, already authorized cursor; never selects a channel.</summary>
public static class BoundedWindowsEventRead
{
    public const int MaxRecords = 1024;

    /// <summary>
    /// Reads no more than the given limit and never looks ahead to claim exhaustion.
    /// A source must apply the supplied predicate; any inconsistent metadata stops the read without being exposed.
    /// </summary>
    public static WindowsEventReadResult Read(
        EventUtcInterval interval, WindowsEventLevels levels, int maxRecords,
        Func<string, CancellationToken, IWindowsEventRecordCursor> openAuthorizedCursor,
        Func<WindowsEventRecordFields, bool>? probeMessageAvailability = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(openAuthorizedCursor);
        if (maxRecords is < 1 or > MaxRecords)
            throw new ArgumentOutOfRangeException(nameof(maxRecords));
        string predicate = WindowsEventQueryFilter.Build(interval, levels);
        cancellationToken.ThrowIfCancellationRequested();

        var records = new List<WindowsEventRecordEvidence>(maxRecords);
        WindowsEventReadResult Finish(WindowsEventReadOutcome outcome)
        {
            cancellationToken.ThrowIfCancellationRequested();
            return new(outcome, records.AsReadOnly());
        }

        try
        {
            using var cursor = openAuthorizedCursor(predicate, cancellationToken);
            while (records.Count < maxRecords)
            {
                cancellationToken.ThrowIfCancellationRequested();
                var next = cursor.ReadNext(cancellationToken);
                cancellationToken.ThrowIfCancellationRequested();

                if (next is not { } fields)
                    return Finish(WindowsEventReadOutcome.SourceExhausted);
                if (fields.RecordId <= 0 || fields.EventId is < 0 or > ushort.MaxValue || fields.Created == default ||
                    fields.Created < interval.StartUtc || fields.Created >= interval.EndUtc || fields.Level > 5 ||
                    (levels & (WindowsEventLevels)(1 << fields.Level)) == 0)
                    return Finish(WindowsEventReadOutcome.InvalidRecord);

                var evidence = WindowsEventRecordProjection.Project(fields,
                    probeMessageAvailability is null ? null : () => probeMessageAvailability(fields));
                cancellationToken.ThrowIfCancellationRequested();
                records.Add(evidence);
            }
            return Finish(WindowsEventReadOutcome.RecordLimitReached);
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or SecurityException)
        {
            return Finish(WindowsEventReadOutcome.AccessDenied);
        }
        catch (IOException)
        {
            return Finish(WindowsEventReadOutcome.SourceUnavailable);
        }
    }
}
