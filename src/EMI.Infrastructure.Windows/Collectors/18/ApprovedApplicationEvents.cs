using System.Diagnostics;
using System.Runtime.InteropServices;
using EMI.Abstractions;
using EMI.Domain;

namespace EMI.Infrastructure.Windows.Collectors;

/// <summary>Counts one explicitly selected level. No event payload is rendered or exported.</summary>
public sealed partial class ApprovedApplicationEvents : ICollector
{
    public const int Limit = 10000;
    private const string Source = "Local Application event channel";
    private readonly DateTimeOffset end;
    private readonly int level;
    private readonly Func<DateTimeOffset> clock;

    public ApprovedApplicationEvents(int selectedLevel, DateTimeOffset approvedAt)
        : this(selectedLevel, approvedAt, () => DateTimeOffset.UtcNow) { }

    internal ApprovedApplicationEvents(int selectedLevel, DateTimeOffset approvedAt, Func<DateTimeOffset> now)
    {
        if (selectedLevel is < 1 or > 5) throw new ArgumentOutOfRangeException(nameof(selectedLevel));
        level = selectedLevel;
        end = approvedAt.ToUniversalTime();
        clock = now;
    }

    public CollectorDescriptor Descriptor { get; } = new("18", "Windows event logs");

    internal string Filter => FormattableString.Invariant(
        $"*[System[(Level={level}) and TimeCreated[@SystemTime >= '{end.AddDays(-30):yyyy-MM-ddTHH:mm:ss.fffffffZ}' and @SystemTime < '{end:yyyy-MM-ddTHH:mm:ss.fffffffZ}']]]");

    private bool Current() => (clock() - end).TotalSeconds is >= 0 and < 120;

    public Task<Collection> CollectAsync(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (!Current()) return Task.FromResult(Result("ApprovalExpired", null));
        if (!OperatingSystem.IsWindows()) return Task.FromResult(Result("NotSupported", null));
        try { return Task.FromResult(Query(cancellationToken)); }
        catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException)
        {
            return Task.FromResult(Result("NotSupported", null));
        }
    }

    // https://learn.microsoft.com/windows/win32/api/winevt/nf-winevt-evtnext
    [LibraryImport("wevtapi.dll", EntryPoint = "EvtQuery", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    private static partial nint Open(nint session, string channel, string xpath, uint flags);

    [LibraryImport("wevtapi.dll", EntryPoint = "EvtNext", SetLastError = true)]
    private static partial int Next(nint query, uint size, out nint item, uint timeout, uint flags, out uint returned);

    [LibraryImport("wevtapi.dll", EntryPoint = "EvtClose")]
    private static partial int Close(nint handle);

    private Collection Query(CancellationToken token)
    {
        var timer = Stopwatch.StartNew();
        nint query = Open(0, "Application", Filter, 1 | 0x200);
        if (query == 0) return Result(Error(Marshal.GetLastPInvokeError()), null);
        try
        {
            int Read()
            {
                if (Next(query, 1, out var item, 250, 0, out var returned) == 0)
                {
                    int error = Marshal.GetLastPInvokeError();
                    return error == 0 ? -1 : error;
                }
                if (item == 0) return -1;
                Close(item);
                return returned == 1 ? 0 : -1;
            }
            return Count(Read, () => timer.Elapsed.TotalSeconds >= 10, token);
        }
        finally { Close(query); }
    }

    internal Collection Count(Func<int> read, Func<bool> timedOut, CancellationToken token)
    {
        int count = 0;
        while (true)
        {
            token.ThrowIfCancellationRequested();
            if (!Current()) return Result("ApprovalExpired", null);
            if (timedOut()) return Result("Timeout", count == 0 ? null : count);
            int code = read();
            // The final native read can cross a deadline even when it reports end of data.
            token.ThrowIfCancellationRequested();
            if (!Current()) return Result("ApprovalExpired", null);
            if (timedOut()) return Result("Timeout", count == 0 ? null : count);
            if (code == 259) return Result("Exhausted", count);
            if (code != 0) return Result(Error(code), count == 0 ? null : count);
            if (++count == Limit) return Result("LimitReached", count);
        }
    }

    private static string Error(int code) => code switch
    {
        5 => "AccessDenied", 1460 or 258 => "Timeout", 15007 or 2 => "ChannelMissing",
        _ => "QueryFailed"
    };

    private Collection Result(string coverage, int? count)
    {
        var status = coverage switch
        {
            "NotSupported" => RunStatus.NotSupported,
            "AccessDenied" when count is null => RunStatus.AccessDenied,
            "ApprovalExpired" => RunStatus.Skipped,
            "ChannelMissing" or "QueryFailed" when count is null => RunStatus.Failed,
            _ => RunStatus.Partial
        };
        var rows = new List<Observation>
        {
            new("applicationEvents", "level", level, Source, end),
            new("applicationEvents", "startInclusiveUtc", end.AddDays(-30).ToString("O"), Source, end),
            new("applicationEvents", "endExclusiveUtc", end.ToString("O"), Source, end),
            new("applicationEvents", "queryCoverage", coverage, Source, end)
        };
        if (count.HasValue) rows.Add(new("applicationEvents", "observedCount", count.Value, Source, end, "count"));
        return new Collection(status, "Selected Application level only. Counts cover retained records; full retention is unverified.",
            rows, coverage == "Exhausted" ? null : coverage);
    }
}
