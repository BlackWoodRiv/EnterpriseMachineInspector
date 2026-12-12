using System.Globalization;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Text.RegularExpressions;
using EMI.Abstractions;
using EMI.Domain;

namespace EMI.Infrastructure.Windows.Collectors;

/// <summary>Explicitly approved, read-only local KB inventory and stored update history.
/// QFE covers CBS only; history title tokens are not an authoritative update identity.</summary>
public sealed class ApprovedWindowsUpdateCollector : ICollector
{
    internal const int MaximumRows = 1024;
    private static readonly Regex KbToken = new(@"(?<![A-Za-z0-9])KB([0-9]{1,10})(?![A-Za-z0-9])",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(100));
    private readonly DateTimeOffset startsAt, expiresAt;
    private readonly TimeProvider clock;
    private readonly Func<bool> supported;
    private readonly Func<CancellationToken, Sample> inventory, history;

    public ApprovedWindowsUpdateCollector(DateTimeOffset approvedAt, DateTimeOffset expiresAt)
        : this(approvedAt, expiresAt, TimeProvider.System, OperatingSystem.IsWindows, ReadInventory, ReadHistory) { }

    internal ApprovedWindowsUpdateCollector(DateTimeOffset approvedAt, DateTimeOffset expiresAt, TimeProvider clock,
        Func<bool> supported, Func<CancellationToken, Sample> inventory, Func<CancellationToken, Sample> history)
    {
        if (approvedAt == default || expiresAt <= approvedAt)
            throw new ArgumentException("Expected an explicit update evidence approval window.");
        startsAt = approvedAt;
        this.expiresAt = expiresAt;
        this.clock = clock;
        this.supported = supported;
        this.inventory = inventory;
        this.history = history;
    }

    public CollectorDescriptor Descriptor { get; } = new("23", "Windows Update");

    public Task<Collection> CollectAsync(CancellationToken cancellationToken)
    {
        const string guidance = "Approved local CBS hotfix inventory and stored WUA history only. History KB tokens are title-derived, not proof of installation. No update search, download or installation.";
        cancellationToken.ThrowIfCancellationRequested();
        if (!supported())
            return Task.FromResult(new Collection(RunStatus.NotSupported, guidance, []));
        var start = clock.GetUtcNow();
        if (start < startsAt || start >= expiresAt)
            return Task.FromResult(new Collection(RunStatus.Skipped, guidance, [], "UpdateEvidenceScopeNotApproved"));
        var installed = Read(inventory, cancellationToken);
        var middle = clock.GetUtcNow();
        cancellationToken.ThrowIfCancellationRequested();
        if (middle < start || middle >= expiresAt) return Expired();
        var recorded = Read(history, cancellationToken);
        var end = clock.GetUtcNow();
        cancellationToken.ThrowIfCancellationRequested();
        if (end < middle || end >= expiresAt) return Expired();

        const string installedSource = "Local Win32_QuickFixEngineering.HotFixID (CBS only)";
        const string historySource = "Local WUA stored history: title-derived KB token, operation and result code";
        var rows = new List<Observation>();
        Add("windowsUpdate.coverage", "installedCoverage", installed.Coverage, installedSource, middle);
        Add("windowsUpdate.coverage", "historyCoverage", recorded.Coverage, historySource, end);
        Add("windowsUpdate.coverage", "installedUnmappedRows", installed.Unmapped, installedSource, middle, "count");
        Add("windowsUpdate.coverage", "historyUnmappedRows", recorded.Unmapped, historySource, end, "count");

        foreach (var kb in installed.Rows.Select(row => row.Kb).Distinct().Order())
        {
            cancellationToken.ThrowIfCancellationRequested();
            Add(Entity(kb), "presentInInstalledInventory", true, installedSource, middle);
        }
        foreach (var group in recorded.Rows.GroupBy(row => row.Kb).OrderBy(group => group.Key))
        {
            cancellationToken.ThrowIfCancellationRequested();
            Add(Entity(group.Key), "observedHistoryEvents", group.Count(), historySource, end, "count");
            Add(Entity(group.Key), "observedSuccessfulInstalls", group.Count(row => row.Operation == 1 && row.Result == 2),
                historySource, end, "count");
            Add(Entity(group.Key), "observedSuccessfulRemovals", group.Count(row => row.Operation == 2 && row.Result == 2),
                historySource, end, "count");
        }
        var finished = clock.GetUtcNow();
        cancellationToken.ThrowIfCancellationRequested();
        if (finished < end || finished >= expiresAt) return Expired();
        return Task.FromResult(new Collection(
            installed.Coverage == "CompleteSourceSample" && recorded.Coverage == "CompleteSourceSample"
                ? RunStatus.Success : RunStatus.Partial, guidance, rows.AsReadOnly()));

        static string Entity(uint kb) => "windowsUpdate.kb:" + kb.ToString(CultureInfo.InvariantCulture);
        Task<Collection> Expired() => Task.FromResult(new Collection(RunStatus.Partial, guidance, [], "UpdateEvidenceScopeExpired"));
        void Add(string entity, string field, object? value, string source, DateTimeOffset at, string? unit = null) =>
            rows.Add(new(entity, field, value, source, at.ToUniversalTime(), unit,
                ValueStatus: value is null ? "Unresolved" : "Present", Classification: DataClassification.Restricted));
    }

    private static Sample Read(Func<CancellationToken, Sample> source, CancellationToken token)
    {
        try { return source(token); }
        catch (UnauthorizedAccessException) { return new("AccessDenied", [], null); }
        catch (COMException ex)
        {
            return new(unchecked((uint)ex.ErrorCode) is 0x80070005 or 0x80041003
                ? "AccessDenied" : "Unavailable", [], null);
        }
        catch (Exception ex) when (ex is IOException or NotSupportedException or Microsoft.CSharp.RuntimeBinder.RuntimeBinderException)
        { return new("Unavailable", [], null); }
    }

    internal static uint? ParseInventoryKb(string? value) =>
        value is { Length: >= 3 and <= 12 } && value.StartsWith("KB", StringComparison.OrdinalIgnoreCase) &&
        uint.TryParse(value.AsSpan(2), NumberStyles.None, CultureInfo.InvariantCulture, out uint kb) && kb > 0
            ? kb : null;

    internal static uint? ParseHistoryKb(string? title)
    {
        if (title is null || title.Length > 4096) return null;
        try
        {
            uint? result = null;
            foreach (Match match in KbToken.Matches(title))
            {
                if (!uint.TryParse(match.Groups[1].Value, NumberStyles.None, CultureInfo.InvariantCulture, out uint kb) ||
                    kb == 0 || result.HasValue && result != kb) return null;
                result = kb;
            }
            return result;
        }
        catch (RegexMatchTimeoutException) { return null; }
    }

    private static Sample ReadInventory(CancellationToken token)
    {
        if (!OperatingSystem.IsWindows()) return new("Unavailable", [], null);
        return ReadWindowsInventory(token);
    }

    [SupportedOSPlatform("windows")]
    private static Sample ReadWindowsInventory(CancellationToken token)
    {
        object? locator = null, services = null, results = null;
        var rows = new List<Row>();
        int unmapped = 0, seen = 0;
        bool limited = false;
        try
        {
            token.ThrowIfCancellationRequested();
            var type = Type.GetTypeFromProgID("WbemScripting.SWbemLocator");
            if (type is null) return new("Unavailable", [], null);
            locator = Activator.CreateInstance(type);
            if (locator is null) return new("Unavailable", [], null);
            services = ((dynamic)locator).ConnectServer(".", @"root\cimv2");
            token.ThrowIfCancellationRequested();
            results = ((dynamic)services!).ExecQuery("SELECT HotFixID FROM Win32_QuickFixEngineering", "WQL", 48);
            foreach (object item in (System.Collections.IEnumerable)results!)
            {
                try
                {
                    token.ThrowIfCancellationRequested();
                    if (++seen > MaximumRows) { limited = true; break; }
                    uint? kb = ParseInventoryKb(((dynamic)item).HotFixID as string);
                    if (kb.HasValue) rows.Add(new(kb.Value, 0, 0)); else unmapped++;
                }
                finally { Release(item); }
            }
            return new(limited || unmapped != 0 ? "PartialSourceSample" : "CompleteSourceSample", rows.AsReadOnly(), unmapped);
        }
        finally { Release(results); Release(services); Release(locator); }
    }

    private static Sample ReadHistory(CancellationToken token)
    {
        if (!OperatingSystem.IsWindows()) return new("Unavailable", [], null);
        return ReadWindowsHistory(token);
    }

    [SupportedOSPlatform("windows")]
    private static Sample ReadWindowsHistory(CancellationToken token)
    {
        object? session = null, searcher = null, entries = null;
        var rows = new List<Row>();
        int unmapped = 0;
        try
        {
            token.ThrowIfCancellationRequested();
            var type = Type.GetTypeFromProgID("Microsoft.Update.Session");
            if (type is null) return new("Unavailable", [], null);
            session = Activator.CreateInstance(type);
            if (session is null) return new("Unavailable", [], null);
            searcher = ((dynamic)session).CreateUpdateSearcher();
            token.ThrowIfCancellationRequested();
            int total = ((dynamic)searcher!).GetTotalHistoryCount();
            if (total < 0) return new("Unavailable", [], null);
            if (total == 0) return new("CompleteSourceSample", [], 0);
            int requested = Math.Min(total, MaximumRows);
            token.ThrowIfCancellationRequested();
            entries = ((dynamic)searcher!).QueryHistory(0, requested);
            int returned = ((dynamic)entries!).Count;
            if (returned < 0 || returned > requested) return new("Unavailable", [], null);
            for (int i = 0; i < returned; i++)
            {
                token.ThrowIfCancellationRequested();
                object? entry = null;
                try
                {
                    entry = ((dynamic)entries!)[i];
                    dynamic item = entry!;
                    uint? kb = ParseHistoryKb(item.Title as string);
                    int operation = (int)item.Operation, result = (int)item.ResultCode;
                    if (!kb.HasValue || operation is not (1 or 2) || result is < 0 or > 5)
                        unmapped++;
                    else
                        rows.Add(new(kb.Value, operation, result));
                }
                catch (COMException) { unmapped++; }
                catch (Microsoft.CSharp.RuntimeBinder.RuntimeBinderException) { unmapped++; }
                finally { Release(entry); }
            }
            token.ThrowIfCancellationRequested();
            int after = ((dynamic)searcher!).GetTotalHistoryCount();
            return new(total > requested || returned != requested || after != total || unmapped != 0
                ? "PartialSourceSample" : "CompleteSourceSample", rows.AsReadOnly(), unmapped);
        }
        finally { Release(entries); Release(searcher); Release(session); }
    }

    [SupportedOSPlatform("windows")]
    private static void Release(object? value)
    {
        if (value is not null && Marshal.IsComObject(value)) Marshal.ReleaseComObject(value);
    }

    internal sealed record Row(uint Kb, int Operation, int Result);
    internal sealed record Sample(string Coverage, IReadOnlyList<Row> Rows, int? Unmapped);
}
