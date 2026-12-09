using System.Globalization;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using EMI.Abstractions;
using EMI.Domain;

namespace EMI.Infrastructure.Windows.Collectors;

public sealed class WindowsScheduledTaskCollector : ICollector
{
    internal const int MaximumTasksPerFolder = 128;
    private const int IncludeHiddenTasks = 1;
    // Microsoft Task Scheduler success constants: SCHED_S_TASK_HAS_NOT_RUN.
    private const uint TaskHasNotRun = 0x00041303;
    private static readonly string[] SelectedFolders = [@"\", @"\Microsoft\Windows\Defrag", @"\Microsoft\Windows\Time Synchronization"];

    private readonly Func<bool> isSupported;
    private readonly Func<CancellationToken, IReadOnlyList<FolderSnapshot>> readFolders;

    public WindowsScheduledTaskCollector() : this(OperatingSystem.IsWindows, ReadLocalFolders)
    {
    }

    internal WindowsScheduledTaskCollector(Func<bool> isSupported,
        Func<CancellationToken, IReadOnlyList<FolderSnapshot>> readFolders)
    {
        this.isSupported = isSupported;
        this.readFolders = readFolders;
    }

    public CollectorDescriptor Descriptor { get; } = new("20", "Scheduled tasks");

    public Task<Collection> CollectAsync(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (!isSupported())
            return Task.FromResult(new Collection(RunStatus.NotSupported, "Live collection requires Windows.", []));

        var observations = new List<Observation>();
        bool limited = false;
        foreach (var folder in readFolders(cancellationToken))
        {
            cancellationToken.ThrowIfCancellationRequested();
            string source = $"TaskScheduler:LocalMachine/{folder.Path}";
            var observedAt = DateTimeOffset.UtcNow;
            limited |= folder.Limited;
            Add(source, "observedTaskCount", folder.Status == "Present" ? folder.Entries.Count : null,
                folder.Status, "count");
            string coverage = folder.Status switch
            {
                "Present" when folder.Limited => "Truncated",
                "Present" when folder.Failures > 0 => "Partial",
                "Present" => "Complete",
                "Missing" => "Missing",
                "NotAccessible" => "NotAccessible",
                _ => "Unresolved"
            };
            observations.Add(new Observation(source, "folderEvidenceCoverage", coverage, source, observedAt,
                EvidenceType: "Inferred", Classification: DataClassification.Restricted));
            if (folder.Failures > 0)
                Add(source, "unreadableTaskCount", folder.Failures, "Present", "count");

            foreach (var task in folder.Entries)
            {
                cancellationToken.ThrowIfCancellationRequested();
                string? state = task.State switch
                {
                    1 => "Disabled",
                    2 => "Queued",
                    3 => "Ready",
                    4 => "Running",
                    _ => null
                };
                string entity = $"task:{task.Path}";
                Add(entity, "path", task.Path, "Present");
                Add(entity, "enabled", task.Enabled, "Present");
                Add(entity, "stateCode", task.State, "Present");
                Add(entity, "state", state, state is null ? "Unresolved" : "Present");
                var lastResult = task.LastResult ?? new LastResultEvidence(null, "NotCollected");
                uint? lastCode = lastResult.Status == "Present" ? lastResult.Code : null;
                string resultStatus = lastCode.HasValue ? "Present" :
                    lastResult.Status == "Present" ? "Unresolved" : lastResult.Status;
                string resultSource = $"{source}; IRegisteredTask.LastTaskResult";
                observations.Add(new(entity, "lastTaskResultCode", lastCode, resultSource, observedAt,
                    ValueStatus: resultStatus, Classification: DataClassification.Restricted));
                observations.Add(new(entity, "lastTaskResultKind", lastCode switch
                    {
                        TaskHasNotRun => "TaskHasNotRun",
                        not null => "ReportedCode",
                        _ => null
                    }, resultSource, observedAt, ValueStatus: resultStatus, EvidenceType: "Inferred",
                    Classification: DataClassification.Restricted));
            }

            void Add(string entity, string field, object? value, string status, string? unit = null) =>
                observations.Add(new Observation(entity, field, value, source, observedAt, unit, status,
                    Classification: DataClassification.Restricted));
        }
        return Task.FromResult(new Collection(RunStatus.Partial,
            "Visible local tasks from the root, Defrag and Time Synchronization folders. Task actions and principals were not queried.",
            observations, limited ? "ScheduledTaskInventoryLimit" : null));
    }

    private static IReadOnlyList<FolderSnapshot> ReadLocalFolders(CancellationToken token)
    {
        if (!OperatingSystem.IsWindows())
            throw new PlatformNotSupportedException();

        var serviceType = Type.GetTypeFromProgID("Schedule.Service");
        if (serviceType is null)
            return SelectedFolders.Select(path => new FolderSnapshot(path, [], "Missing")).ToArray();

        object? service = null;
        try
        {
            service = Activator.CreateInstance(serviceType) ?? throw new IOException("Task Scheduler activation failed.");
            // With no server or credential parameters, Connect targets the local machine and current token.
            ((dynamic)service).Connect();
            var snapshots = new List<FolderSnapshot>(SelectedFolders.Length);
            foreach (string path in SelectedFolders)
                snapshots.Add(ReadFolder(service, path, token));
            return snapshots;
        }
        catch (COMException ex)
        {
            return SelectedFolders.Select(path => new FolderSnapshot(path, [], FailureStatus(ex.ErrorCode))).ToArray();
        }
        finally
        {
            Release(service);
        }
    }

    [SupportedOSPlatform("windows")]
    private static FolderSnapshot ReadFolder(object service, string path, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        object? folder = null;
        object? tasks = null;
        try
        {
            folder = ((dynamic)service).GetFolder(path);
            tasks = ((dynamic)folder!).GetTasks(IncludeHiddenTasks);
            int total = ((dynamic)tasks!).Count;
            var rows = new List<TaskEntry>();
            int failures = 0;
            // IRegisteredTaskCollection uses one-based indexing.
            for (int index = 1; index <= Math.Min(total, MaximumTasksPerFolder); index++)
            {
                token.ThrowIfCancellationRequested();
                object? task = null;
                try
                {
                    task = ((dynamic)tasks!)[index];
                    dynamic entry = task!;
                    rows.Add(new TaskEntry((string)entry.Path, (bool)entry.Enabled, (int)entry.State,
                        ReadLastResult(() => (object?)entry.LastTaskResult)));
                }
                catch (COMException)
                {
                    failures++;
                }
                finally
                {
                    Release(task);
                }
            }

            return new FolderSnapshot(path, rows, "Present", total > MaximumTasksPerFolder, failures);
        }
        catch (COMException ex)
        {
            return new FolderSnapshot(path, [], FailureStatus(ex.ErrorCode));
        }
        finally
        {
            Release(tasks);
            Release(folder);
        }
    }

    internal static LastResultEvidence ReadLastResult(Func<object?> read)
    {
        try
        {
            uint? code = read() switch
            {
                int signed => unchecked((uint)signed),
                uint unsigned => unsigned,
                string text when text.Length <= 11 &&
                    uint.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out uint number) => number,
                string text when text.Length <= 11 &&
                    int.TryParse(text, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out int number) =>
                    unchecked((uint)number),
                _ => null
            };
            return new(code, code.HasValue ? "Present" : "Unresolved");
        }
        catch (COMException ex)
        {
            return new(null, FailureStatus(ex.ErrorCode));
        }
        catch (UnauthorizedAccessException)
        {
            return new(null, "NotAccessible");
        }
        catch (Microsoft.CSharp.RuntimeBinder.RuntimeBinderException)
        {
            return new(null, "Unresolved");
        }
    }

    private static string FailureStatus(int error) => unchecked((uint)error) switch
    {
        0x80070002 or 0x80070003 => "Missing",
        0x80070005 or 0x80041315 => "NotAccessible",
        _ => "Unresolved"
    };

    [SupportedOSPlatform("windows")]
    private static void Release(object? value)
    {
        if (value is not null && Marshal.IsComObject(value))
            Marshal.ReleaseComObject(value);
    }

    internal sealed record LastResultEvidence(uint? Code, string Status);
    internal sealed record TaskEntry(string Path, bool Enabled, int State, LastResultEvidence? LastResult = null);
    internal sealed record FolderSnapshot(string Path, IReadOnlyList<TaskEntry> Entries, string Status,
        bool Limited = false, int Failures = 0);
}
