using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using EMI.Abstractions;
using EMI.Domain;

namespace EMI.Infrastructure.Windows.Collectors;

/// <summary>Opt-in read-only AppX/MSIX count for the current Windows user, never other profiles.</summary>
public sealed class ApprovedAppxPackageCollector : ICollector
{
    public const int MaximumPackages = 8192;
    public const int MaximumSeconds = 15;
    private const string Source = "Local Get-AppxPackage, current user, Main/Framework/Resource/Bundle/Optional";
    private const string Query = """
        $ErrorActionPreference = 'Stop'
        $ProgressPreference = 'SilentlyContinue'
        $WarningPreference = 'SilentlyContinue'
        try {
            $manifest = Join-Path $PSHOME 'Modules/Appx/Appx.psd1'
            if (-not (Test-Path -LiteralPath $manifest -PathType Leaf)) { [Console]::WriteLine('Unsupported'); exit 0 }
            Import-Module -Name $manifest -ErrorAction Stop
            $sample = Appx\Get-AppxPackage -PackageTypeFilter Main,Framework,Resource,Bundle,Optional |
                Select-Object -First 8193 | Measure-Object
            [Console]::WriteLine($sample.Count.ToString([Globalization.CultureInfo]::InvariantCulture))
        } catch {
            if ($_.CategoryInfo.Category -eq 'PermissionDenied' -or
                $_.Exception -is [UnauthorizedAccessException] -or $_.Exception.HResult -eq -2147024891) {
                [Console]::WriteLine('AccessDenied')
            } else {
                [Console]::WriteLine('Unavailable')
            }
        }
        """;

    private readonly ICollector baseline;
    private readonly DateTimeOffset startsAt;
    private readonly TimeProvider clock;
    private readonly Func<CancellationToken, Task<Result>> read;

    public ApprovedAppxPackageCollector(DateTimeOffset approvedAt)
        : this(new WindowsSoftwareCollector(), approvedAt, TimeProvider.System, ReadLocalAsync) { }

    internal ApprovedAppxPackageCollector(ICollector baseline, DateTimeOffset approvedAt,
        TimeProvider clock, Func<CancellationToken, Task<Result>> read)
    {
        if (approvedAt == default) throw new ArgumentOutOfRangeException(nameof(approvedAt));
        this.baseline = baseline;
        startsAt = approvedAt;
        this.clock = clock;
        this.read = read;
    }

    public CollectorDescriptor Descriptor => baseline.Descriptor;

    public async Task<Collection> CollectAsync(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var inventory = await baseline.CollectAsync(cancellationToken).ConfigureAwait(false);
        if (inventory.Status is not (RunStatus.Success or RunStatus.Partial)) return inventory;
        var started = clock.GetUtcNow();
        var result = new Result("OutsideApprovalWindow");
        if (InScope(started))
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeout.CancelAfter(TimeSpan.FromSeconds(MaximumSeconds));
            try { result = await read(timeout.Token).ConfigureAwait(false); }
            catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
            { result = new("TimedOut"); }
            catch (Exception ex) when (ex is UnauthorizedAccessException or Win32Exception { NativeErrorCode: 5 })
            { result = new("AccessDenied"); }
            catch (Exception ex) when (ex is Win32Exception or IOException or InvalidOperationException)
            { result = new("Unavailable"); }
            cancellationToken.ThrowIfCancellationRequested();
        }
        var ended = clock.GetUtcNow();
        if (ended < started || !InScope(ended)) result = new("OutsideApprovalWindow");

        const string entity = "software.currentUserAppx";
        var rows = new List<Observation>(inventory.Observations)
        {
            new(entity, "packageCoverage", result.Coverage, Source, ended.ToUniversalTime(),
                EvidenceType: "Inferred", Classification: DataClassification.Restricted),
            new(entity, "registeredPackageCount", result.Count, Source, ended.ToUniversalTime(), "count",
                ValueStatus: result.Coverage switch
                {
                    "Observed" => "Present",
                    "AccessDenied" => "NotAccessible",
                    "Unsupported" => "NotSupported",
                    "OutsideApprovalWindow" => "NotCollected",
                    _ => "Unresolved"
                }, EvidenceType: "Observed", Classification: DataClassification.Restricted)
        };
        return inventory with { Status = RunStatus.Partial, Observations = rows.AsReadOnly(),
            Coverage = inventory.Coverage + " Approved local AppX/MSIX counts apply only to the current user." };

        bool InScope(DateTimeOffset at) => at >= startsAt && at - startsAt < TimeSpan.FromMinutes(2);
    }

    internal readonly record struct Result(string Coverage, int? Count = null);

    internal static Result ParseResult(string output)
    {
        string value = output.Trim();
        if (value is "Unsupported" or "AccessDenied" or "Unavailable") return new(value);
        if (!int.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out int count))
            return new("Unavailable");
        return count <= MaximumPackages ? new("Observed", count) : new("LimitExceeded");
    }

    private static async Task<Result> ReadLocalAsync(CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        if (!OperatingSystem.IsWindows()) return new("Unsupported");
        string shell = Path.Combine(Environment.SystemDirectory, @"WindowsPowerShell\v1.0\powershell.exe");
        var startInfo = new ProcessStartInfo(shell)
        {
            UseShellExecute = false, CreateNoWindow = true,
            RedirectStandardOutput = true, RedirectStandardError = true
        };
        foreach (string value in new[] { "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", Query })
            startInfo.ArgumentList.Add(value);
        using var child = new Process { StartInfo = startInfo };
        if (!child.Start()) return new("Unavailable");
        var discardErrors = child.StandardError.BaseStream.CopyToAsync(Stream.Null, token);
        try
        {
            var output = new char[64];
            int length = 0;
            while (length < output.Length)
            {
                int read = await child.StandardOutput.ReadAsync(output.AsMemory(length), token).ConfigureAwait(false);
                if (read == 0) break;
                length += read;
            }
            if (length == output.Length) return new("Unavailable");
            await child.WaitForExitAsync(token).ConfigureAwait(false);
            return child.ExitCode == 0 ? ParseResult(new string(output, 0, length)) : new("Unavailable");
        }
        finally
        {
            try { if (!child.HasExited) child.Kill(); }
            catch (Exception ex) when (ex is Win32Exception or InvalidOperationException) { }
            try { await discardErrors.ConfigureAwait(false); }
            catch (Exception ex) when (ex is OperationCanceledException or IOException) { }
        }
    }
}
