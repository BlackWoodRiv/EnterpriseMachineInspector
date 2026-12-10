using System.Diagnostics;
using EMI.Application;

internal static class ConsoleTheme
{
    internal static bool Decorated => !Console.IsOutputRedirected &&
        !string.Equals(Environment.GetEnvironmentVariable("TERM"), "dumb", StringComparison.OrdinalIgnoreCase) &&
        string.IsNullOrEmpty(Environment.GetEnvironmentVariable("NO_COLOR"));

    internal static void WriteLine(string text, ConsoleColor color)
    {
        if (!Decorated)
        {
            Console.WriteLine(text);
            return;
        }
        Console.ForegroundColor = color;
        try { Console.WriteLine(text); }
        finally { Console.ResetColor(); }
    }
}

/// <summary>Human-only display of actual states. Terminal decoration never changes scan results.</summary>
internal sealed class ConsoleScanDisplay : IAsyncDisposable
{
    private static readonly char[] Spinner = ['|', '/', '-', '\\'];
    private readonly object gate = new();
    private readonly CancellationTokenSource stop = new();
    private readonly bool animated = ConsoleTheme.Decorated;
    private readonly Task? timer;
    private string? stage;
    private int frame;
    private int lastWidth;
    private bool disabled;
    private long lastFileUpdate;

    internal ConsoleScanDisplay() => timer = animated ? AnimateAsync() : null;

    internal void CollectionProgress(ScanProgress progress)
    {
        if (progress.ActiveModule is { } module)
            SetStage(FormattableString.Invariant(
                $"Collecting local inventory [{progress.Processed}/{progress.Total} processed] - {module}"));
        else
            SetStage(FormattableString.Invariant($"Collection ended [{progress.Processed}/{progress.Total} processed]."));
    }

    internal void FileInventoryProgress(FileInventoryProgress progress)
    {
        string prefix = FormattableString.Invariant($"File and folder inventory [{progress.Root}/{progress.Total}]");
        if (progress.Counts is { } counts)
            prefix += FormattableString.Invariant($" · {counts.Examined:N0} retained entries · {counts.Files:N0} files · {counts.Folders:N0} folders");
        if (progress.Outcome is { } result)
        {
            SetStage(prefix + " · " + result);
            return;
        }
        if (progress.Counts is null)
        {
            lastFileUpdate = Stopwatch.GetTimestamp();
            SetStage(prefix + " · checking approved scope");
            return;
        }
        lock (gate)
        {
            if (animated)
            {
                stage = prefix;
                RenderLine();
            }
            else if (Stopwatch.GetElapsedTime(lastFileUpdate) >= TimeSpan.FromSeconds(1))
            {
                lastFileUpdate = Stopwatch.GetTimestamp();
                SetStage(prefix);
            }
        }
    }

    internal void SetStage(string value)
    {
        lock (gate)
        {
            ClearLine();
            stage = value;
            // Keep each real transition in terminal scrollback; animation only adds a transient line.
            TryConsole(() => ConsoleTheme.WriteLine(value, ConsoleColor.Cyan));
            RenderLine();
        }
    }

    private async Task AnimateAsync()
    {
        using var ticks = new PeriodicTimer(TimeSpan.FromMilliseconds(150));
        try
        {
            while (await ticks.WaitForNextTickAsync(stop.Token).ConfigureAwait(false))
                lock (gate) RenderLine();
        }
        catch (OperationCanceledException) when (stop.IsCancellationRequested) { }
    }

    private void RenderLine()
    {
        if (!animated || stage is null) return;
        TryConsole(() =>
        {
            int terminalWidth = Console.WindowWidth;
            int width = terminalWidth <= 0 ? 72 : Math.Max(0, Math.Min(terminalWidth - 1, 96));
            if (width < 12) return;
            string line = $" {Spinner[frame++ % Spinner.Length]}  {stage}";
            if (line.Length > width) line = line[..width];
            Console.Write("\r" + line.PadRight(Math.Min(Math.Max(lastWidth, line.Length), width)));
            lastWidth = line.Length;
        });
    }

    private void ClearLine()
    {
        if (!animated || lastWidth == 0) return;
        TryConsole(() =>
        {
            int width = Console.WindowWidth;
            int pad = width <= 0 ? lastWidth : Math.Min(lastWidth, Math.Max(0, width - 1));
            Console.Write("\r" + new string(' ', pad) + "\r");
        });
        lastWidth = 0;
    }

    private void TryConsole(Action action)
    {
        if (disabled) return;
        try { action(); }
        catch (Exception ex) when (ex is IOException or InvalidOperationException or PlatformNotSupportedException)
        {
            disabled = true;
        }
    }

    public async ValueTask DisposeAsync()
    {
        stop.Cancel();
        if (timer is not null) await timer.ConfigureAwait(false);
        lock (gate) ClearLine();
        stop.Dispose();
    }
}
