using System.ComponentModel;
using System.Diagnostics;

namespace EMI.Infrastructure.Windows.Collectors;

/// <summary>Runs only built-in, fixed, local inventory statements; captures one bounded scalar.</summary>
internal static class WindowsInventoryScalarQuery
{
    internal enum Kind { Appx, Vpn }

    private const string AppxQuery = """
        $ErrorActionPreference = 'Stop'
        $ProgressPreference = 'SilentlyContinue'
        $WarningPreference = 'SilentlyContinue'
        try {
            $manifest = Join-Path $PSHOME 'Modules/Appx/Appx.psd1'
            if (-not (Test-Path -LiteralPath $manifest -PathType Leaf)) { [Console]::WriteLine('Unsupported'); exit 0 }
            Import-Module -Name $manifest -ErrorAction Stop
            $counts = [int[]]::new(10)
            Appx\Get-AppxPackage -PackageTypeFilter Main,Framework,Resource,Bundle,Optional |
                Select-Object -First 8193 | ForEach-Object {
                    $counts[0]++
                    $bucket = switch ([string]$_.Architecture) {
                        'X86' { 1 }
                        'X64' { 2 }
                        'Arm' { 3 }
                        'Arm64' { 4 }
                        'Neutral' { 5 }
                        default { 6 }
                    }
                    $counts[$bucket]++
                    # Check only fixed public family identities. Never emit package identifiers.
                    switch ([string]$_.PackageFamilyName) {
                        'Microsoft.WindowsCalculator_8wekyb3d8bbwe' { $counts[7]++ }
                        'Microsoft.WindowsStore_8wekyb3d8bbwe' { $counts[8]++ }
                        'Microsoft.WindowsNotepad_8wekyb3d8bbwe' { $counts[9]++ }
                    }
                }
            $fields = $counts | ForEach-Object { $_.ToString([Globalization.CultureInfo]::InvariantCulture) }
            [Console]::WriteLine($fields -join ':')
        } catch {
            if ($_.CategoryInfo.Category -eq 'PermissionDenied' -or
                $_.Exception -is [UnauthorizedAccessException] -or $_.Exception.HResult -eq -2147024891) {
                [Console]::WriteLine('AccessDenied')
            } else {
                [Console]::WriteLine('Unavailable')
            }
        }
        """;

    private const string VpnQuery = """
        $ErrorActionPreference = 'Stop'
        $ProgressPreference = 'SilentlyContinue'
        $WarningPreference = 'SilentlyContinue'
        try {
            $manifest = Join-Path $PSHOME 'Modules/VpnClient/VpnClient.psd1'
            if (-not (Test-Path -LiteralPath $manifest -PathType Leaf)) { [Console]::WriteLine('Unsupported'); exit 0 }
            Import-Module -Name $manifest -ErrorAction Stop
            $sample = VpnClient\Get-VpnConnection |
                Select-Object -First 4097 | Measure-Object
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

    internal static async Task<string> ReadAsync(Kind query, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        if (!OperatingSystem.IsWindows()) return "Unsupported";
        string shell = Path.Combine(Environment.SystemDirectory, @"WindowsPowerShell\v1.0\powershell.exe");
        var startInfo = new ProcessStartInfo(shell)
        {
            UseShellExecute = false, CreateNoWindow = true,
            RedirectStandardOutput = true, RedirectStandardError = true
        };
        foreach (string value in new[] { "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", query switch
            {
                Kind.Appx => AppxQuery, Kind.Vpn => VpnQuery,
                _ => throw new ArgumentOutOfRangeException(nameof(query))
            } })
            startInfo.ArgumentList.Add(value);
        using var child = new Process { StartInfo = startInfo };
        if (!child.Start()) return "Unavailable";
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
            if (length == output.Length) return "Unavailable";
            await child.WaitForExitAsync(token).ConfigureAwait(false);
            return child.ExitCode == 0 ? new string(output, 0, length) : "Unavailable";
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
