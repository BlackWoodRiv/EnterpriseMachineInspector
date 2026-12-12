using System.Runtime.InteropServices;

namespace EMI.Infrastructure.Windows.Collectors;

/// <summary>Reports only the local machine's domain membership flag, never the returned name.</summary>
public static partial class WindowsDomainJoinEvidence
{
    public static (bool? Joined, string Status) Read(CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        if (!OperatingSystem.IsWindows()) return (null, "NotSupported");
        IntPtr name = IntPtr.Zero;
        try
        {
            // NULL server means the local computer. Do not dereference the name buffer.
            int error = NetGetJoinInformation(IntPtr.Zero, out name, out int joinStatus);
            token.ThrowIfCancellationRequested();
            return Interpret(error, joinStatus);
        }
        catch (EntryPointNotFoundException) { return (null, "NotSupported"); }
        catch (DllNotFoundException) { return (null, "NotSupported"); }
        finally { if (name != IntPtr.Zero) _ = NetApiBufferFree(name); }
    }

    internal static (bool? Joined, string Status) Interpret(int error, int joinStatus) =>
        error switch
        {
            5 => (null, "NotAccessible"),
            50 or 120 => (null, "NotSupported"),
            0 => joinStatus switch
            {
                1 or 2 => (false, "Present"),
                3 => (true, "Present"),
                _ => (null, "Unresolved")
            },
            _ => (null, "Unresolved")
        };

    // https://learn.microsoft.com/en-us/windows/win32/api/lmjoin/nf-lmjoin-netgetjoininformation
    [LibraryImport("netapi32.dll")]
    private static partial int NetGetJoinInformation(IntPtr server, out IntPtr name, out int status);

    [LibraryImport("netapi32.dll")]
    private static partial int NetApiBufferFree(IntPtr buffer);
}
