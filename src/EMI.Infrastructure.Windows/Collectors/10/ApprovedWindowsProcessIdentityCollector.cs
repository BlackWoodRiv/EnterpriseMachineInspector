using System.Runtime.InteropServices;
using System.Security.Cryptography;
using EMI.Abstractions;
using EMI.Domain;
using Microsoft.Win32.SafeHandles;

namespace EMI.Infrastructure.Windows.Collectors;

/// <summary>One approved process instance. Query-only handles; no process memory, executable or account names.</summary>
public sealed partial class ApprovedWindowsProcessIdentityCollector : ICollector
{
    private readonly int pid;
    private readonly DateTimeOffset expected;
    private readonly DateTimeOffset approval;
    private readonly TimeProvider clock;
    private readonly Func<int, DateTimeOffset, CancellationToken, Identity> read;

    public ApprovedWindowsProcessIdentityCollector(int pid, DateTimeOffset expected, DateTimeOffset approvedAt)
        : this(pid, expected, approvedAt, TimeProvider.System, ReadLocal) { }

    internal ApprovedWindowsProcessIdentityCollector(int pid, DateTimeOffset expected, DateTimeOffset approvedAt,
        TimeProvider clock, Func<int, DateTimeOffset, CancellationToken, Identity> read)
    {
        if (pid <= 0 || !IsValidStart(expected) || expected > approvedAt)
            throw new ArgumentException("Expected a positive PID and its observed UTC creation time.");
        this.pid = pid;
        this.expected = expected;
        approval = approvedAt;
        this.clock = clock;
        this.read = read;
    }

    public static bool IsValidStart(DateTimeOffset expected) =>
        expected.Offset == TimeSpan.Zero && expected >= DateTimeOffset.UnixEpoch;

    public CollectorDescriptor Descriptor { get; } = new("10", "Processes and performance");

    public Task<Collection> CollectAsync(CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        var started = clock.GetUtcNow();
        var capture = Active(started) ? read(pid, expected, token) : Identity.Unavailable("NotCollected");
        token.ThrowIfCancellationRequested();
        var ended = clock.GetUtcNow();
        if (ended < started || !Active(ended)) capture = Identity.Unavailable("NotCollected");

        const string entity = "process.approvedWindowsIdentity";
        return Task.FromResult(new Collection(RunStatus.Partial,
            "Query-only metadata for one approved process instance. No PID, account names, privileges, or security identifiers are exported here.",
            [
                new(entity, "processInstanceCoverage", capture.Instance, "GetProcessTimes (creation time)",
                    ended.ToUniversalTime(), EvidenceType: "Inferred", Classification: DataClassification.Restricted),
                ReadField("imageArchitecture", capture.Architecture, "IsWow64Process2"),
                ReadField("ownerClass", capture.Owner, "TokenUser account category only")
            ]));

        Observation ReadField(string name, Evidence evidence, string source) =>
            new(entity, name, evidence.Value, source, ended.ToUniversalTime(), ValueStatus: evidence.Status,
                EvidenceType: evidence.Value is not null ? "Observed" : "NotChecked", Classification: DataClassification.Restricted);
        bool Active(DateTimeOffset at) => at >= approval && at - approval < TimeSpan.FromMinutes(2);
    }

    internal readonly record struct Evidence(string Status, string? Value = null);
    internal readonly record struct Identity(string Instance, Evidence Architecture, Evidence Owner)
    {
        public static Identity Unavailable(string status) => new(status, new(status), new(status));
    }

    internal static bool Matches(long fileTime, DateTimeOffset expected) =>
        IsValidStart(expected) && fileTime == expected.ToFileTime();

    internal static Evidence DecodeMachine(ushort processMachine, ushort nativeMachine) =>
        (processMachine == 0 ? nativeMachine : processMachine) switch
        {
            0x014c => new("Present", "X86"),
            0x8664 => new("Present", "X64"),
            0x01c4 => new("Present", "Arm32"),
            0xaa64 => new("Present", "Arm64"),
            _ => new("Unresolved")
        };

    private static Identity ReadLocal(int id, DateTimeOffset expectedStart, CancellationToken token)
    {
        if (!OperatingSystem.IsWindows()) return Identity.Unavailable("NotSupported");
        using var process = OpenReadHandle(0x1000, 0, (uint)id); // PROCESS_QUERY_LIMITED_INFORMATION
        if (process.IsInvalid) return Identity.Unavailable(ErrorStatus());
        if (ReadProcessTimes(process, out long creation, out _, out _, out _) == 0)
            return Identity.Unavailable(ErrorStatus());
        if (!Matches(creation, expectedStart)) return Identity.Unavailable("InstanceMismatch");
        token.ThrowIfCancellationRequested();

        Evidence architecture;
        try
        {
            architecture = ReadArchitecture(process, out ushort guest, out ushort native) != 0
                ? DecodeMachine(guest, native) : new(ErrorStatus());
        }
        catch (EntryPointNotFoundException) { architecture = new("NotSupported"); }
        token.ThrowIfCancellationRequested();
        return new("Matched", architecture, ReadOwnerClass(process));
    }

    private static unsafe Evidence ReadOwnerClass(SafeProcessHandle process)
    {
        if (OpenOwnerToken(process, 0x0008, out SafeAccessTokenHandle accessToken) == 0) // TOKEN_QUERY
        {
            var status = ErrorStatus();
            accessToken?.Dispose();
            return new(status);
        }
        using (accessToken)
        {
            const uint tokenUser = 1;
            var bytes = new byte[128]; // TOKEN_USER header plus maximum DWORD-aligned SID.
            try
            {
                fixed (byte* ptr = bytes)
                {
                    if (ReadTokenUser(accessToken, tokenUser, ptr, (uint)bytes.Length, out uint used) == 0)
                        return new(ErrorStatus());
                    if (used < (uint)(IntPtr.Size + 8) || used > bytes.Length)
                        return new("Unresolved");
                    nint sid = Marshal.ReadIntPtr((nint)ptr);
                    nuint offset = unchecked((nuint)sid - (nuint)ptr);
                    if (offset < (nuint)IntPtr.Size || offset > (nuint)(used - 8))
                        return new("Unresolved");
                    byte* sidBytes = ptr + (int)offset;
                    if ((uint)(8 + sidBytes[1] * 4) > used - (uint)offset || IsValidSid(sid) == 0)
                        return new("Unresolved");
                    if (IsBuiltinSid(sid, 22) != 0) return new("Present", "SystemAccount");
                    if (IsBuiltinSid(sid, 23) != 0 || IsBuiltinSid(sid, 24) != 0)
                        return new("Present", "BuiltInServiceAccount");
                    // This is not a user-account guess: custom service and managed accounts can also be here.
                    return new("Present", "OtherAccount");
                }
            }
            finally { CryptographicOperations.ZeroMemory(bytes); }
        }
    }

    private static string ErrorStatus() => Marshal.GetLastPInvokeError() == 5 ? "NotAccessible" : "Unresolved";

    [LibraryImport("kernel32.dll", EntryPoint = "OpenProcess", SetLastError = true)]
    private static partial SafeProcessHandle OpenReadHandle(uint access, int inherit, uint processId);

    [LibraryImport("kernel32.dll", EntryPoint = "GetProcessTimes", SetLastError = true)]
    private static partial int ReadProcessTimes(SafeProcessHandle process, out long creation, out long exit,
        out long kernel, out long user);

    [LibraryImport("kernel32.dll", EntryPoint = "IsWow64Process2", SetLastError = true)]
    private static partial int ReadArchitecture(SafeProcessHandle process, out ushort guest, out ushort native);

    [LibraryImport("advapi32.dll", EntryPoint = "OpenProcessToken", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int OpenOwnerToken(SafeProcessHandle process, uint access, out SafeAccessTokenHandle token);

    [LibraryImport("advapi32.dll", EntryPoint = "GetTokenInformation", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static unsafe partial int ReadTokenUser(SafeAccessTokenHandle token, uint infoClass, byte* buffer,
        uint length, out uint returnedLength);

    [LibraryImport("advapi32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int IsValidSid(nint sid);

    [LibraryImport("advapi32.dll", EntryPoint = "IsWellKnownSid")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int IsBuiltinSid(nint sid, int knownType);
}
