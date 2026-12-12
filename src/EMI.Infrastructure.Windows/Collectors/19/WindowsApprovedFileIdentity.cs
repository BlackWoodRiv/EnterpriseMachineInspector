using System.Runtime.InteropServices;
using System.Security;
using EMI.Abstractions;
using EMI.Domain;
using EMI.Infrastructure.Windows.Security;
using Microsoft.Win32.SafeHandles;

namespace EMI.Infrastructure.Windows.Collectors;

/// <summary>One explicitly approved pair of visible files within the same local data folder.
/// Only report-local comparisons and coarse ACL structure are returned, never names, raw
/// identities, ACL entries, principals, effective permissions, or file contents.</summary>
public static partial class WindowsApprovedFileIdentity
{
    internal readonly record struct Identity(ulong Volume, ulong Low, ulong High);
    internal sealed record Sample(Identity? FileIdentity, string IdentityCoverage, string? AclShape,
        string AclCoverage);
    private const string Source = "Approved local pinned file handles (metadata only)";

    public static OperationRequest Request(Guid operation, WindowsExplicitDataText.Selection first,
        WindowsExplicitDataText.Selection second)
    {
        ArgumentNullException.ThrowIfNull(first);
        ArgumentNullException.ThrowIfNull(second);
        if (operation == Guid.Empty || !Valid(first) || !Valid(second) || first.Root != second.Root ||
            first.Name.Equals(second.Name, StringComparison.OrdinalIgnoreCase))
            throw new ArgumentException("Select two distinct eligible files in the same explicitly approved folder.");
        return new(new(operation, "19", ScopedOperation.FileMetadata,
            first.Root + "|identity-pair|" + first.Name + "|" + second.Name),
            new(OperationBudgetUnit.Items, 2));
    }

    private static bool Valid(WindowsExplicitDataText.Selection entry) =>
        WindowsExplicitDataText.TrySelect(entry.Root + "\\" + entry.Name, [entry.Root], out var selected) &&
        selected == entry;

    public static Collection Read(IScopedOperationAuthorizer authorizer, Guid operation,
        WindowsExplicitDataText.Selection first, WindowsExplicitDataText.Selection second, CancellationToken token) =>
        ReadCore(authorizer, operation, first, second, token, ReadPair);

    internal static Collection ReadCore(IScopedOperationAuthorizer authorizer, Guid operation,
        WindowsExplicitDataText.Selection first, WindowsExplicitDataText.Selection second, CancellationToken token,
        Func<WindowsExplicitDataText.Selection, WindowsExplicitDataText.Selection, CancellationToken, (Sample, Sample)> provider)
    {
        ArgumentNullException.ThrowIfNull(authorizer);
        ArgumentNullException.ThrowIfNull(provider);
        token.ThrowIfCancellationRequested();
        var decision = authorizer.TryCharge(Request(operation, first, second)).Decision;
        if (decision != OperationConsentResult.Approved)
            return new(RunStatus.Skipped, "Exact file metadata approval required.", [], "IdentityConsent" + decision);
        token.ThrowIfCancellationRequested();
        var started = TimeProvider.System.GetTimestamp();
        var (a, b) = provider(first, second, token);
        token.ThrowIfCancellationRequested();
        if (TimeProvider.System.GetElapsedTime(started) >= TimeSpan.FromSeconds(30))
            return new(RunStatus.Partial, "File metadata capture window expired.", [], "IdentityWindowClosed");
        return Project(a, b, DateTimeOffset.UtcNow);
    }

    private static (Sample, Sample) ReadPair(WindowsExplicitDataText.Selection first,
        WindowsExplicitDataText.Selection second, CancellationToken token)
    {
        if (!OperatingSystem.IsWindows()) return (Unavailable("NotSupported"), Unavailable("NotSupported"));
        try
        {
            using var root = WindowsDirectoryBoundary.OpenApprovedDataRoot(first.Root);
            if (root is null) return (Unavailable("ScopeRejected"), Unavailable("ScopeRejected"));
            token.ThrowIfCancellationRequested();
            // Hold both attribute handles throughout comparison, preventing delete/replacement
            // of either observed object during the sample.
            using var a = OpenAttributes(root, first.Name, out var aStatus);
            token.ThrowIfCancellationRequested();
            using var b = OpenAttributes(root, second.Name, out var bStatus);
            token.ThrowIfCancellationRequested();
            var aa = ReadEntry(root, first.Name, a, aStatus, token);
            token.ThrowIfCancellationRequested();
            return (aa, ReadEntry(root, second.Name, b, bStatus, token));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or SecurityException or NotSupportedException)
        {
            string status = Failure(ex);
            return (Unavailable(status), Unavailable(status));
        }
    }

    private static SafeFileHandle? OpenAttributes(WindowsDirectoryBoundary root, string name, out string status)
    {
        try
        {
            var handle = root.OpenIdentityMetadataFile(name, includeAcl: false);
            status = "Present";
            return handle;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or SecurityException or NotSupportedException)
        {
            status = Failure(ex);
            return null;
        }
    }

    private static Sample ReadEntry(WindowsDirectoryBoundary root, string name, SafeFileHandle? attributes,
        string status, CancellationToken token)
    {
        if (attributes is null) return Unavailable(status);
        Identity? identity = ReadIdentity(attributes);
        if (identity is null) return Unavailable("Unresolved");
        token.ThrowIfCancellationRequested();
        try
        {
            using var acl = root.OpenIdentityMetadataFile(name, includeAcl: true);
            token.ThrowIfCancellationRequested();
            if (ReadIdentity(acl) != identity) return new(identity, "Present", null, "SourceChanged");
            uint result = GetSecurityInfo(acl, 1, 4, out _, out _, out nint dacl, out _, out nint descriptor);
            try
            {
                if (result != 0 || descriptor == 0)
                    return new(identity, "Present", null, result == 5 ? "NotAccessible" : "Unresolved");
                if (!GetSecurityDescriptorControl(descriptor, out ushort control, out _))
                    return new(identity, "Present", null, "Unresolved");
                // Report ACL structure, not the contents or effective rights.
                return new(identity, "Present", AclLabel(control, dacl != 0), "Present");
            }
            finally
            {
                if (descriptor != 0) _ = LocalFree(descriptor);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or SecurityException or NotSupportedException)
        {
            return new(identity, "Present", null, Failure(ex));
        }
    }

    internal static string AclLabel(ushort control, bool hasDacl) =>
        (control & 0x0004) == 0 ? "DaclNotPresent" : !hasDacl ? "NullDacl" :
        (control & 0x1000) != 0 ? "DaclProtected" : "DaclNotProtected";

    private static Identity? ReadIdentity(SafeFileHandle file) =>
        GetFileIdInfo(file, 18, out var info, (uint)Marshal.SizeOf<FileIdInfo>()) &&
        (info.Low != 0 || info.High != 0) ? new(info.Volume, info.Low, info.High) : null;

    internal static Collection Project(Sample first, Sample second, DateTimeOffset at)
    {
        var rows = new List<Observation>();
        AddEntry(first, 1);
        AddEntry(second, 2);
        bool comparable = Known(first) && Known(second);
        Add("filesystem:approvedIdentity", "identityComparison", comparable
            ? first.FileIdentity == second.FileIdentity ? "SameObservedIdentity" : "DifferentObservedIdentity"
            : "NotComparable", "Present");
        return new(RunStatus.Partial, "Exact-file metadata only; no contents, principals or raw identities.", rows.AsReadOnly());

        static bool Known(Sample value) => value.IdentityCoverage == "Present" && value.FileIdentity is
            { } id && (id.Low != 0 || id.High != 0);

        void AddEntry(Sample value, int ordinal)
        {
            string entity = FormattableString.Invariant($"filesystem:approvedIdentity:{ordinal}");
            Add(entity, "identityCoverage", Known(value) ? "Present" :
                value.IdentityCoverage == "Present" ? "Unresolved" : value.IdentityCoverage, "Present");
            bool aclKnown = value.AclCoverage == "Present" &&
                value.AclShape is "DaclNotPresent" or "NullDacl" or "DaclProtected" or "DaclNotProtected";
            Add(entity, "aclShape", aclKnown ? value.AclShape : null,
                aclKnown ? "Present" : value.AclCoverage == "Present" ? "Unresolved" : value.AclCoverage);
        }

        void Add(string entity, string field, object? value, string status) =>
            rows.Add(new(entity, field, value, Source, at.ToUniversalTime(), ValueStatus: status,
                EvidenceType: value is null ? "NotChecked" : "Inferred", Classification: DataClassification.Restricted));
    }

    private static Sample Unavailable(string status) => new(null, status, null, status);
    private static string Failure(Exception error) => error switch
    {
        UnauthorizedAccessException or SecurityException => "NotAccessible",
        NotSupportedException => "NotSupported",
        _ => "Unresolved"
    };

    [StructLayout(LayoutKind.Sequential)]
    private struct FileIdInfo
    {
        internal ulong Volume;
        internal ulong Low;
        internal ulong High;
    }

    [LibraryImport("kernel32.dll", EntryPoint = "GetFileInformationByHandleEx")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetFileIdInfo(SafeFileHandle file, int infoClass, out FileIdInfo info, uint size);

    [LibraryImport("advapi32.dll")]
    private static partial uint GetSecurityInfo(SafeFileHandle file, uint objectType, uint securityInformation,
        out nint owner, out nint group, out nint dacl, out nint sacl, out nint descriptor);

    [LibraryImport("advapi32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetSecurityDescriptorControl(nint descriptor, out ushort control, out uint revision);

    [LibraryImport("kernel32.dll")]
    private static partial nint LocalFree(nint allocation);
}
