using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Xml;
using System.Xml.Linq;
using EMI.Abstractions;
using EMI.Domain;

namespace EMI.Infrastructure.Windows.Collectors;

/// <summary>Explicit local-only, read-only WinRM configuration inventory. No remote session,
/// service changes, role membership enumeration or reachability testing.</summary>
public sealed class ApprovedWinRmCollector : ICollector
{
    public const int MaximumListeners = 64;
    internal const int MaximumXmlCharacters = 65536;
    private const string ListenerUri = "http://schemas.microsoft.com/wbem/wsman/1/config/listener";
    private const string AuthUri = "http://schemas.microsoft.com/wbem/wsman/1/config/service/auth";
    private const string AdminSid = "S-1-5-32-544", RemoteManagementSid = "S-1-5-32-580";
    private readonly ICollector baseline;
    private readonly DateTimeOffset approved;
    private readonly TimeProvider clock;
    private readonly Func<CancellationToken, IEnumerable<string>> listeners;
    private readonly Func<CancellationToken, string> auth;
    private readonly Func<CancellationToken, (bool Administrators, bool RemoteManagement)> roles;

    public ApprovedWinRmCollector(DateTimeOffset approved)
        : this(new WindowsRemoteAccessCollector(), approved, TimeProvider.System,
            ReadLocalListeners, ReadLocalAuth, ReadLocalRoles) { }

    internal ApprovedWinRmCollector(ICollector baseline, DateTimeOffset approved, TimeProvider clock,
        Func<CancellationToken, IEnumerable<string>> listeners, Func<CancellationToken, string> auth,
        Func<CancellationToken, (bool Administrators, bool RemoteManagement)> roles)
    {
        this.baseline = baseline;
        this.approved = approved;
        this.clock = clock;
        this.listeners = listeners;
        this.auth = auth;
        this.roles = roles;
    }

    public CollectorDescriptor Descriptor => baseline.Descriptor;

    public async Task<Collection> CollectAsync(CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        var result = await baseline.CollectAsync(token).ConfigureAwait(false);
        if (result.Status is not (RunStatus.Success or RunStatus.Partial)) return result;
        var rows = new List<Observation>(result.Observations);
        var previous = approved;
        bool Active()
        {
            token.ThrowIfCancellationRequested();
            var now = clock.GetUtcNow();
            if (approved == default || now < previous || now < approved || now - approved >= TimeSpan.FromMinutes(2))
                return false;
            previous = now;
            return true;
        }

        Read("winrm.listeners", "Local WSMan listener configuration", () =>
        {
            var sample = new List<Observation>();
            int count = 0;
            bool incomplete = false;
            using var iterator = listeners(token).GetEnumerator();
            while (true)
            {
                if (!Active()) return ("ApprovalExpired", sample);
                bool moved = iterator.MoveNext();
                if (!Active()) return ("ApprovalExpired", sample);
                if (!moved) break;
                if (count >= MaximumListeners) return ("LimitExceeded", sample);
                var fields = ProjectListener(iterator.Current, count++, previous);
                incomplete |= fields.Any(field => field.ValueStatus != "Present");
                sample.AddRange(fields);
            }
            return (incomplete ? "Partial" : count == 0 ? "NoRecords" : "Observed", sample);
        });

        Read("winrm.auth", "Local WSMan service authentication configuration", () =>
        {
            var xml = auth(token);
            if (!Active()) return ("ApprovalExpired", new List<Observation>());
            var fields = ProjectAuth(xml, previous);
            return (fields.All(field => field.ValueStatus == "Present") ? "Observed" : "Partial", fields.ToList());
        });

        Read("winrm.roles", "Local Win32_Group built-in role presence", () =>
        {
            var found = roles(token);
            if (!Active()) return ("ApprovalExpired", new List<Observation>());
            return ("Observed", new List<Observation>
            {
                new("winrm.roles", "administratorsGroupPresent", found.Administrators,
                    "Local Win32_Group built-in SID", previous, Classification: DataClassification.Restricted),
                new("winrm.roles", "remoteManagementUsersGroupPresent", found.RemoteManagement,
                    "Local Win32_Group built-in SID", previous, Classification: DataClassification.Restricted)
            });
        });

        return result with { Status = RunStatus.Partial, Observations = rows.AsReadOnly(),
            Coverage = "Local RDP configuration and same-port observations; separately approved local WinRM configuration and role presence. No remote reachability, group membership, or effective authorization claim." };

        void Read(string entity, string source, Func<(string State, List<Observation> Fields)> get)
        {
            string state;
            List<Observation> fields = [];
            try
            {
                if (!Active()) state = "ApprovalExpired";
                else (state, fields) = get();
            }
            catch (UnauthorizedAccessException) { state = "NotAccessible"; }
            catch (System.Security.SecurityException) { state = "NotAccessible"; }
            catch (NotSupportedException) { state = "NotSupported"; }
            catch (COMException ex)
            {
                state = unchecked((uint)ex.ErrorCode) is 0x80070005 or 0x80041003 ? "NotAccessible" :
                    unchecked((uint)ex.ErrorCode) is 0x80041010 or 0x80040154 ? "NotSupported" : "Unavailable";
            }
            catch (Exception ex) when (ex is IOException or XmlException or Microsoft.CSharp.RuntimeBinder.RuntimeBinderException)
            { state = "Unavailable"; }
            if (!Active()) { state = "ApprovalExpired"; fields.Clear(); }
            rows.AddRange(fields);
            rows.Add(new(entity, "sourceCoverage", state, source, clock.GetUtcNow(),
                EvidenceType: "Inferred", Classification: DataClassification.Restricted));
        }
    }

    internal static Observation[] ProjectListener(string xml, int ordinal, DateTimeOffset at)
    {
        XElement? root = Parse(xml, ListenerUri, "Listener");
        string? transport = Field(root, "Transport");
        string? port = Field(root, "Port");
        string? enabled = Field(root, "Enabled");
        string entity = $"winrm.listener:{ordinal}";
        return [
            Row(entity, "configuredTransport", transport is "HTTP" or "HTTPS" ? transport : null, transport, ListenerUri, at),
            Row(entity, "configuredPort", int.TryParse(port, System.Globalization.NumberStyles.None,
                System.Globalization.CultureInfo.InvariantCulture, out int number) && number is >= 1 and <= 65535
                ? number : null, port, ListenerUri, at),
            Row(entity, "configuredEnabled", ParseBoolean(enabled), enabled, ListenerUri, at)
        ];
    }

    internal static Observation[] ProjectAuth(string xml, DateTimeOffset at)
    {
        XElement? root = Parse(xml, AuthUri, "Auth");
        return new[] { "Basic", "Kerberos", "Negotiate", "Certificate", "CredSSP" }.Select(name =>
        {
            string? raw = Field(root, name);
            return Row("winrm.auth", "configured" + name, ParseBoolean(raw), raw, AuthUri, at);
        }).ToArray();
    }

    private static Observation Row(string entity, string field, object? value, string? raw, string source, DateTimeOffset at) =>
        new(entity, field, value, source, at.ToUniversalTime(),
            ValueStatus: value is not null ? "Present" : raw is null ? "NotCollected" : "Unresolved",
            EvidenceType: value is null ? "NotChecked" : "Configured", Classification: DataClassification.Restricted);

    private static bool? ParseBoolean(string? value) => value switch { "true" => true, "false" => false, _ => null };

    private static string? Field(XElement? root, string name)
    {
        if (root is null) return null;
        var elements = root.Elements(root.Name.Namespace + name).Take(2).ToArray();
        return elements.Length == 1 && !elements[0].HasElements ? elements[0].Value : null;
    }

    private static XElement? Parse(string xml, string uri, string name)
    {
        if (string.IsNullOrEmpty(xml) || xml.Length > MaximumXmlCharacters) return null;
        try
        {
            using var input = new StringReader(xml);
            using var reader = XmlReader.Create(input, new XmlReaderSettings
            {
                DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null, MaxCharactersInDocument = MaximumXmlCharacters
            });
            var root = XDocument.Load(reader).Root;
            return root?.Name == XName.Get(name, uri) ? root : null;
        }
        catch (XmlException) { return null; }
    }

    private static IEnumerable<string> ReadLocalListeners(CancellationToken token)
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException();
        return ReadWindowsListeners(token);
    }

    private static string ReadLocalAuth(CancellationToken token)
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException();
        return ReadWindowsAuth(token);
    }

    private static (bool, bool) ReadLocalRoles(CancellationToken token)
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException();
        return ReadWindowsRoles(token);
    }

    [SupportedOSPlatform("windows")]
    private static object NewCom(string progId)
    {
        var type = Type.GetTypeFromProgID(progId) ?? throw new PlatformNotSupportedException();
        return Activator.CreateInstance(type) ?? throw new PlatformNotSupportedException();
    }

    [SupportedOSPlatform("windows")]
    private static IEnumerable<string> ReadWindowsListeners(CancellationToken token)
    {
        object? automation = null, session = null, enumerator = null;
        try
        {
            token.ThrowIfCancellationRequested();
            automation = NewCom("Wsman.Automation");
            // Null connection selects only the local computer; no alternate credentials.
            session = ((dynamic)automation).CreateSession(null, 0, null);
            ((dynamic)session!).Timeout = 3000;
            enumerator = ((dynamic)session!).Enumerate(ListenerUri, null, null, 0);
            while (!((dynamic)enumerator!).AtEndOfStream)
            {
                token.ThrowIfCancellationRequested();
                yield return (string)((dynamic)enumerator!).ReadItem();
            }
        }
        finally { Release(enumerator); Release(session); Release(automation); }
    }

    [SupportedOSPlatform("windows")]
    private static string ReadWindowsAuth(CancellationToken token)
    {
        object? automation = null, session = null;
        try
        {
            token.ThrowIfCancellationRequested();
            automation = NewCom("Wsman.Automation");
            session = ((dynamic)automation).CreateSession(null, 0, null);
            ((dynamic)session!).Timeout = 3000;
            return (string)((dynamic)session!).Get(AuthUri, 0);
        }
        finally { Release(session); Release(automation); }
    }

    [SupportedOSPlatform("windows")]
    private static (bool, bool) ReadWindowsRoles(CancellationToken token)
    {
        object? locator = null, services = null, results = null;
        try
        {
            token.ThrowIfCancellationRequested();
            locator = NewCom("WbemScripting.SWbemLocator");
            services = ((dynamic)locator).ConnectServer(".", @"root\cimv2");
            results = ((dynamic)services!).ExecQuery(
                "SELECT SID FROM Win32_Group WHERE LocalAccount=TRUE AND (SID='S-1-5-32-544' OR SID='S-1-5-32-580')",
                "WQL", 48);
            bool admin = false, remote = false;
            int count = 0;
            foreach (object row in (System.Collections.IEnumerable)results!)
            {
                try
                {
                    token.ThrowIfCancellationRequested();
                    if (++count > 2) throw new IOException("Unexpected local role count.");
                    string? sid = ((dynamic)row).SID as string;
                    if (sid == AdminSid && !admin) admin = true;
                    else if (sid == RemoteManagementSid && !remote) remote = true;
                    else throw new IOException("Unexpected local role identity.");
                }
                finally { Release(row); }
            }
            return (admin, remote);
        }
        finally { Release(results); Release(services); Release(locator); }
    }

    [SupportedOSPlatform("windows")]
    private static void Release(object? value)
    {
        if (value is not null && Marshal.IsComObject(value)) _ = Marshal.ReleaseComObject(value);
    }
}
