using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Xml;
using System.Xml.Linq;
using EMI.Domain;

namespace EMI.Application.Analysis;

/// <summary>Reads supplied inert local IIS topology XML, not an installed site's effective configuration.</summary>
public static class ApprovedIisTopologyFixture
{
    public const int MaximumCharacters = 128 * 1024;
    private const string Source = "Approved supplied inert local IIS XML declaration";
    private const string Coverage = "Local supplied declarations only: directory path presence and binding provenance, not effective configuration, running IIS or TLS.";

    public static Collection Project(Guid approvedScope, Guid evidenceScope, string? xml, DateTimeOffset evidenceAt) =>
        ProjectCore(approvedScope, evidenceScope, xml, evidenceAt, null);

    /// <summary>Adopts matching application roots from supplied IIS declarations without touching the filesystem.</summary>
    public static IisConfigurationRootSelection SelectConfigurationRoots(Guid approvedScope, Guid evidenceScope,
        string? xml, DateTimeOffset evidenceAt, IReadOnlyList<ApprovedIisConfigurationRoot> approvedRoots)
    {
        ArgumentNullException.ThrowIfNull(approvedRoots);
        var matcher = IisConfigurationRootMatcher.Create(approvedRoots);
        if (matcher is null)
            return new([], 0, 0, "IisConfigurationRootsNotApproved");
        var topology = ProjectCore(approvedScope, evidenceScope, xml, evidenceAt, matcher);
        return topology.ErrorCode is { } reason ? new([], 0, 0, reason) : matcher.Complete();
    }

    private static Collection ProjectCore(Guid approvedScope, Guid evidenceScope, string? xml,
        DateTimeOffset evidenceAt, IisConfigurationRootMatcher? matcher)
    {
        if (approvedScope == Guid.Empty || evidenceScope != approvedScope || evidenceAt == default)
            return Failure("IisFixtureScopeNotApproved");
        if (xml is { Length: > MaximumCharacters })
            return Failure("IisFixtureLimit");
        if (string.IsNullOrWhiteSpace(xml))
            return Failure("IisFixtureMissing");

        XElement? root;
        try
        {
            using var input = new StringReader(xml);
            using var reader = XmlReader.Create(input, new XmlReaderSettings
            {
                DtdProcessing = DtdProcessing.Prohibit,
                XmlResolver = null,
                MaxCharactersInDocument = MaximumCharacters
            });
            root = XDocument.Load(reader).Root;
        }
        catch (XmlException)
        {
            return Failure("IisFixtureMalformed");
        }

        if (root is null || root.Name != "configuration" || root.Attribute("configSource") is not null ||
            root.Elements("location").Any() || root.Elements("configurationRedirection").Any() ||
            !SingleDirect(root, "system.applicationHost", out var appHost) ||
            appHost.Attribute("configSource") is not null ||
            !SingleDirect(appHost, "sites", out var sitesNode) ||
            !SingleDirect(appHost, "applicationPools", out var poolsNode) ||
            !Only(sitesNode, "site") || !Only(poolsNode, "add"))
            return Failure("IisFixtureUnsupportedTopology");

        var sites = new List<Guid>();
        var pools = new List<Guid>();
        var applications = new List<IisApplicationPlacement>();
        var directories = new HashSet<IisDirectoryPresence>();
        var bindings = new List<IisBindingDeclaration>();
        var siteIds = new Dictionary<string, Guid>(StringComparer.OrdinalIgnoreCase);
        var poolIds = new Dictionary<string, Guid>(StringComparer.OrdinalIgnoreCase);
        var appIds = new Dictionary<string, Guid>(StringComparer.OrdinalIgnoreCase);
        var bindingIds = new Dictionary<string, Guid>(StringComparer.OrdinalIgnoreCase);
        var directoryIds = new Dictionary<string, Guid>(StringComparer.OrdinalIgnoreCase);
        var directoryTargets = new Dictionary<Guid, string?>();
        var conflictingDirectories = new HashSet<Guid>();
        int directoryRows = 0, bindingRows = 0, invalidBindingRows = 0;
        foreach (var pool in poolsNode.Elements("add"))
        {
            if (pools.Count >= IisTopologyCoverage.MaximumPools)
                return Failure("IisFixtureLimit");
            if (!TryLabel(pool, "name", out string name))
                return Failure("IisFixtureUnsupportedTopology");
            pools.Add(GetReference(poolIds, name));
        }

        foreach (var site in sitesNode.Elements("site"))
        {
            if (sites.Count >= IisTopologyCoverage.MaximumSites)
                return Failure("IisFixtureLimit");
            if (!TryLabel(site, "name", out string name) || !Only(site, "application", "bindings", "logFile"))
                return Failure("IisFixtureUnsupportedTopology");
            Guid siteId = GetReference(siteIds, name);
            sites.Add(siteId);
            foreach (var app in site.Elements("application"))
            {
                if (applications.Count >= IisTopologyCoverage.MaximumClaims)
                    return Failure("IisFixtureLimit");
                if (!TryLabel(app, "path", out string appPath) || !appPath.StartsWith('/') || !Only(app, "virtualDirectory"))
                    return Failure("IisFixtureUnsupportedTopology");
                Guid appId = GetReference(appIds, siteId.ToString("N") + appPath);
                Guid? poolId = TryLabel(app, "applicationPool", out string poolName)
                    ? GetReference(poolIds, poolName) : null;
                applications.Add(new(appId, siteId, poolId));
                foreach (var directory in app.Elements("virtualDirectory"))
                {
                    if (++directoryRows > IisVirtualDirectoryCoverage.MaximumRowsPerInput)
                        return Failure("IisFixtureLimit");
                    if (!TryLabel(directory, "path", out string path) || !path.StartsWith('/'))
                        return Failure("IisFixtureUnsupportedTopology");
                    var reference = GetReference(directoryIds, appId.ToString("N") + path);
                    string? target = (string?)directory.Attribute("physicalPath");
                    if (string.IsNullOrWhiteSpace(target))
                        target = null;
                    if (path == "/")
                        matcher?.Observe(appId, target);
                    // Compare declaration text only; never resolve the target or pass it into summary/report data.
                    if (!directoryTargets.TryAdd(reference, target) &&
                        !string.Equals(directoryTargets[reference], target, StringComparison.Ordinal))
                        conflictingDirectories.Add(reference);
                    directories.Add(new(new(reference, appId), target is not null));
                }
            }

            var bindingNodes = site.Elements("bindings").Take(2).ToArray();
            if (bindingNodes.Length > 1 || bindingNodes.Any(node => !Only(node, "binding")))
                return Failure("IisFixtureUnsupportedTopology");
            foreach (var binding in bindingNodes.SelectMany(node => node.Elements("binding")))
            {
                if (++bindingRows > IisVirtualDirectoryCoverage.MaximumRowsPerInput)
                    return Failure("IisFixtureLimit");
                if (!Only(binding) ||
                    !TryBinding(binding, out var protocol, out bool sni, out bool hasHost, out string bindingIdentity))
                {
                    invalidBindingRows++;
                    continue;
                }
                bindings.Add(new(GetReference(bindingIds, siteId.ToString("N") + protocol + ":" + bindingIdentity),
                    siteId, protocol, sni, hasHost, IisConfigurationSource.Local));
            }
        }

        var counts = IisScopedTopologySummary.Summarize(sites, pools, applications, directories.ToArray(), bindings);
        bool unresolved = counts.SitePools.DanglingClaims + counts.SitePools.MissingEndpointRows +
            counts.SitePools.DuplicateMembershipRows + counts.Directories.Ambiguous + counts.Directories.Incomplete +
            conflictingDirectories.Count + counts.Bindings.Invalid + counts.Bindings.Conflicting +
            counts.Bindings.SniMissingHost + invalidBindingRows > 0;
        var at = evidenceAt.ToUniversalTime();
        return new(unresolved ? RunStatus.Partial : RunStatus.Success, Coverage,
            [
                Count("declaredSiteCount", counts.SitePools.Sites), Count("declaredPoolCount", counts.SitePools.Pools),
                Count("declaredApplicationCount", applications.Select(app => app.ApplicationKey).Distinct().Count()),
                Count("linkedVirtualDirectoryCount", counts.Directories.Linked),
                Count("incompleteVirtualDirectoryCount", counts.Directories.Incomplete),
                Count("ambiguousVirtualDirectoryCount", counts.Directories.Ambiguous),
                Count("directoryPathPresentCount", counts.PathPresence.Present),
                Count("directoryPathAbsentCount", counts.PathPresence.Absent),
                Count("directoryPathConflictCount", counts.PathPresence.Conflicting),
                Count("directoryDeclarationConflictCount", conflictingDirectories.Count),
                Count("declaredLocalBindingCount", counts.Bindings.LocalSource),
                Count("declaredSniCount", counts.Bindings.ConfiguredSni),
                Count("sniMissingHostCount", counts.Bindings.SniMissingHost),
                Count("invalidBindingCount", counts.Bindings.Invalid + invalidBindingRows),
                Count("conflictingBindingCount", counts.Bindings.Conflicting)
            ]);

        Observation Count(string field, int count) => new("iis.inertTopology", field, count, Source, at,
            Unit: "count", EvidenceType: "Configured", Classification: DataClassification.Restricted);
    }

    private static Collection Failure(string code) => new(RunStatus.Partial, Coverage, [], code);
    private static Guid GetReference(Dictionary<string, Guid> references, string key)
    {
        if (!references.TryGetValue(key, out Guid reference))
            references.Add(key, reference = Guid.NewGuid());
        return reference;
    }
    private static bool TryLabel(XElement element, string name, out string value)
    {
        value = (string?)element.Attribute(name) ?? "";
        return value.Length is > 0 and <= 256 && !string.IsNullOrWhiteSpace(value) && !value.Any(char.IsControl);
    }
    private static bool Only(XElement parent, params string[] children) =>
        parent.Attribute("configSource") is null &&
        parent.Elements().All(child => children.Any(name => child.Name == name));
    private static bool SingleDirect(XElement parent, string name, out XElement child)
    {
        var entries = parent.Elements(name).Take(2).ToArray();
        child = entries.FirstOrDefault()!;
        return entries.Length == 1;
    }
    private static bool TryBinding(XElement binding, out IisBindingProtocol protocol, out bool sni,
        out bool hasHost, out string identity)
    {
        protocol = ((string?)binding.Attribute("protocol")) switch
        {
            "http" => IisBindingProtocol.Http,
            "https" => IisBindingProtocol.Https,
            _ => IisBindingProtocol.Unknown
        };
        sni = hasHost = false;
        identity = "";
        if (protocol == IisBindingProtocol.Unknown || !TryLabel(binding, "bindingInformation", out string info))
            return false;
        int hostColon = info.LastIndexOf(':');
        int portColon = hostColon > 0 ? info.LastIndexOf(':', hostColon - 1) : -1;
        if (portColon <= 0 ||
            !ushort.TryParse(info.AsSpan(portColon + 1, hostColon - portColon - 1), NumberStyles.None,
                CultureInfo.InvariantCulture, out ushort port) || port == 0)
            return false;
        string address = info[..portColon];
        if (address != "*")
        {
            // Brackets delimit an IPv6 literal, not a second embedded port.
            bool bracketed = address.StartsWith('[') && address.EndsWith(']');
            var literal = bracketed ? address.AsSpan(1, address.Length - 2) : address.AsSpan();
            int scopeMarker = literal.IndexOf('%');
            // Parse the numeric scope ourselves so the literal parser never sees an interface name.
            uint scope = 0;
            if (literal.Contains('[') || literal.Contains(']') ||
                (scopeMarker >= 0 && !uint.TryParse(literal[(scopeMarker + 1)..], NumberStyles.None,
                    CultureInfo.InvariantCulture, out scope)) ||
                !IPAddress.TryParse(scopeMarker < 0 ? literal : literal[..scopeMarker], out var parsedAddress) ||
                ((bracketed || scopeMarker >= 0) && parsedAddress.AddressFamily != AddressFamily.InterNetworkV6))
                return false;
            address = parsedAddress.ToString();
            if (scope != 0)
                address += "%" + scope.ToString(CultureInfo.InvariantCulture);
        }

        // Delimit canonical address and port explicitly; keep wildcard and address families distinct.
        identity = "[" + address + "]:" + port.ToString(CultureInfo.InvariantCulture) + info[hostColon..];
        var flagsText = (string?)binding.Attribute("sslFlags") ?? "0";
        if (!uint.TryParse(flagsText, NumberStyles.None, CultureInfo.InvariantCulture, out uint flags))
            return false;
        hasHost = !string.IsNullOrWhiteSpace(info[(hostColon + 1)..]);
        sni = (flags & 1) != 0;
        return true;
    }
}
