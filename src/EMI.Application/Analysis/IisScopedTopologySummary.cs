namespace EMI.Application.Analysis;

/// <summary>Caller-scoped metadata; the path value is never accepted.</summary>
public readonly record struct IisDirectoryPresence(IisVirtualDirectoryClaim Placement, bool? HasConfiguredPath);

/// <summary>Binding declaration only. The address, port, host, and effective TLS state are not accepted.</summary>
public readonly record struct IisBindingDeclaration(Guid BindingKey, Guid? SiteKey,
    IisBindingProtocol Protocol, bool? Sni, bool? HasHost, IisConfigurationSource DeclaredSource);

public readonly record struct IisPathPresenceCounts(int Present, int Absent, int Unobserved, int Conflicting);
public readonly record struct IisBindingDeclarationCounts(
    int Linked, int UnresolvedSite, int Conflicting, int Invalid,
    int LocalSource, int SharedSource, int UnknownSource, int ConfiguredSni, int SniMissingHost);

public readonly record struct IisScopedTopologyCounts(
    IisTopologyCounts SitePools, IisVirtualDirectoryCounts Directories,
    IisPathPresenceCounts PathPresence, IisBindingDeclarationCounts Bindings, bool LimitExceeded);

/// <summary>Combines opaque, already-scoped IIS claims without loading server configuration.</summary>
public static class IisScopedTopologySummary
{
    public static IisScopedTopologyCounts Summarize(
        IReadOnlyList<Guid> sites, IReadOnlyList<Guid> pools, IReadOnlyList<IisApplicationPlacement> applications,
        IReadOnlyList<IisDirectoryPresence> directories, IReadOnlyList<IisBindingDeclaration> bindings)
    {
        ArgumentNullException.ThrowIfNull(sites);
        ArgumentNullException.ThrowIfNull(pools);
        ArgumentNullException.ThrowIfNull(applications);
        ArgumentNullException.ThrowIfNull(directories);
        ArgumentNullException.ThrowIfNull(bindings);
        if (sites.Count > IisTopologyCoverage.MaximumSites || pools.Count > IisTopologyCoverage.MaximumPools ||
            applications.Count > IisTopologyCoverage.MaximumClaims ||
            directories.Count > IisVirtualDirectoryCoverage.MaximumRowsPerInput ||
            bindings.Count > IisVirtualDirectoryCoverage.MaximumRowsPerInput)
            return new(default, default, default, default, true);

        var sitePools = IisTopologyCoverage.Summarize(sites, pools, applications
            .Select(a => a is null || a.ApplicationKey == Guid.Empty ? null : new IisSitePoolEvidence(a.SiteKey, a.PoolKey)).ToArray());
        var directoryTopology = IisVirtualDirectoryCoverage.Summarize(
            directories.Select(d => d.Placement).ToArray(), applications, sites, pools);
        return new(sitePools, directoryTopology, SummarizePaths(directories), SummarizeBindings(sites, bindings), false);
    }

    private static IisPathPresenceCounts SummarizePaths(IReadOnlyList<IisDirectoryPresence> evidence)
    {
        int present = 0, absent = 0, unobserved = 0, conflicting = 0;
        foreach (var entries in evidence.Where(row => row.Placement is { DirectoryKey: var id } && id != Guid.Empty)
                     .GroupBy(row => row.Placement.DirectoryKey))
        {
            bool yes = entries.Any(row => row.HasConfiguredPath is true);
            bool no = entries.Any(row => row.HasConfiguredPath is false);
            if (yes && no) conflicting++;
            else if (entries.Any(row => row.HasConfiguredPath is null)) unobserved++;
            else if (yes) present++;
            else absent++;
        }
        return new(present, absent, unobserved, conflicting);
    }

    private static IisBindingDeclarationCounts SummarizeBindings(IReadOnlyList<Guid> sites,
        IReadOnlyList<IisBindingDeclaration> definitions)
    {
        var known = sites.Where(id => id != Guid.Empty).ToHashSet();
        int linked = 0, unresolved = 0, conflicting = 0, invalid = 0, local = 0, shared = 0, unknown = 0, sni = 0, missingHost = 0;
        foreach (var entries in definitions.GroupBy(row => row.BindingKey))
        {
            var declared = entries.First();
            if (entries.Key == Guid.Empty || entries.Any(row => row.SiteKey == Guid.Empty ||
                !Enum.IsDefined(row.DeclaredSource) ||
                IisConfigurationEvidence.ClassifySni(row.Protocol, row.Sni, row.HasHost) == IisSniOutcome.InvalidEvidence))
            {
                invalid++;
                continue;
            }

            if (entries.Any(row => row != declared))
            {
                conflicting++;
                continue;
            }
            if (declared.SiteKey is not { } site || !known.Contains(site))
            {
                unresolved++;
                continue;
            }

            linked++;
            switch (declared.DeclaredSource)
            {
                case IisConfigurationSource.Local: local++; break;
                case IisConfigurationSource.Shared: shared++; break;
                default: unknown++; break;
            }
            switch (IisConfigurationEvidence.ClassifySni(declared.Protocol, declared.Sni, declared.HasHost))
            {
                case IisSniOutcome.Configured: sni++; break;
                case IisSniOutcome.MissingHost: missingHost++; break;
            }
        }
        return new(linked, unresolved, conflicting, invalid, local, shared, unknown, sni, missingHost);
    }
}
