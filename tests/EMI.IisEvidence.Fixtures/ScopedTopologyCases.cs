using System.Text.Json;
using EMI.Application.Analysis;

internal static class ScopedTopologyCases
{
    internal static void Run(Action<bool, string> check)
    {
        Guid Key(int n) => new(n, 0, 0, new byte[8]);
        var (site, pool, app) = (Key(1), Key(2), Key(3));
        IisApplicationPlacement[] apps = [new(app, site, pool)];
        IisDirectoryPresence first = new(new(Key(4), app), true);
        IisBindingDeclaration binding = new(Key(5), site, IisBindingProtocol.Https, true, true, IisConfigurationSource.Local);
        var all = IisScopedTopologySummary.Summarize([site], [pool], apps, [first], [binding]);
        check(all.SitePools.LinkedClaims == 1 && all.Directories.Linked == 1 && !all.LimitExceeded &&
            all.PathPresence == new IisPathPresenceCounts(1, 0, 0, 0) &&
            all.Bindings == new IisBindingDeclarationCounts(1, 0, 0, 0, 1, 0, 0, 1, 0),
            "Pool and directory chains, presence and declared binding provenance are recorded independently");
        check(IisScopedTopologySummary.Summarize([site], [pool], apps, [first, first], [binding, binding]) == all,
            "Repeated identical claims do not add topology, paths or bindings");
        var path = IisScopedTopologySummary.Summarize([site], [pool], apps,
            [first, first with { HasConfiguredPath = false }, new(new(Key(6), app), null), new(new(Key(7), app), false)], []);
        check(path.Directories.Linked == 3 && path.PathPresence == new IisPathPresenceCounts(0, 1, 1, 1),
            "The path summary separates conflicts, absent and unobserved independently of topology");
        var bindings = IisScopedTopologySummary.Summarize([site], [pool], apps, [],
            [binding, binding with { DeclaredSource = IisConfigurationSource.Shared },
                binding with { BindingKey = Key(6), SiteKey = Key(7) },
                binding with { BindingKey = Key(7), Protocol = IisBindingProtocol.Http },
                binding with { BindingKey = Key(8), HasHost = false, DeclaredSource = IisConfigurationSource.Shared },
                binding with { BindingKey = Key(9), Sni = null, DeclaredSource = IisConfigurationSource.Unknown }]);
        check(bindings.Bindings == new IisBindingDeclarationCounts(2, 1, 1, 1, 0, 1, 1, 0, 1),
            "Unresolved, invalid and conflicting binding claims never become attributable native evidence");
        var dangling = IisScopedTopologySummary.Summarize([site], [], apps, [first], [binding]);
        check(dangling.SitePools.DanglingClaims == 1 && dangling.Directories.Incomplete == 1 && dangling.Bindings.Linked == 1,
            "An absent pool preserves independently linked site/binding evidence");
        check(IisScopedTopologySummary.Summarize([site], [pool], apps, [first],
            Enumerable.Repeat(binding, IisVirtualDirectoryCoverage.MaximumRowsPerInput + 1).ToArray()) is
            { LimitExceeded: true, SitePools.Sites: 0, Bindings.Linked: 0 },
            "Oversized binding scope emits no partial counts");
        string encoded = JsonSerializer.Serialize(all);
        check(!encoded.Contains(site.ToString(), StringComparison.OrdinalIgnoreCase) &&
            !encoded.Contains(binding.BindingKey.ToString(), StringComparison.OrdinalIgnoreCase),
            "Only counts survive serialization; no source identifiers or path data");
        Console.WriteLine("IIS scoped topology fixture: 7 checks passed.");
    }
}
