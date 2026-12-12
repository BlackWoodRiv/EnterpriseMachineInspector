using System.Globalization;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace EMI.Application.Analysis;

/// <summary>Projects a supplied, single-target NuGet lock artifact to the canonical EMI profile 3.
/// The graph remains partial and licenses are not collected. No filesystem or network access occurs.</summary>
public static class NuGetLockSbom
{
    private const string Root = "emi:candidate";
    private const int MaximumComponents = 512;
    private const int MaximumEdges = 2048;
    private const string Labels = @"[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*";
    private static readonly Regex CandidateVersion = new(
        @"\A(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)(?:-(?<pre>" +
        Labels + @"))?(?:\+" + Labels + @")?\z", RegexOptions.CultureInvariant | RegexOptions.NonBacktracking);
    private static readonly Regex PackageId = new(@"\A[A-Za-z0-9_]+(?:[.-][A-Za-z0-9_]+)*\z",
        RegexOptions.CultureInvariant | RegexOptions.NonBacktracking);

    public static bool IsCandidateVersion(string version)
    {
        if (version.Length is < 1 or > 128) return false;
        var match = CandidateVersion.Match(version);
        return match.Success && ValidPrerelease(match.Groups["pre"].Value);
    }

    public static string? Export(ReadOnlyMemory<byte> supplied, string candidateVersion)
    {
        if (!IsCandidateVersion(candidateVersion)) return null;
        var evidence = NuGetArtifactParser.Inspect(NuGetArtifactKind.LockFile, supplied);
        if (evidence.Status != NuGetArtifactStatus.Observed || evidence.Targets.Count != 1)
            return null;
        var packages = evidence.Targets[0].Packages;
        if (packages.Count > MaximumComponents) return null;

        var nodes = new SortedDictionary<string, (string Id, string Version, NuGetPackageEvidence Package)>(StringComparer.Ordinal);
        foreach (var package in packages)
        {
            var version = NormalizeVersion(package.ResolvedVersion);
            if (version is null || !PackageId.IsMatch(package.PackageId) ||
                package.Relationship is not (PackageDependencyRelationship.Direct or PackageDependencyRelationship.Transitive))
                return null;
            string id = package.PackageId.ToLowerInvariant();
            if (!nodes.TryAdd(Reference(id, version), (id, version, package))) return null;
        }

        var graph = new SortedDictionary<string, SortedSet<string>>(StringComparer.Ordinal);
        int edgeCount = 0;
        foreach (var (reference, node) in nodes)
        {
            if (node.Package.Relationship == PackageDependencyRelationship.Direct && !AddEdge(Root, reference))
                return null;
            foreach (var dependency in node.Package.Dependencies)
            {
                // Missing target identities are not invented. Coverage remains explicitly partial.
                if (dependency.ResolvedVersion is null) continue;
                var version = NormalizeVersion(dependency.ResolvedVersion);
                if (version is null || !PackageId.IsMatch(dependency.PackageId)) return null;
                string child = Reference(dependency.PackageId.ToLowerInvariant(), version);
                if (!nodes.ContainsKey(child) || !AddEdge(reference, child)) return null;
            }
        }

        var metadata = new List<object>
        {
            Property("emi:evidence:source", "supplied-normalized-nuget-inventory"),
            Property("emi:evidence:scope", "supplied-partial-graph;binary-not-verified")
        };
        foreach (string state in new[] { "access-denied", "conflicting", "declared", "missing", "not-collected", "unsupported" })
            metadata.Add(Property($"emi:license:{state}-count",
                (state == "not-collected" ? nodes.Count : 0).ToString(CultureInfo.InvariantCulture)));
        metadata.Add(Property("emi:evidence:profile", "3"));
        metadata.Add(Property("emi:dependency:coverage", "supplied-only;absence-unknown"));
        metadata.Add(Property("emi:dependency:edge-count", edgeCount.ToString(CultureInfo.InvariantCulture)));
        foreach (var (parent, children) in graph)
            foreach (string child in children)
                metadata.Add(Property("emi:dependency:edge", $"declared|{parent}|{child}"));

        var document = new
        {
            bomFormat = "CycloneDX",
            specVersion = "1.6",
            version = 1,
            metadata = new
            {
                component = new Dictionary<string, object>
                {
                    ["type"] = "application", ["name"] = "EnterpriseMachineInspector",
                    ["version"] = candidateVersion, ["bom-ref"] = Root
                },
                properties = metadata
            },
            components = nodes.Select(pair => new Dictionary<string, object>
            {
                ["type"] = "library", ["name"] = pair.Value.Id, ["version"] = pair.Value.Version,
                ["bom-ref"] = pair.Key, ["purl"] = pair.Key,
                ["properties"] = new[]
                {
                    Property("emi:nuget:relationship", pair.Value.Package.Relationship == PackageDependencyRelationship.Direct ? "direct" : "transitive"),
                    Property("emi:nuget:relationship-source", "supplied-aggregate-package-labels;edges-not-established"),
                    Property("emi:license:coverage", "not-collected"),
                    Property("emi:license:source", "supplied-declaration;not-verified")
                }
            }).ToArray(),
            compositions = new[] { new { aggregate = "unknown", assemblies = new[] { Root } } },
            dependencies = graph.Select(pair => new { @ref = pair.Key, dependsOn = pair.Value.ToArray() }).ToArray()
        };
        return JsonSerializer.Serialize(document, new JsonSerializerOptions { WriteIndented = true });

        bool AddEdge(string parent, string child)
        {
            if (parent == child || edgeCount == MaximumEdges) return false;
            if (!graph.TryGetValue(parent, out var children))
                graph.Add(parent, children = new(StringComparer.Ordinal));
            if (!children.Add(child)) return false;
            edgeCount++;
            return true;
        }
    }

    private static object Property(string name, string value) => new { name, value };
    private static string Reference(string id, string version) => $"pkg:nuget/{id}@{version}";
    private static bool ValidPrerelease(string value) => value.Split('.').All(part =>
        !(part.Length > 1 && part[0] == '0' && part.All(char.IsAsciiDigit)));

    private static string? NormalizeVersion(string version)
    {
        // The existing lock parser validates the lexical version first.
        string[] release = version.Split('+')[0].Split('-', 2);
        var numbers = release[0].Split('.').Select(part =>
            int.Parse(part, NumberStyles.None, CultureInfo.InvariantCulture)).ToList();
        while (numbers.Count < 3) numbers.Add(0);
        if (numbers.Count == 4 && numbers[3] == 0) numbers.RemoveAt(3);
        if (release.Length == 2 && !ValidPrerelease(release[1])) return null;
        string normalized = string.Join(".", numbers.Select(number => number.ToString(CultureInfo.InvariantCulture)));
        return release.Length == 2 ? normalized + "-" + release[1].ToLowerInvariant() : normalized;
    }
}
