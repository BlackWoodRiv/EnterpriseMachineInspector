using System.Text;
using System.Text.Json;
using EMI.Application.Analysis;

internal static class NuGetArtifactEvidenceTests
{
    internal static void Run(Action<bool, string> check)
    {
        static NuGetArtifactEvidence Inspect(NuGetArtifactKind kind, string document) =>
            NuGetArtifactParser.Inspect(kind, Encoding.UTF8.GetBytes(document));

        const string lockJson = """
            {
                "version": 2,
                "dependencies": {
                    "net8.0": {
                        "Sample.A": { "type": "Direct", "resolved": "1.0.0", "contentHash": "PRIVATE-HASH",
                            "dependencies": { "sample.b": "[2.0.0, )", "Sample.C": "1.0.0" } },
                        "Sample.B": { "type": "CentralTransitive", "resolved": "2.0.0" },
                        "Sample.Project": { "type": "Project" }
                    },
                    "net8.0/win-x64": {
                        "Sample.A": { "type": "Direct", "resolved": "1.0.0", "dependencies": { "Sample.B": "3.0.0" } },
                        "Sample.B": { "type": "Transitive", "resolved": "3.0.0-beta.1" },
                        "Sample.C": { "type": "Transitive", "resolved": "1.0.0" }
                    }
                }
            }
            """;
        var locked = Inspect(NuGetArtifactKind.LockFile, "\uFEFF" + lockJson);
        check(Inspect(NuGetArtifactKind.LockFile, """{"version":1,"dependencies":{"net8.0":{"A":{"type":"Direct","resolved":"1.0"}}}}""")
                is { Status: NuGetArtifactStatus.Observed, Targets.Count: 1 } &&
            locked.Status == NuGetArtifactStatus.Observed &&
            locked.Targets.Select(target => target.Target).SequenceEqual(["net8.0", "net8.0/win-x64"]) &&
            locked.Targets[0].Packages.Count == 2 &&
            locked.Targets[0].Packages[0].Relationship == PackageDependencyRelationship.Direct &&
            locked.Targets[0].Packages[1].Relationship == PackageDependencyRelationship.Transitive,
            "Lock targets retain declared roles and exclude project rows");
        check(locked.Targets[0].Packages[0].Dependencies.SequenceEqual(
                [new NuGetDependencyEdge("Sample.B", "2.0.0"), new("Sample.C", null)]) &&
            locked.Targets[1].Packages[0].Dependencies.Single() == new NuGetDependencyEdge("Sample.B", "3.0.0-beta.1"),
            "Dependency versions are case-insensitively resolved within the current target only");
        check(!JsonSerializer.Serialize(locked).Contains("PRIVATE-HASH", StringComparison.Ordinal),
            "Raw lock metadata is excluded from evidence");

        const string assetsJson = """
            {
                "version": 3,
                "targets": {
                    ".NETCoreApp,Version=v8.0/win-x64": {
                        "Sample.A/1.2.3.4+build.5": {
                            "type": "package",
                            "dependencies": { "Sample.B": "2.0.0", "Sample.Project": "1.0.0" },
                            "runtime": { "PRIVATE-ASSET.dll": {} }
                        },
                        "Sample.B/2.0.0": { "type": "package" },
                        "Sample.Project/1.0.0": { "type": "project" }
                    }
                },
                "packageFolders": { "C:\\PRIVATE-FEED": {} }
            }
            """;
        var assets = Inspect(NuGetArtifactKind.AssetsFile, assetsJson);
        var packages = assets.Targets.Single().Packages;
        check(assets.Status == NuGetArtifactStatus.Observed && packages.Count == 2 &&
            packages[0].ResolvedVersion == "1.2.3.4+build.5" &&
            packages[0].Relationship == PackageDependencyRelationship.Unknown &&
            packages[0].Dependencies.SequenceEqual(
                [new NuGetDependencyEdge("Sample.B", "2.0.0"), new("Sample.Project", null)]) &&
            !JsonSerializer.Serialize(assets).Contains("PRIVATE-", StringComparison.Ordinal),
            "Supported assets capture package edges without inferring directness or exporting asset paths");

        foreach (var (kind, document, status) in new (NuGetArtifactKind, string, NuGetArtifactStatus)[]
        {
            (NuGetArtifactKind.LockFile, "", NuGetArtifactStatus.Missing),
            (NuGetArtifactKind.LockFile, """{"version":99,"dependencies":{}}""", NuGetArtifactStatus.UnsupportedSchema),
            (NuGetArtifactKind.AssetsFile, """{"version":3,"targets":[]}""", NuGetArtifactStatus.Malformed),
            (NuGetArtifactKind.LockFile, """{"version":1,"version":2,"dependencies":{}}""", NuGetArtifactStatus.Ambiguous),
            (NuGetArtifactKind.AssetsFile, """
                {"version":3,"targets":{"net8.0":{"A/1.0.0":{"type":"package"},"a/2.0.0":{"type":"package"}}}}
                """, NuGetArtifactStatus.Ambiguous),
            (NuGetArtifactKind.LockFile, """
                {"version":1,"dependencies":{"net8.0":{"A":{"type":"Direct","resolved":"../1.0"}}}}
                """, NuGetArtifactStatus.Malformed),
            (NuGetArtifactKind.LockFile, """
                {"version":1,"dependencies":{"net8.0":{"A":{"type":"Direct","resolved":"\uD800"}}}}
                """, NuGetArtifactStatus.Malformed),
            (NuGetArtifactKind.LockFile, """
                {"version":1,"dependencies":{"net8.0":{"A":{"type":"Direct","resolved":"1.0","dependencies":{"B":null}}}}}
                """, NuGetArtifactStatus.Malformed),
            (NuGetArtifactKind.LockFile, """
                {"version":1,"dependencies":{"net8.0":{"A":{"type":"Direct","resolved":"1.0","dependencies":{"B":"1.0","b":"1.0"}}}}}
                """, NuGetArtifactStatus.Ambiguous)
        })
            check(Inspect(kind, document) is { Targets.Count: 0 } evidence && evidence.Status == status,
                "Non-observed NuGet artifacts report explicit coverage without partial graph data");

        string edges = string.Join(',', Enumerable.Range(0, NuGetArtifactParser.MaximumEdges + 1)
            .Select(index => $"\"B{index}\":\"1.0\""));
        string oversizedEdges = """{"version":3,"targets":{"net8.0":{"A/1.0":{"type":"package","dependencies":{""" +
            edges + "}}}}}";
        string targets = string.Join(',', Enumerable.Range(0, NuGetArtifactParser.MaximumTargets + 1)
            .Select(index => $"\"net{index}.0\":{{}}"));
        string packagesJson = string.Join(',', Enumerable.Range(0, NuGetArtifactParser.MaximumPackages + 1)
            .Select(index => $"\"A{index}/1.0\":{{\"type\":\"package\"}}"));
        check(Inspect(NuGetArtifactKind.AssetsFile, oversizedEdges)
            is { Status: NuGetArtifactStatus.LimitExceeded, Targets.Count: 0 } &&
            NuGetArtifactParser.Inspect(NuGetArtifactKind.LockFile, new byte[NuGetArtifactParser.MaximumBytes + 1])
            is { Status: NuGetArtifactStatus.LimitExceeded, Targets.Count: 0 } &&
            Inspect(NuGetArtifactKind.AssetsFile, """{"version":3,"targets":{""" + targets + "}}")
            is { Status: NuGetArtifactStatus.LimitExceeded, Targets.Count: 0 } &&
            Inspect(NuGetArtifactKind.AssetsFile, """{"version":3,"targets":{"net8.0":{""" + packagesJson + "}}}")
            is { Status: NuGetArtifactStatus.LimitExceeded, Targets.Count: 0 },
            "NuGet evidence enforces byte, target, package, and edge budgets without partial results");
    }
}
