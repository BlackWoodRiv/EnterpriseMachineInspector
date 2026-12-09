using EMI.Application.Analysis;

internal static class EvidenceGraphTests
{
    internal static void Run(Action<bool, string> check)
    {
        EvidenceNode[] nodes = [new("z", EvidenceNodeKind.Finding), new("b", EvidenceNodeKind.Component),
            new("a", EvidenceNodeKind.Observation)];
        EvidenceEdge[] edges = [new("b", "z", EvidenceEdgeKind.RelatesTo), new("a", "z", EvidenceEdgeKind.Supports)];
        var graph = EvidenceGraph.Create(nodes, edges);
        check(graph.Nodes.Select(n => n.Id).SequenceEqual(["a", "b", "z"]) &&
            graph.Edges.Select(e => e.FromId).SequenceEqual(["a", "b"]), "Graph uses ordinal ID order");
        nodes[0] = new("other", EvidenceNodeKind.Finding);
        edges[0] = new("other", "a", EvidenceEdgeKind.RelatesTo);
        check(graph.Nodes[^1].Id == "z" && graph.Edges[^1].FromId == "b", "Graph snapshots caller data");
        check(EvidenceGraph.Create([], []).Nodes.Count == 0, "Empty evidence graph is valid");

        var a = new EvidenceNode("a", EvidenceNodeKind.Observation);
        var b = new EvidenceNode("b", EvidenceNodeKind.Finding);
        var edge = new EvidenceEdge("a", "b", EvidenceEdgeKind.Supports);
        check(Rejected(() => EvidenceGraph.Create([a, a], [])), "Duplicate evidence IDs are rejected");
        check(Rejected(() => EvidenceGraph.Create([a, b], [edge, edge])), "Duplicate typed edges are rejected");
        check(Rejected(() => EvidenceGraph.Create([a], [edge])), "Dangling evidence edges are rejected");
        check(Rejected(() => EvidenceGraph.Create([a], [new("a", "a", EvidenceEdgeKind.RelatesTo)])),
            "A reflexive evidence edge is rejected");
        check(Rejected(() => EvidenceGraph.Create([new("bad/x", EvidenceNodeKind.Component)], [])),
            "IDs must use opaque identifier syntax");
        check(Rejected(() => EvidenceGraph.Create([new("bad", (EvidenceNodeKind)99)], [])) &&
            Rejected(() => EvidenceGraph.Create([a, b], [new("a", "b", (EvidenceEdgeKind)99)])),
            "Unknown evidence kinds cannot enter the graph");
        check(Rejected(() => EvidenceGraph.Create(Enumerable.Range(0, EvidenceGraph.MaxNodes + 1)
            .Select(i => new EvidenceNode($"node{i}", EvidenceNodeKind.Component)).ToArray(), [])),
            "Evidence graph rejects excess nodes");
    }

    private static bool Rejected(Action action)
    {
        try { action(); return false; }
        catch (ArgumentException) { return true; }
    }
}
