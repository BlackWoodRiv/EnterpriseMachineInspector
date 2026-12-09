namespace EMI.Application.Analysis;

public enum EvidenceNodeKind { Component, Observation, Finding }
public enum EvidenceEdgeKind { Supports, DependsOn, RelatesTo }

public sealed record EvidenceNode(string Id, EvidenceNodeKind Kind);
public sealed record EvidenceEdge(string FromId, string ToId, EvidenceEdgeKind Kind);

/// <summary>Immutable graph of opaque IDs and typed relationships. It does not retrieve evidence.</summary>
public sealed class EvidenceGraph
{
    public const int MaxNodes = 256;
    public const int MaxEdges = 1024;

    private EvidenceGraph(EvidenceNode[] nodes, EvidenceEdge[] edges)
    {
        Nodes = Array.AsReadOnly(nodes);
        Edges = Array.AsReadOnly(edges);
    }

    public IReadOnlyList<EvidenceNode> Nodes { get; }
    public IReadOnlyList<EvidenceEdge> Edges { get; }

    /// <summary>Validates graph membership and returns a snapshot sorted by ordinal ID.</summary>
    public static EvidenceGraph Create(IReadOnlyCollection<EvidenceNode> nodes, IReadOnlyCollection<EvidenceEdge> edges)
    {
        ArgumentNullException.ThrowIfNull(nodes);
        ArgumentNullException.ThrowIfNull(edges);
        if (nodes.Count > MaxNodes || edges.Count > MaxEdges)
            throw new ArgumentException("Evidence graph limit exceeded.");

        var nodeIndex = new Dictionary<string, EvidenceNode>(StringComparer.Ordinal);
        foreach (var node in nodes)
        {
            if (nodeIndex.Count >= MaxNodes || node is null || !ValidId(node.Id) ||
                !Enum.IsDefined(node.Kind) || !nodeIndex.TryAdd(node.Id, node))
                throw new ArgumentException("Invalid, duplicate, or excessive evidence nodes.", nameof(nodes));
        }

        var edgeSet = new HashSet<EvidenceEdge>();
        foreach (var edge in edges)
        {
            if (edgeSet.Count >= MaxEdges || edge is null || !ValidId(edge.FromId) || !ValidId(edge.ToId) ||
                !Enum.IsDefined(edge.Kind) || edge.FromId == edge.ToId || !nodeIndex.ContainsKey(edge.FromId) ||
                !nodeIndex.ContainsKey(edge.ToId) || !edgeSet.Add(edge))
                throw new ArgumentException("Invalid, duplicate, dangling, or excessive evidence edges.", nameof(edges));
        }

        return new(
            nodeIndex.Values.OrderBy(node => node.Id, StringComparer.Ordinal).ToArray(),
            edgeSet.OrderBy(edge => edge.FromId, StringComparer.Ordinal)
                .ThenBy(edge => edge.ToId, StringComparer.Ordinal).ThenBy(edge => edge.Kind).ToArray());
    }

    private static bool ValidId(string? id) =>
        id is { Length: > 0 and <= 48 } && char.IsAsciiLetterOrDigit(id[0]) &&
        id.All(character => char.IsAsciiLetterOrDigit(character) || character is '-' or '_');
}
