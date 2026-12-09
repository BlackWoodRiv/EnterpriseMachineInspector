using System.Globalization;
using System.Text.Json;

namespace EMI.Application.Analysis;

public enum NuGetArtifactKind { LockFile, AssetsFile }
public enum NuGetArtifactStatus { Observed, Missing, Malformed, UnsupportedSchema, Ambiguous, LimitExceeded }

public sealed record NuGetDependencyEdge(string PackageId, string? ResolvedVersion);
public sealed record NuGetPackageEvidence(string PackageId, string ResolvedVersion,
    PackageDependencyRelationship Relationship, IReadOnlyList<NuGetDependencyEdge> Dependencies);
public sealed record NuGetTargetEvidence(string Target, IReadOnlyList<NuGetPackageEvidence> Packages);
public sealed record NuGetArtifactEvidence(NuGetArtifactStatus Status, IReadOnlyList<NuGetTargetEvidence> Targets);

/// <summary>Parses bounded, already approved NuGet artifacts supplied as bytes.</summary>
public static class NuGetArtifactParser
{
    public const int MaximumBytes = 1024 * 1024;
    public const int MaximumTargets = 32;
    public const int MaximumPackages = 1024;
    public const int MaximumEdges = PackageEvidenceCoverage.MaximumEvidenceRows;

    /// <summary>Resolves edge versions within one target. No version-range evaluation or package resolution is performed.</summary>
    public static NuGetArtifactEvidence Inspect(NuGetArtifactKind kind, ReadOnlyMemory<byte> supplied)
    {
        if (!Enum.IsDefined(kind))
            throw new ArgumentOutOfRangeException(nameof(kind));
        if (supplied.IsEmpty)
            return new(NuGetArtifactStatus.Missing, []);
        if (supplied.Length > MaximumBytes)
            return new(NuGetArtifactStatus.LimitExceeded, []);

        try
        {
            if (supplied.Span.StartsWith(new byte[] { 0xef, 0xbb, 0xbf }))
                supplied = supplied[3..];
            using var document = JsonDocument.Parse(supplied, new JsonDocumentOptions { MaxDepth = 16 });
            var root = document.RootElement;
            _ = ReadObject(root);
            if (!root.TryGetProperty("version", out var version) || version.ValueKind != JsonValueKind.Number ||
                !version.TryGetInt32(out int schema))
                throw new InvalidArtifact(NuGetArtifactStatus.Malformed);
            bool lockFile = kind == NuGetArtifactKind.LockFile;
            if (lockFile ? schema is not (1 or 2) : schema != 3)
                return new(NuGetArtifactStatus.UnsupportedSchema, []);

            var targets = new List<NuGetTargetEvidence>();
            int packageCount = 0, edgeCount = 0;
            foreach (var target in ReadObject(root.GetProperty(lockFile ? "dependencies" : "targets"),
                StringComparer.OrdinalIgnoreCase))
            {
                if (targets.Count == MaximumTargets)
                    throw new InvalidArtifact(NuGetArtifactStatus.LimitExceeded);
                if (!ValidTarget(target.Name))
                    throw new InvalidArtifact(NuGetArtifactStatus.Malformed);
                var packages = new Dictionary<string, PackageRow>(StringComparer.OrdinalIgnoreCase);
                var targetIdentities = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                foreach (var property in ReadObject(target.Value, StringComparer.OrdinalIgnoreCase))
                {
                    if (++packageCount > MaximumPackages)
                        throw new InvalidArtifact(NuGetArtifactStatus.LimitExceeded);
                    var row = property.Value;
                    _ = ReadObject(row);
                    string type = ReadString(row.GetProperty("type"));
                    PackageDependencyRelationship relationship = (kind, type) switch
                    {
                        (NuGetArtifactKind.LockFile, "Direct") => PackageDependencyRelationship.Direct,
                        (NuGetArtifactKind.LockFile, "Transitive" or "CentralTransitive") =>
                            PackageDependencyRelationship.Transitive,
                        (NuGetArtifactKind.LockFile, "Project") or (NuGetArtifactKind.AssetsFile, "project") or
                            (NuGetArtifactKind.AssetsFile, "package") => PackageDependencyRelationship.Unknown,
                        _ => throw new InvalidArtifact(NuGetArtifactStatus.Malformed)
                    };
                    int separator = lockFile ? -1 : property.Name.IndexOf('/');
                    if (!lockFile && separator < 0)
                        throw new InvalidArtifact(NuGetArtifactStatus.Malformed);
                    string identifier = lockFile ? property.Name : property.Name[..separator];
                    if (!ValidIdentifier(identifier))
                        throw new InvalidArtifact(NuGetArtifactStatus.Malformed);
                    if (!targetIdentities.Add(identifier))
                        throw new InvalidArtifact(NuGetArtifactStatus.Ambiguous);
                    if (type is "Project" or "project")
                        continue;

                    string resolved = lockFile ? ReadString(row.GetProperty("resolved")) : property.Name[(separator + 1)..];
                    if (!ValidVersion(resolved))
                        throw new InvalidArtifact(NuGetArtifactStatus.Malformed);

                    var dependencies = new List<string>();
                    if (row.TryGetProperty("dependencies", out var declared))
                    {
                        foreach (var edge in ReadObject(declared, StringComparer.OrdinalIgnoreCase))
                        {
                            if (++edgeCount > MaximumEdges)
                                throw new InvalidArtifact(NuGetArtifactStatus.LimitExceeded);
                            if (!ValidIdentifier(edge.Name) || ReadString(edge.Value) is not { Length: > 0 and <= 128 })
                                throw new InvalidArtifact(NuGetArtifactStatus.Malformed);
                            dependencies.Add(edge.Name);
                        }
                    }

                    packages.Add(identifier, new(identifier, resolved, relationship, dependencies));
                }

                var nodes = packages.Values.Select(package =>
                {
                    var edges = package.Dependencies.Select(id => packages.TryGetValue(id, out var dependency)
                        ? new NuGetDependencyEdge(dependency.Id, dependency.Version) : new(id, null)).ToArray();
                    return new NuGetPackageEvidence(package.Id, package.Version, package.Relationship, Array.AsReadOnly(edges));
                }).ToArray();
                targets.Add(new(target.Name, Array.AsReadOnly(nodes)));
            }
            return new(NuGetArtifactStatus.Observed, targets.AsReadOnly());
        }
        catch (InvalidArtifact error)
        {
            return new(error.Status, []);
        }
        catch (Exception error) when (error is JsonException or KeyNotFoundException or InvalidOperationException)
        {
            return new(NuGetArtifactStatus.Malformed, []);
        }
    }

    private static IReadOnlyList<JsonProperty> ReadObject(JsonElement element, StringComparer? comparer = null)
    {
        if (element.ValueKind != JsonValueKind.Object)
            throw new InvalidArtifact(NuGetArtifactStatus.Malformed);
        var properties = new List<JsonProperty>();
        var seen = new HashSet<string>(comparer ?? StringComparer.Ordinal);
        foreach (var property in element.EnumerateObject())
        {
            if (!seen.Add(property.Name))
                throw new InvalidArtifact(NuGetArtifactStatus.Ambiguous);
            properties.Add(property);
        }
        return properties;
    }

    private static string ReadString(JsonElement value) =>
        value.ValueKind == JsonValueKind.String ? value.GetString()! : throw new InvalidArtifact(NuGetArtifactStatus.Malformed);

    private static bool ValidIdentifier(string value) =>
        value is { Length: > 0 and <= 100 } && (char.IsAsciiLetterOrDigit(value[0]) || value[0] == '_') &&
        value.All(character => char.IsAsciiLetterOrDigit(character) || character is '.' or '-' or '_');

    private static bool ValidTarget(string value)
    {
        if (value is not { Length: > 0 and <= 128 })
            return false;
        var parts = value.Split('/');
        return parts.Length <= 2 && parts.All(part => part.Any(char.IsAsciiLetterOrDigit) &&
            part.All(character => char.IsAsciiLetterOrDigit(character) || character is '.' or '-' or '_' or ',' or '=' or '+'));
    }

    private static bool ValidVersion(string version)
    {
        if (version is not { Length: > 0 and <= 128 })
            return false;
        var build = version.Split('+');
        if (build.Length > 2 || (build.Length == 2 && !ValidLabels(build[1])))
            return false;
        var release = build[0].Split('-', 2);
        if (release.Length == 2 && !ValidLabels(release[1]))
            return false;
        var numbers = release[0].Split('.');
        return numbers.Length is >= 1 and <= 4 && numbers.All(number => number.Length > 0 &&
            number.All(char.IsAsciiDigit) && int.TryParse(number, NumberStyles.None, CultureInfo.InvariantCulture, out _));
    }

    private static bool ValidLabels(string value) => value.Split('.').All(label =>
        label.Length > 0 && label.All(character => char.IsAsciiLetterOrDigit(character) || character == '-'));

    private sealed record PackageRow(string Id, string Version, PackageDependencyRelationship Relationship, List<string> Dependencies);
    private sealed class InvalidArtifact(NuGetArtifactStatus status) : Exception
    {
        internal NuGetArtifactStatus Status { get; } = status;
    }
}
