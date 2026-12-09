using System.Text;
using System.Text.Json;
using System.Text.Unicode;
using System.Xml;
using System.Xml.Linq;
using EMI.Domain;

namespace EMI.Application.Analysis;

public enum ExternalPackageFormat { NpmManifest, ComposerManifest, PythonRequirements, MavenPom }
public enum DeclaredPackageRole { Runtime, Development, Optional, Peer, Provided }

/// <summary>Static declarations only; no dependency resolution, installation, or access to registries.</summary>
public static class ExternalPackageDeclarations
{
    private const int MaximumArtifactBytes = 64 * 1024;
    private const int MaximumRows = 256;
    private static readonly JsonDocumentOptions JsonLimits = new() { MaxDepth = 12 };
    private static readonly XNamespace Pom = "http://maven.apache.org/POM/4.0.0";

    public static Collection Project(ExternalPackageFormat format, ReadOnlyMemory<byte>? artifact,
        DateTimeOffset evidenceAt)
    {
        if (!Enum.IsDefined(format) || evidenceAt == default)
            throw new ArgumentOutOfRangeException(nameof(format));
        var at = evidenceAt.ToUniversalTime();
        const string guidance = "Approved static direct declarations only. Installed versions and transitive dependencies were not verified.";
        string source = $"Supplied {format} declaration artifact";
        if (artifact is null)
            return Result("Unavailable");
        var bytes = artifact.Value;
        if (bytes.Length > MaximumArtifactBytes)
            return Result("LimitExceeded");
        if (bytes.Span.StartsWith(new byte[] { 0xef, 0xbb, 0xbf }))
            bytes = bytes[3..];
        if (!Utf8.IsValid(bytes.Span))
            return Result("Malformed");

        var parser = new Inventory(format);
        try
        {
            switch (format)
            {
                case ExternalPackageFormat.NpmManifest: ReadJson(bytes, parser, false); break;
                case ExternalPackageFormat.ComposerManifest: ReadJson(bytes, parser, true); break;
                case ExternalPackageFormat.PythonRequirements: ReadRequirements(bytes, parser); break;
                case ExternalPackageFormat.MavenPom: ReadPom(bytes, parser); break;
            }
        }
        catch (ArtifactStatus failure) { return Result(failure.Message); }
        catch (Exception issue) when (issue is JsonException or XmlException) { return Result("Malformed"); }

        var rows = new List<Observation>
        {
            Field("dependency.inventory", "sourceCoverage", parser.Skipped > 0 ? "Partial" : "Observed"),
            Field("dependency.inventory", "unresolvedDeclarationCount", parser.Skipped, unit: "count")
        };
        int index = 0;
        foreach (var item in parser.Entries.OrderBy(row => row.Key.Name, StringComparer.Ordinal).ThenBy(row => row.Key.Role))
        {
            string entity = $"dependency.declaration.{++index}";
            rows.Add(Field(entity, "packageName", item.Key.Name));
            rows.Add(Field(entity, "declaredRole", item.Key.Role.ToString()));
            rows.Add(Field(entity, "declaredVersionConstraint", item.Value, item.Value is null ? "Unresolved" : "Present"));
        }
        return new(parser.Skipped > 0 ? RunStatus.Partial : RunStatus.Success, guidance, rows.AsReadOnly());

        Collection Result(string state) => new(RunStatus.Partial, guidance,
            [Field("dependency.inventory", "sourceCoverage", state)]);
        Observation Field(string entity, string field, object? value, string status = "Present", string? unit = null) =>
            new(entity, field, value, source, at, unit, status, "Configured", Classification: DataClassification.Restricted);
    }

    private static void ReadJson(ReadOnlyMemory<byte> bytes, Inventory inventory, bool composer)
    {
        using var document = JsonDocument.Parse(bytes, JsonLimits);
        var root = document.RootElement;
        if (root.ValueKind != JsonValueKind.Object)
            throw new ArtifactStatus("Malformed");
        var found = new HashSet<string>(StringComparer.Ordinal);
        foreach (var property in root.EnumerateObject())
        {
            var role = (composer, property.Name) switch
            {
                (false, "dependencies") or (true, "require") => DeclaredPackageRole.Runtime,
                (false, "devDependencies") or (true, "require-dev") => DeclaredPackageRole.Development,
                (false, "optionalDependencies") => DeclaredPackageRole.Optional,
                (false, "peerDependencies") => DeclaredPackageRole.Peer,
                _ => (DeclaredPackageRole?)null
            };
            if (role is null)
                continue;
            if (!found.Add(property.Name))
                throw new ArtifactStatus("Ambiguous");
            if (property.Value.ValueKind != JsonValueKind.Object)
                throw new ArtifactStatus("Malformed");
            foreach (var pair in property.Value.EnumerateObject())
                inventory.Add(pair.Name, role.Value,
                    pair.Value.ValueKind == JsonValueKind.String ? pair.Value.GetString() : null);
        }
    }

    private static void ReadRequirements(ReadOnlyMemory<byte> bytes, Inventory inventory)
    {
        using var reader = new StringReader(Encoding.UTF8.GetString(bytes.Span));
        while (reader.ReadLine() is { } raw)
        {
            string line = raw.Trim();
            if (line.Length == 0 || line[0] == '#')
                continue;
            int stop = line.IndexOf("==", StringComparison.Ordinal);
            if (stop <= 0 || line.Any(c => c is ';' or '@' or '\\' or '#' or '['))
                inventory.Add(null, DeclaredPackageRole.Runtime, null);
            else
                inventory.Add(line[..stop].Trim(), DeclaredPackageRole.Runtime, line[(stop + 2)..].Trim());
        }
    }

    private static void ReadPom(ReadOnlyMemory<byte> bytes, Inventory inventory)
    {
        using var stream = new MemoryStream(bytes.ToArray(), writable: false);
        var limits = new XmlReaderSettings
        {
            DtdProcessing = DtdProcessing.Prohibit,
            XmlResolver = null,
            MaxCharactersInDocument = MaximumArtifactBytes
        };
        using (var scan = XmlReader.Create(stream, limits))
            while (scan.Read())
                if (scan.Depth > 12)
                    throw new ArtifactStatus("LimitExceeded");
        stream.Position = 0;
        using var reader = XmlReader.Create(stream, limits);
        var root = XDocument.Load(reader).Root;
        if (root?.Name != Pom + "project")
            throw new ArtifactStatus("Unsupported");
        var lists = root.Elements(Pom + "dependencies").Take(2).ToArray();
        if (lists.Length > 1)
            throw new ArtifactStatus("Ambiguous");
        if (root.Elements().Any(item => item.Name is { LocalName: "parent" or "profiles" or "dependencyManagement" }))
            inventory.NoteUnresolved();
        if (lists.Length == 0)
            return;
        foreach (var entry in lists[0].Elements())
        {
            if (entry.Name != Pom + "dependency")
            {
                inventory.NoteUnresolved();
                continue;
            }
            string? group = Leaf(entry, "groupId"), artifact = Leaf(entry, "artifactId");
            string? scope = Leaf(entry, "scope");
            string? optional = Leaf(entry, "optional");
            DeclaredPackageRole? role = (scope, optional) switch
            {
                ("test", _) => DeclaredPackageRole.Development,
                ("provided", _) => DeclaredPackageRole.Provided,
                (null or "runtime" or "compile", "true") => DeclaredPackageRole.Optional,
                (null or "runtime" or "compile", null or "false") => DeclaredPackageRole.Runtime,
                _ => null
            };
            inventory.Add(Atom(group) && Atom(artifact) && role is not null ? group + ":" + artifact : null,
                role ?? DeclaredPackageRole.Runtime, Leaf(entry, "version"));
        }

        static string? Leaf(XElement dependency, string name)
        {
            var matches = dependency.Elements(Pom + name).Take(2).ToArray();
            if (matches.Length > 1)
                throw new ArtifactStatus("Ambiguous");
            if (matches.Length == 1 && (matches[0].HasElements || matches[0].HasAttributes))
                throw new ArtifactStatus("Unsupported");
            return matches.SingleOrDefault()?.Value.Trim();
        }
    }

    private static bool Atom(string? value) => value is { Length: > 0 and <= 72 } &&
        char.IsAsciiLetterOrDigit(value[0]) &&
        value.All(c => char.IsAsciiLetterOrDigit(c) || c is '.' or '_' or '-');

    private sealed class Inventory(ExternalPackageFormat format)
    {
        private int seen;
        public int Skipped { get; private set; }
        public Dictionary<(string Name, DeclaredPackageRole Role), string?> Entries { get; } = new();

        public void NoteUnresolved() => Add(null, DeclaredPackageRole.Runtime, null);

        public void Add(string? name, DeclaredPackageRole role, string? constraint)
        {
            if (++seen > MaximumRows)
                throw new ArtifactStatus("LimitExceeded");
            bool validName = format switch
            {
                ExternalPackageFormat.NpmManifest when name?.StartsWith('@') == true =>
                    name[1..].Split('/') is [var owner, var package] && Atom(owner) && Atom(package),
                ExternalPackageFormat.ComposerManifest => name?.Split('/') is [var vendor, var package] && Atom(vendor) && Atom(package),
                ExternalPackageFormat.MavenPom => name?.Split(':') is [var group, var artifact] && Atom(group) && Atom(artifact),
                _ => Atom(name)
            };
            if (!validName)
            {
                Skipped++;
                return;
            }

            // Source URLs, alias targets, environment expansions and string-valued tags stay unresolved.
            bool validConstraint = constraint is { Length: > 0 and <= 72 } &&
                constraint.Any(char.IsAsciiDigit) &&
                constraint.All(c => char.IsAsciiLetterOrDigit(c) || c is '.' or '-' or '+' or '^' or '~' or
                    '>' or '<' or '=' or ' ' or ',' or '|' or '*' or '(' or ')' or '[' or ']') &&
                constraint.Split(' ', StringSplitOptions.RemoveEmptyEntries).All(ConstraintToken);
            if (!Entries.TryAdd((name!, role), validConstraint ? constraint : null))
                throw new ArtifactStatus("Ambiguous");
            if (!validConstraint)
                Skipped++;
        }
    }

    private static bool ConstraintToken(string token)
    {
        if (token is "||" or "-" or "," or "<" or ">" or "<=" or ">=" or "=")
            return true;
        string stripped = token.TrimStart('^', '~', '>', '<', '=', '[', '(');
        return (stripped is "*" or "x" or "X" || char.IsAsciiDigit(stripped.FirstOrDefault())) &&
            !stripped.Contains("..", StringComparison.Ordinal);
    }

    private sealed class ArtifactStatus(string status) : Exception(status);
}
