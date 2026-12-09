using System.Text;
using System.Text.Json;
using System.Text.Unicode;
using System.Xml;
using System.Xml.Linq;

namespace EMI.Application.Analysis;

public enum ConfigurationArtifactFormat { JsonSettings, XmlAppSettings, JsoncSettings, IniSettings }
public enum ConfigurationArtifactStatus { Observed, Missing, Unavailable, Malformed, Ambiguous, ExternalReference, LimitExceeded }

public sealed record ConfigurationSettingSelection(Guid Reference, string SettingPath);
public sealed record ConfigurationArtifact(int Priority, ConfigurationArtifactFormat Format, ReadOnlyMemory<byte>? Bytes,
    bool ObservedMissing = false);
public sealed record ConfigurationArtifactCoverage(int Priority, ConfigurationArtifactStatus Status);
public sealed record ParsedConfigurationSetting(Guid Reference, ConfigurationPresenceAssessment Precedence);
public sealed record ScopedConfigurationEvidence(IReadOnlyList<ConfigurationArtifactCoverage> Sources,
    IReadOnlyList<ParsedConfigurationSetting> Settings);

/// <summary>Parses caller-approved settings artifacts into presence and priority evidence.</summary>
public static class ScopedConfigurationParsing
{
    public const int MaximumSourceBytes = 64 * 1024;
    public const int MaximumSources = 8;
    public const int MaximumSelections = 64;
    public const int MaximumDeclarations = 256;
    private const int MaximumDepth = 8;
    private static readonly StringComparer SettingComparer = StringComparer.OrdinalIgnoreCase;

    /// <summary>
    /// Source bytes are supplied by the caller. The selected path uses colon-separated segments.
    /// Results contain caller-assigned references and presence evidence only.
    /// </summary>
    public static ScopedConfigurationEvidence Inspect(IReadOnlyList<int> expectedPriorities,
        IReadOnlyList<ConfigurationSettingSelection> selections, IReadOnlyList<ConfigurationArtifact> artifacts)
    {
        ArgumentNullException.ThrowIfNull(expectedPriorities);
        ArgumentNullException.ThrowIfNull(selections);
        ArgumentNullException.ThrowIfNull(artifacts);
        if (expectedPriorities.Count is 0 or > MaximumSources || selections.Count is 0 or > MaximumSelections ||
            artifacts.Count > MaximumSources)
            throw new ArgumentException("Expected a bounded set of source priorities, selections and artifacts.");

        var priorities = expectedPriorities.ToHashSet();
        if (priorities.Count != expectedPriorities.Count || priorities.Any(priority => priority < 0))
            throw new ArgumentException("Expected distinct nonnegative source priorities.", nameof(expectedPriorities));
        var references = new HashSet<Guid>();
        var paths = new HashSet<string>(SettingComparer);
        foreach (var selection in selections)
            if (selection is null || selection.Reference == Guid.Empty || !ValidPath(selection.SettingPath) ||
                !references.Add(selection.Reference) || !paths.Add(selection.SettingPath))
                throw new ArgumentException("Expected distinct approved setting paths and references.", nameof(selections));

        var byPriority = new Dictionary<int, ConfigurationArtifact>();
        foreach (var artifact in artifacts)
            if (artifact is null || !priorities.Contains(artifact.Priority) || !Enum.IsDefined(artifact.Format) ||
                (artifact.ObservedMissing && artifact.Bytes.HasValue) ||
                !byPriority.TryAdd(artifact.Priority, artifact))
                throw new ArgumentException("Expected one matching artifact per supplied source priority.", nameof(artifacts));

        var parsed = priorities.OrderDescending().Select(priority =>
            (Priority: priority, Source: Read(byPriority.GetValueOrDefault(priority)))).ToArray();
        var coverage = parsed.Select(item => new ConfigurationArtifactCoverage(item.Priority, item.Source.Status)).ToArray();
        var settings = selections.Select(selection =>
        {
            var evidence = parsed.Select(item => new ConfigurationPresenceEvidence(item.Priority, item.Source.Status switch
            {
                ConfigurationArtifactStatus.Missing => ConfigurationPresence.Absent,
                ConfigurationArtifactStatus.Observed => item.Source.Paths!.Contains(selection.SettingPath)
                    ? ConfigurationPresence.Present : ConfigurationPresence.Absent,
                _ => ConfigurationPresence.Unknown
            })).ToArray();
            return new ParsedConfigurationSetting(selection.Reference,
                ConfigurationPresencePrecedence.AssessExpectedScopes(expectedPriorities, evidence));
        }).ToArray();
        return new(Array.AsReadOnly(coverage), Array.AsReadOnly(settings));
    }

    private static ParsedSource Read(ConfigurationArtifact? artifact)
    {
        if (artifact is { ObservedMissing: true })
            return new(ConfigurationArtifactStatus.Missing);
        if (artifact?.Bytes is not { } bytes)
            return new(ConfigurationArtifactStatus.Unavailable);
        if (bytes.Length > MaximumSourceBytes)
            return new(ConfigurationArtifactStatus.LimitExceeded);

        var paths = new HashSet<string>(SettingComparer);
        try
        {
            if (artifact.Format == ConfigurationArtifactFormat.XmlAppSettings)
                ReadXml(bytes, paths);
            else
            {
                if (bytes.Span.StartsWith(new byte[] { 0xef, 0xbb, 0xbf }))
                    bytes = bytes[3..];
                if (!Utf8.IsValid(bytes.Span))
                    return new(ConfigurationArtifactStatus.Malformed);
                if (artifact.Format == ConfigurationArtifactFormat.IniSettings)
                    ReadIni(bytes, paths);
                else
                {
                    bool allowComments = artifact.Format == ConfigurationArtifactFormat.JsoncSettings;
                    using var document = JsonDocument.Parse(bytes, new JsonDocumentOptions
                    {
                        MaxDepth = MaximumDepth,
                        CommentHandling = allowComments ? JsonCommentHandling.Skip : JsonCommentHandling.Disallow,
                        AllowTrailingCommas = allowComments
                    });
                    int declarations = 0;
                    ReadJson(document.RootElement, "", paths, ref declarations);
                }
            }
            return new(ConfigurationArtifactStatus.Observed, paths);
        }
        catch (InvalidArtifact error)
        {
            return new(error.Status);
        }
        catch (Exception error) when (error is JsonException or XmlException or InvalidOperationException)
        {
            return new(ConfigurationArtifactStatus.Malformed);
        }
    }

    private static void ReadJson(JsonElement element, string prefix, HashSet<string> paths, ref int declarations)
    {
        if (element.ValueKind != JsonValueKind.Object)
            throw new InvalidArtifact(ConfigurationArtifactStatus.Malformed);
        var names = new HashSet<string>(SettingComparer);
        foreach (var property in element.EnumerateObject())
        {
            if (++declarations > MaximumDeclarations)
                throw new InvalidArtifact(ConfigurationArtifactStatus.LimitExceeded);
            string key = property.Name;
            if (key.StartsWith('$'))
                throw new InvalidArtifact(ConfigurationArtifactStatus.ExternalReference);
            if (!ValidSegment(key))
                throw new InvalidArtifact(ConfigurationArtifactStatus.Malformed);
            if (!names.Add(key))
                throw new InvalidArtifact(ConfigurationArtifactStatus.Ambiguous);
            string path = prefix.Length == 0 ? key : prefix + ":" + key;
            if (path.Length > 128)
                throw new InvalidArtifact(ConfigurationArtifactStatus.LimitExceeded);
            if (property.Value.ValueKind == JsonValueKind.Object)
                ReadJson(property.Value, path, paths, ref declarations);
            else if (property.Value.ValueKind is JsonValueKind.String or JsonValueKind.Number or
                JsonValueKind.True or JsonValueKind.False or JsonValueKind.Null)
                paths.Add(path);
            else
                throw new InvalidArtifact(ConfigurationArtifactStatus.Malformed);
        }
    }

    // Intentional subset: one level of sections, single-line key=value declarations, no includes or expansion.
    private static void ReadIni(ReadOnlyMemory<byte> bytes, HashSet<string> paths)
    {
        using var reader = new StringReader(Encoding.UTF8.GetString(bytes.Span));
        var sections = new HashSet<string>(SettingComparer);
        string section = "";
        while (reader.ReadLine() is { } raw)
        {
            string line = raw.Trim();
            if (line.Length == 0 || line[0] is ';' or '#')
                continue;
            if (line[0] is '!' or '@')
                throw new InvalidArtifact(ConfigurationArtifactStatus.ExternalReference);
            if (line.Any(c => char.IsControl(c) && c != '\t') || line.EndsWith('\\'))
                throw new InvalidArtifact(ConfigurationArtifactStatus.Malformed);
            if (line[0] == '[')
            {
                if (line.Length < 3 || line[^1] != ']' || !ValidSegment(line[1..^1]))
                    throw new InvalidArtifact(ConfigurationArtifactStatus.Malformed);
                section = line[1..^1];
                if (sections.Count == MaximumDeclarations)
                    throw new InvalidArtifact(ConfigurationArtifactStatus.LimitExceeded);
                if (!sections.Add(section))
                    throw new InvalidArtifact(ConfigurationArtifactStatus.Ambiguous);
                continue;
            }

            int delimiter = line.IndexOf('=');
            if (delimiter <= 0)
                throw new InvalidArtifact(ConfigurationArtifactStatus.Malformed);
            string key = line[..delimiter].Trim();
            if (key.Equals("include", StringComparison.OrdinalIgnoreCase) ||
                key.Equals("includeIf", StringComparison.OrdinalIgnoreCase))
                throw new InvalidArtifact(ConfigurationArtifactStatus.ExternalReference);
            if (!ValidSegment(key))
                throw new InvalidArtifact(ConfigurationArtifactStatus.Malformed);
            string path = section.Length == 0 ? key : section + ":" + key;
            if (path.Length > 128 || paths.Count == MaximumDeclarations)
                throw new InvalidArtifact(ConfigurationArtifactStatus.LimitExceeded);
            if (!paths.Add(path))
                throw new InvalidArtifact(ConfigurationArtifactStatus.Ambiguous);
        }
    }

    private static void ReadXml(ReadOnlyMemory<byte> bytes, HashSet<string> paths)
    {
        using var stream = new MemoryStream(bytes.ToArray(), writable: false);
        var limits = new XmlReaderSettings
        {
            DtdProcessing = DtdProcessing.Prohibit,
            XmlResolver = null,
            MaxCharactersInDocument = MaximumSourceBytes
        };
        // Check the XML depth before materializing the small appSettings document.
        using (var scan = XmlReader.Create(stream, limits))
        {
            while (scan.Read())
                if (scan.Depth > MaximumDepth)
                    throw new InvalidArtifact(ConfigurationArtifactStatus.LimitExceeded);
        }
        stream.Position = 0;
        using var reader = XmlReader.Create(stream, limits);
        var document = XDocument.Load(reader);
        if (document.DescendantNodes().OfType<XProcessingInstruction>().Any() ||
            document.Descendants().Attributes().Any(attribute => attribute.Name.LocalName is "configSource" or "file"))
            throw new InvalidArtifact(ConfigurationArtifactStatus.ExternalReference);
        var settings = document.Root;
        if (settings is { Name.LocalName: "configuration", HasAttributes: false } &&
            settings.Name.Namespace == XNamespace.None && !HasText(settings))
        {
            var sections = settings.Elements().Take(2).ToArray();
            settings = sections.Length == 1 ? sections[0] : null;
        }
        if (settings is null || settings.Name != "appSettings" || settings.HasAttributes || HasText(settings))
            throw new InvalidArtifact(ConfigurationArtifactStatus.Malformed);
        foreach (var row in settings.Elements())
        {
            if (paths.Count == MaximumDeclarations)
                throw new InvalidArtifact(ConfigurationArtifactStatus.LimitExceeded);
            string? path = (string?)row.Attribute("key");
            if (row.Name != "add" || row.HasElements || HasText(row) || row.Attribute("value") is null ||
                row.Attributes().Count() != 2 || !ValidPath(path))
                throw new InvalidArtifact(ConfigurationArtifactStatus.Malformed);
            if (!paths.Add(path!))
                throw new InvalidArtifact(ConfigurationArtifactStatus.Ambiguous);
        }
    }

    private static bool HasText(XElement element) =>
        element.Nodes().OfType<XText>().Any(text => !string.IsNullOrWhiteSpace(text.Value));

    private static bool ValidPath(string? path) =>
        path is { Length: > 0 and <= 128 } && path.Split(':').All(ValidSegment);

    private static bool ValidSegment(string segment) => segment is { Length: > 0 and <= 64 } &&
        segment.All(character => char.IsAsciiLetterOrDigit(character) || character is '_' or '-' or '.');

    private sealed record ParsedSource(ConfigurationArtifactStatus Status, HashSet<string>? Paths = null);
    private sealed class InvalidArtifact(ConfigurationArtifactStatus status) : Exception
    {
        internal ConfigurationArtifactStatus Status { get; } = status;
    }
}
