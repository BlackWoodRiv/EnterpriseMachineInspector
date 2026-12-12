using System.Text.Json;
using System.Xml;
using System.Xml.Linq;

namespace EMI.Application.Analysis;

public enum LogConfigurationFormat { Json, Xml }

public readonly record struct LogConfigurationEvidence(string Coverage, int SerilogFileSinks,
    int NLogFileTargets, int Log4NetFileAppenders, int ExactPathMatches, int RelativePathHints, int RollingDeclarations);

/// <summary>Classifies inert, explicitly supplied file-sink declarations. Never resolves or opens a declared path.</summary>
public static class ApprovedLogConfigurationEvidence
{
    public const int MaximumBytes = 65536;
    private const int MaximumDeclarations = 128;

    public static LogConfigurationEvidence Analyze(LogConfigurationFormat format, ReadOnlyMemory<byte> bytes,
        string approvedPath, string approvedRelativePath)
    {
        if (bytes.Length > MaximumBytes) return Empty("LimitExceeded");
        int serilog = 0, nlog = 0, log4net = 0, exact = 0, relative = 0, rolling = 0;
        try
        {
            switch (format)
            {
                case LogConfigurationFormat.Json:
                    if (bytes.Span.StartsWith(new byte[] { 0xef, 0xbb, 0xbf })) bytes = bytes[3..];
                    using (var doc = JsonDocument.Parse(bytes, new JsonDocumentOptions { MaxDepth = 32 }))
                    {
                        if (doc.RootElement.ValueKind != JsonValueKind.Object || !Unique(doc.RootElement))
                            return Empty("InvalidEvidence");
                        if (doc.RootElement.TryGetProperty("Serilog", out var section) &&
                            section.ValueKind == JsonValueKind.Object && section.TryGetProperty("WriteTo", out var sinks) &&
                            sinks.ValueKind == JsonValueKind.Array)
                        {
                            foreach (var sink in sinks.EnumerateArray())
                            {
                                if (sink.ValueKind != JsonValueKind.Object || Text(sink, "Name") != "File") continue;
                                if (++serilog > MaximumDeclarations) return Empty("LimitExceeded");
                                if (!sink.TryGetProperty("Args", out var args) || args.ValueKind != JsonValueKind.Object) continue;
                                Match(Text(args, "path"));
                                if (Text(args, "rollingInterval") is "Year" or "Month" or "Day" or "Hour" or "Minute" ||
                                    args.TryGetProperty("rollOnFileSizeLimit", out var roll) && roll.ValueKind == JsonValueKind.True)
                                    rolling++;
                            }
                        }
                    }
                    break;
                case LogConfigurationFormat.Xml:
                    var copy = bytes.ToArray();
                    try
                    {
                        using var stream = new MemoryStream(copy, writable: false);
                        using var reader = XmlReader.Create(stream, new XmlReaderSettings
                        {
                            DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null, MaxCharactersInDocument = MaximumBytes
                        });
                        var root = XDocument.Load(reader).Root;
                        if (root is null) return Empty("InvalidEvidence");
                        XNamespace xsi = "http://www.w3.org/2001/XMLSchema-instance";
                        IEnumerable<XElement> sections = root.Name == "configuration" ? root.Elements() : new[] { root };
                        foreach (var section in sections)
                        {
                            if (section.Name.LocalName == "nlog" &&
                                (section.Name.NamespaceName.Length == 0 || section.Name.NamespaceName == "http://www.nlog-project.org/schemas/NLog.xsd"))
                            {
                                foreach (var target in section.Elements(section.Name.Namespace + "targets")
                                    .SelectMany(x => x.Elements(section.Name.Namespace + "target")))
                                {
                                    if ((string?)target.Attribute(xsi + "type") != "File" && (string?)target.Attribute("type") != "File") continue;
                                    if (++nlog + log4net > MaximumDeclarations) return Empty("LimitExceeded");
                                    Match((string?)target.Attribute("fileName"));
                                    if (target.Attribute("archiveEvery") is not null || target.Attribute("archiveAboveSize") is not null)
                                        rolling++;
                                }
                            }
                            else if (section.Name == "log4net")
                            {
                                foreach (var appender in section.Elements("appender"))
                                {
                                    string? type = (string?)appender.Attribute("type");
                                    if (type is not ("log4net.Appender.FileAppender" or "log4net.Appender.RollingFileAppender")) continue;
                                    if (++log4net + nlog > MaximumDeclarations) return Empty("LimitExceeded");
                                    var files = appender.Elements("file").Take(2).ToArray();
                                    if (files.Length == 1) Match((string?)files[0].Attribute("value"));
                                    if (type == "log4net.Appender.RollingFileAppender") rolling++;
                                }
                            }
                        }
                    }
                    finally { System.Security.Cryptography.CryptographicOperations.ZeroMemory(copy); }
                    break;
                default: return Empty("UnsupportedFormat");
            }
        }
        catch (JsonException) { return Empty("InvalidEvidence"); }
        catch (XmlException) { return Empty("InvalidEvidence"); }
        return new("Evaluated", serilog, nlog, log4net, exact, relative, rolling);

        void Match(string? path)
        {
            if (string.IsNullOrEmpty(path) || path.Length > 1024) return;
            // Literal comparison only: never substitute variables or infer a working directory.
            string normalized = path.Replace('/', '\\');
            if (string.Equals(normalized, approvedPath.Replace('/', '\\'), StringComparison.Ordinal)) exact++;
            else if (string.Equals(normalized, approvedRelativePath.Replace('/', '\\'), StringComparison.Ordinal)) relative++;
        }
    }

    private static LogConfigurationEvidence Empty(string coverage) => new(coverage, 0, 0, 0, 0, 0, 0);

    private static string? Text(JsonElement obj, string name) =>
        obj.TryGetProperty(name, out var item) && item.ValueKind == JsonValueKind.String ? item.GetString() : null;

    private static bool Unique(JsonElement item)
    {
        if (item.ValueKind == JsonValueKind.Object)
        {
            var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var property in item.EnumerateObject())
                if (!names.Add(property.Name) || !Unique(property.Value)) return false;
        }
        else if (item.ValueKind == JsonValueKind.Array)
            foreach (var child in item.EnumerateArray())
                if (!Unique(child)) return false;
        return true;
    }
}
