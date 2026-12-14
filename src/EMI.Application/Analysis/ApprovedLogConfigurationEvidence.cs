using System.Text.Json;
using System.Xml;
using System.Xml.Linq;

namespace EMI.Application.Analysis;

public enum LogConfigurationFormat { Json, Xml }

public readonly record struct LogConfigurationEvidence(string Coverage, int SerilogFileSinks,
    int NLogFileTargets, int Log4NetFileAppenders, int ExactPathMatches, int RelativePathHints, int RollingDeclarations)
{
    public int SerilogExactMatches { get; init; }
    public int SerilogAuditFileSinks { get; init; }
    public int SerilogAuditExactMatches { get; init; }
    public int NLogExactMatches { get; init; }
    public int NLogAsyncFileTargets { get; init; }
    public int Log4NetExactMatches { get; init; }
    public int UnresolvedPathDeclarations { get; init; }
    public int UnmatchedLiteralDeclarations { get; init; }
    public int NLogArchiveExactMatches { get; init; }
    public int NLogArchiveRelativeHints { get; init; }
    public int NLogArchiveUnresolvedDeclarations { get; init; }
    public int NLogArchiveUnmatchedDeclarations { get; init; }
    public int DirectUnobservedDeclarations { get; init; }
    public int NLogArchiveDirectUnobservedDeclarations { get; init; }
}

/// <summary>Classifies inert, explicitly supplied file-sink declarations. Never resolves or opens a declared path.</summary>
public static class ApprovedLogConfigurationEvidence
{
    public const int MaximumBytes = 65536;
    private const int MaximumDeclarations = 128;

    public static LogConfigurationEvidence Analyze(LogConfigurationFormat format, ReadOnlyMemory<byte> bytes,
        string approvedPath, string approvedRelativePath) =>
        Analyze(format, bytes, path =>
            string.Equals(path, approvedPath.Replace('/', '\\'), StringComparison.Ordinal) ? PathMatch.Exact :
            string.Equals(path, approvedRelativePath.Replace('/', '\\'), StringComparison.Ordinal) ? PathMatch.Relative :
            PathMatch.OtherLiteral);

    // Names come only from the same directory's bounded, already observed metadata.
    // Relative names are hints; they never establish the framework's base directory.
    public static LogConfigurationEvidence AnalyzeDirectory(LogConfigurationFormat format, ReadOnlyMemory<byte> bytes,
        string approvedRoot, IReadOnlyList<string> observedNames)
    {
        string prefix = approvedRoot.TrimEnd('\\') + "\\";
        var names = observedNames.ToHashSet(StringComparer.Ordinal);
        return Analyze(format, bytes, path =>
        {
            if (path.StartsWith(prefix, StringComparison.Ordinal))
            {
                string leaf = path[prefix.Length..];
                if (leaf.Length == 0 || leaf is "." or ".." || leaf[^1] is ' ' or '.' ||
                    leaf.IndexOfAny(['\\', ':', '<', '>', '|', '"']) >= 0)
                    return PathMatch.OtherLiteral;
                return names.Contains(leaf) ? PathMatch.Exact : PathMatch.DirectUnobserved;
            }
            return names.Contains(path.StartsWith(".\\", StringComparison.Ordinal) ? path[2..] : path)
                ? PathMatch.Relative : PathMatch.OtherLiteral;
        });
    }

    private static LogConfigurationEvidence Analyze(LogConfigurationFormat format, ReadOnlyMemory<byte> bytes,
        Func<string, PathMatch> classifyLiteral)
    {
        if (bytes.Length > MaximumBytes) return Empty("LimitExceeded");
        int serilog = 0, nlog = 0, log4net = 0, exact = 0, relative = 0, rolling = 0;
        int serilogExact = 0, nlogExact = 0, log4netExact = 0, unresolved = 0, unmatched = 0;
        int serilogAudit = 0, serilogAuditExact = 0, nlogAsync = 0;
        int archiveExact = 0, archiveRelative = 0, archiveUnresolved = 0, archiveUnmatched = 0;
        int directUnobserved = 0, archiveDirectUnobserved = 0;
        try
        {
            switch (format)
            {
                case LogConfigurationFormat.Json:
                    if (bytes.Span.StartsWith(new byte[] { 0xef, 0xbb, 0xbf })) bytes = bytes[3..];
                    using (var doc = JsonDocument.Parse(bytes, new JsonDocumentOptions { MaxDepth = 32, CommentHandling = JsonCommentHandling.Skip, AllowTrailingCommas = true }))
                    {
                        if (doc.RootElement.ValueKind != JsonValueKind.Object || !Unique(doc.RootElement))
                            return Empty("InvalidEvidence");
                        bool hasSerilog = TryGetKey(doc.RootElement, "Serilog", out var section);
                        bool hasNlog = TryGetKey(doc.RootElement, "NLog", out var nlogSection);
                        if (!hasSerilog && !hasNlog) return Empty("NoRecognizedFramework");
                        if ((hasSerilog && section.ValueKind != JsonValueKind.Object) ||
                            (hasNlog && nlogSection.ValueKind != JsonValueKind.Object))
                            return Empty("InvalidEvidence");
                        if (hasSerilog)
                        {
                            foreach (var (group, audit) in new[] { ("WriteTo", false), ("AuditTo", true) })
                            {
                                if (!TryGetKey(section, group, out var sinks)) continue;
                                if (sinks.ValueKind is not (JsonValueKind.Array or JsonValueKind.Object))
                                    return Empty("InvalidEvidence");
                                IEnumerable<JsonElement> entries = sinks.ValueKind == JsonValueKind.Array
                                    ? sinks.EnumerateArray()
                                    : sinks.EnumerateObject().Select(property => property.Value);
                                foreach (var sink in entries)
                                {
                                    string? name = SerilogSinkName(sink);
                                    if (string.IsNullOrWhiteSpace(name)) return Empty("InvalidEvidence");
                                    if (name == "File")
                                    {
                                        if (!ReadSerilogFileSink(sink, audit)) return Empty("LimitExceeded");
                                    }
                                    else if (!audit && name == "Async")
                                    {
                                        // Only the documented literal configure array is inspected, one level deep.
                                        // https://github.com/serilog/serilog-sinks-async#xml-appsettings-and-json-configuration
                                        if (sink.ValueKind != JsonValueKind.Object ||
                                            !TryGetKey(sink, "Args", out var args) || args.ValueKind != JsonValueKind.Object ||
                                            !TryGetKey(args, "configure", out var configured) || configured.ValueKind != JsonValueKind.Array)
                                            return Empty("InvalidEvidence");
                                        foreach (var child in configured.EnumerateArray())
                                        {
                                            string? childName = SerilogSinkName(child);
                                            if (string.IsNullOrWhiteSpace(childName)) return Empty("InvalidEvidence");
                                            if (childName == "File" && !ReadSerilogFileSink(child, false))
                                                return Empty("LimitExceeded");
                                        }
                                    }
                                }
                            }
                        }
                        if (hasNlog)
                        {
                            if (TryGetKey(nlogSection, "include", out _) ||
                                TryGetKey(nlogSection, "includes", out _))
                                return Empty("ExternalDeclaration");
                            if (TryGetKey(nlogSection, "targets", out var targets))
                            {
                                if (targets.ValueKind != JsonValueKind.Object) return Empty("InvalidEvidence");
                                // NLog accepts an async attribute on the target group, separate from named targets.
                                // https://github.com/NLog/NLog.Extensions.Logging/blob/master/examples/NetCore2/ConsoleExampleJsonConfig/appsettings.json
                                bool asyncGroup = false;
                                if (TryGetKey(targets, "async", out var asyncSetting))
                                {
                                    if (asyncSetting.ValueKind is JsonValueKind.True or JsonValueKind.False)
                                        asyncGroup = asyncSetting.GetBoolean();
                                    else if (asyncSetting.ValueKind != JsonValueKind.String ||
                                        !bool.TryParse(asyncSetting.GetString(), out asyncGroup))
                                        return Empty("InvalidEvidence");
                                }
                                foreach (var target in targets.EnumerateObject())
                                {
                                    if (string.Equals(target.Name, "async", StringComparison.OrdinalIgnoreCase)) continue;
                                    var item = target.Value;
                                    if (item.ValueKind != JsonValueKind.Object)
                                        return Empty("InvalidEvidence");
                                    string? type = Text(item, "type");
                                    if (string.IsNullOrWhiteSpace(type)) return Empty("InvalidEvidence");
                                    bool asyncWrapper = type == "AsyncWrapper";
                                    if (asyncWrapper)
                                    {
                                        // Only the explicit, single inline child is accepted. Do not follow references.
                                        if (TryGetKey(item, "targets", out _) ||
                                            TryGetKey(item, "target-ref", out _) ||
                                            TryGetKey(item, "wrapped-target-ref", out _) ||
                                            !TryGetKey(item, "target", out var wrapped) ||
                                            wrapped.ValueKind != JsonValueKind.Object ||
                                            string.IsNullOrWhiteSpace(type = Text(wrapped, "type")))
                                            return Empty("InvalidEvidence");
                                        item = wrapped;
                                    }
                                    if (type != "File") continue;
                                    if (++nlog + serilog + serilogAudit > MaximumDeclarations) return Empty("LimitExceeded");
                                    if (asyncGroup || asyncWrapper) nlogAsync++;
                                    if (Match(Text(item, "fileName"))) nlogExact++;
                                    if (TryGetKey(item, "archiveFileName", out var archive))
                                        MatchArchive(archive.ValueKind == JsonValueKind.String ? archive.GetString() : null);
                                    if (IsRollingInterval(Text(item, "archiveEvery")) ||
                                        (TryGetKey(item, "archiveAboveSize", out var size) &&
                                         (size.ValueKind == JsonValueKind.Number && size.TryGetInt64(out long amount) && amount > 0 ||
                                          size.ValueKind == JsonValueKind.String && Positive(size.GetString()))))
                                        rolling++;
                                }
                            }
                        }
                    }
                    break;
                case LogConfigurationFormat.Xml:
                    var copy = bytes.ToArray();
                    try
                    {
                        using var stream = new MemoryStream(copy, writable: false);
                        var settings = new XmlReaderSettings
                        {
                            DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null,
                            MaxCharactersInDocument = MaximumBytes, CloseInput = false
                        };
                        using (var preflight = XmlReader.Create(stream, settings))
                        {
                            while (preflight.Read())
                                if (preflight.Depth > 32) return Empty("LimitExceeded");
                        }
                        stream.Position = 0;
                        using var reader = XmlReader.Create(stream, settings);
                        var root = XDocument.Load(reader).Root;
                        if (root is null) return Empty("InvalidEvidence");
                        XNamespace xsi = "http://www.w3.org/2001/XMLSchema-instance";
                        XElement[] sections = root.Name == "configuration" ? root.Elements().ToArray() : [root];
                        var known = sections.Where(section => section.Name == "log4net" ||
                            section.Name.LocalName == "nlog" &&
                            (section.Name.NamespaceName.Length == 0 || section.Name.NamespaceName == "http://www.nlog-project.org/schemas/NLog.xsd"))
                            .ToArray();
                        // Recognize only literal Serilog appSettings declarations, not merged application settings.
                        // https://github.com/serilog-archive/serilog-sinks-file#xml-appsettings-configuration
                        const string serilogFile = "serilog:write-to:File";
                        var appSettings = sections.Where(element => element.Name == "appSettings").ToArray();
                        var serilogSettings = appSettings.SelectMany(element => element.Elements("add"))
                            .Where(element => ((string?)element.Attribute("key"))?.StartsWith("serilog:", StringComparison.OrdinalIgnoreCase) == true)
                            .ToArray();
                        if (serilogSettings.Length > 0)
                        {
                            if (appSettings.Length != 1) return Empty("InvalidEvidence");
                            if (appSettings[0].Attribute("file") is not null || appSettings[0].Attribute("configSource") is not null)
                                return Empty("ExternalDeclaration");
                            var settingsByKey = new Dictionary<string, string?>(StringComparer.OrdinalIgnoreCase);
                            foreach (var setting in serilogSettings)
                                if (!settingsByKey.TryAdd(setting.Attribute("key")!.Value, (string?)setting.Attribute("value")))
                                    return Empty("InvalidEvidence");
                            if (appSettings[0].Elements().Any(element => element.Name == "clear" || element.Name == "remove"))
                                return Empty("InvalidEvidence");
                            if (settingsByKey.Keys.Any(key => key.Equals(serilogFile, StringComparison.OrdinalIgnoreCase) ||
                                 key.StartsWith(serilogFile + ".", StringComparison.OrdinalIgnoreCase)))
                            {
                                serilog++;
                                if (Match(settingsByKey.GetValueOrDefault(serilogFile + ".path"))) serilogExact++;
                                if (settingsByKey.GetValueOrDefault(serilogFile + ".rollingInterval") is "Year" or "Month" or "Day" or "Hour" or "Minute" ||
                                    bool.TryParse(settingsByKey.GetValueOrDefault(serilogFile + ".rollOnFileSizeLimit"), out bool roll) && roll)
                                    rolling++;
                            }
                        }
                        if (known.Length == 0 && serilogSettings.Length == 0) return Empty("NoRecognizedFramework");
                        if (known.GroupBy(s => s.Name.LocalName, StringComparer.OrdinalIgnoreCase).Any(g => g.Count() > 1))
                            return Empty("InvalidEvidence");
                        if (known.Any(s => s.DescendantsAndSelf().Any(item =>
                            item.Name.LocalName.Equals("include", StringComparison.OrdinalIgnoreCase) ||
                            item.Attributes().Any(attr => attr.Name.LocalName.Equals("configSource", StringComparison.OrdinalIgnoreCase)))))
                            return Empty("ExternalDeclaration");
                        foreach (var section in known)
                        {
                            if (section.Name.LocalName == "nlog")
                            {
                                foreach (var group in section.Elements(section.Name.Namespace + "targets"))
                                {
                                    var flags = group.Attributes().Where(attribute => !attribute.IsNamespaceDeclaration &&
                                        attribute.Name.Namespace == XNamespace.None &&
                                        attribute.Name.LocalName.Equals("async", StringComparison.OrdinalIgnoreCase)).Take(2).ToArray();
                                    bool asyncGroup = false;
                                    if (flags.Length > 1 || flags.Length == 1 && !bool.TryParse(flags[0].Value, out asyncGroup))
                                        return Empty("InvalidEvidence");

                                    foreach (var target in group.Elements(section.Name.Namespace + "target"))
                                    {
                                        if (!TryReadTargetType(target, xsi, out string? type))
                                            return Empty("InvalidEvidence");
                                        bool asyncWrapper = false;
                                        int wrapperDepth = 0;
                                        var fileTarget = target;
                                        while (type is "AsyncWrapper" or "BufferingWrapper")
                                        {
                                            // Accept a bounded inline chain only; do not resolve named targets.
                                            if (++wrapperDepth > 2) return Empty("LimitExceeded");
                                            asyncWrapper |= type == "AsyncWrapper";
                                            if (fileTarget.Elements().Any(child => IsNLogTargetReference(child.Name.LocalName)))
                                                return Empty("InvalidEvidence");
                                            var children = fileTarget.Elements(section.Name.Namespace + "target").Take(2).ToArray();
                                            if (children.Length != 1 || !TryReadTargetType(children[0], xsi, out type))
                                                return Empty("InvalidEvidence");
                                            fileTarget = children[0];
                                        }
                                        if (type != "File") continue;
                                        if (++nlog + log4net + serilog > MaximumDeclarations) return Empty("LimitExceeded");
                                        if (asyncGroup || asyncWrapper) nlogAsync++;
                                        if (Match((string?)fileTarget.Attribute("fileName"))) nlogExact++;
                                        if (fileTarget.Attribute("archiveFileName") is { } archive)
                                            MatchArchive(archive.Value);
                                        if (IsRollingInterval((string?)fileTarget.Attribute("archiveEvery")) ||
                                            Positive((string?)fileTarget.Attribute("archiveAboveSize")))
                                            rolling++;
                                    }
                                }
                            }
                            else if (section.Name == "log4net")
                            {
                                foreach (var appender in section.Elements("appender"))
                                {
                                    string? type = (string?)appender.Attribute("type");
                                    if (string.IsNullOrWhiteSpace(type)) return Empty("InvalidEvidence");
                                    type = LiteralLog4NetType(type);
                                    if (type is not ("log4net.Appender.FileAppender" or "log4net.Appender.RollingFileAppender")) continue;
                                    if (++log4net + nlog + serilog > MaximumDeclarations) return Empty("LimitExceeded");
                                    var files = appender.Elements().Where(child => child.Name == "file" ||
                                        child.Name == "param" && string.Equals((string?)child.Attribute("name"), "File", StringComparison.OrdinalIgnoreCase))
                                        .Take(2).ToArray();
                                    if (files.Length > 1) return Empty("InvalidEvidence");
                                    string? filePath = files is [{ HasElements: false } value] && value.Attribute("type") is null
                                        ? (string?)value.Attribute("value") : null;
                                    if (Match(filePath)) log4netExact++;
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
        return new("Evaluated", serilog, nlog, log4net, exact, relative, rolling)
        {
            SerilogExactMatches = serilogExact, NLogExactMatches = nlogExact,
            SerilogAuditFileSinks = serilogAudit, SerilogAuditExactMatches = serilogAuditExact,
            NLogAsyncFileTargets = nlogAsync, Log4NetExactMatches = log4netExact, UnresolvedPathDeclarations = unresolved,
            UnmatchedLiteralDeclarations = unmatched,
            NLogArchiveExactMatches = archiveExact, NLogArchiveRelativeHints = archiveRelative,
            NLogArchiveUnresolvedDeclarations = archiveUnresolved, NLogArchiveUnmatchedDeclarations = archiveUnmatched,
            DirectUnobservedDeclarations = directUnobserved,
            NLogArchiveDirectUnobservedDeclarations = archiveDirectUnobserved
        };

        bool ReadSerilogFileSink(JsonElement sink, bool audit)
        {
            if (audit) serilogAudit++; else serilog++;
            if (serilog + serilogAudit > MaximumDeclarations) return false;
            if (sink.ValueKind != JsonValueKind.Object ||
                !TryGetKey(sink, "Args", out var args) || args.ValueKind != JsonValueKind.Object)
            {
                unresolved++;
                return true;
            }

            if (Match(Text(args, "path")))
            {
                if (audit) serilogAuditExact++; else serilogExact++;
            }
            if (!audit && (Text(args, "rollingInterval") is "Year" or "Month" or "Day" or "Hour" or "Minute" ||
                TryGetKey(args, "rollOnFileSizeLimit", out var roll) && roll.ValueKind == JsonValueKind.True))
                rolling++;
            return true;
        }

        bool Match(string? path)
        {
            switch (Classify(path))
            {
                case PathMatch.Exact: exact++; return true;
                case PathMatch.Relative: relative++; break;
                case PathMatch.DirectUnobserved: directUnobserved++; unmatched++; break;
                case PathMatch.OtherLiteral: unmatched++; break;
                default: unresolved++; break;
            }
            return false;
        }

        void MatchArchive(string? path)
        {
            switch (Classify(path))
            {
                case PathMatch.Exact: archiveExact++; break;
                case PathMatch.Relative: archiveRelative++; break;
                case PathMatch.DirectUnobserved: archiveDirectUnobserved++; archiveUnmatched++; break;
                case PathMatch.OtherLiteral: archiveUnmatched++; break;
                default: archiveUnresolved++; break;
            }
        }

        PathMatch Classify(string? path)
        {
            if (string.IsNullOrWhiteSpace(path) || path.Length > 1024 ||
                path.Contains((char)36) || path.IndexOfAny(['%', '{', '}', '*', '?']) >= 0 ||
                path.Any(char.IsControl))
                return PathMatch.Unresolved;
            return classifyLiteral(path.Replace('/', '\\'));
        }
    }

    private static string? LiteralLog4NetType(string type)
    {
        // Match a plain name or the simple built-in assembly suffix. Never resolve a type or load an assembly.
        // https://logging.apache.org/log4net/manual/configuration.html
        int comma = type.IndexOf(',');
        if (comma < 0) return type.Trim();
        return type.AsSpan(comma + 1).Trim().Equals("log4net", StringComparison.OrdinalIgnoreCase)
            ? type[..comma].Trim() : null;
    }

    private static bool IsNLogTargetReference(string name) =>
        name.Equals("target-ref", StringComparison.OrdinalIgnoreCase) ||
        name.Equals("wrapper-target-ref", StringComparison.OrdinalIgnoreCase) ||
        name.Equals("compound-target-ref", StringComparison.OrdinalIgnoreCase);

    private static bool TryReadTargetType(XElement target, XNamespace xsi, out string? type)
    {
        string? typed = (string?)target.Attribute(xsi + "type");
        string? untyped = (string?)target.Attribute("type");
        type = typed ?? untyped;
        return !string.IsNullOrWhiteSpace(type) && (typed is null || untyped is null || typed == untyped);
    }

    private enum PathMatch { Unresolved, Exact, Relative, DirectUnobserved, OtherLiteral }

    private static bool Positive(string? value) =>
        long.TryParse(value, System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture,
            out long amount) && amount > 0;

    private static bool IsRollingInterval(string? value) => value is "Year" or "Month" or "Day" or "Hour" or "Minute" or "Sunday" or "Monday" or "Tuesday" or "Wednesday" or "Thursday" or "Friday" or "Saturday";

    private static LogConfigurationEvidence Empty(string coverage) => new(coverage, 0, 0, 0, 0, 0, 0);

    // Serilog settings accept both scalar names and objects with Name; neither proves runtime activation.
    // https://github.com/serilog/serilog-settings-configuration#writeto-enrich-auditto-destructure-sections
    private static string? SerilogSinkName(JsonElement sink) => sink.ValueKind switch
    {
        JsonValueKind.String => sink.GetString(),
        JsonValueKind.Object => Text(sink, "Name"),
        _ => null
    };

    private static string? Text(JsonElement obj, string name) =>
        TryGetKey(obj, name, out var item) && item.ValueKind == JsonValueKind.String ? item.GetString() : null;

    // Uniqueness is checked case-insensitively before lookup. Only configuration keys, not path or type values, are folded.
    private static bool TryGetKey(JsonElement obj, string name, out JsonElement value)
    {
        if (obj.TryGetProperty(name, out value)) return true;
        foreach (var item in obj.EnumerateObject())
        {
            if (!string.Equals(item.Name, name, StringComparison.OrdinalIgnoreCase)) continue;
            value = item.Value;
            return true;
        }
        value = default;
        return false;
    }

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
