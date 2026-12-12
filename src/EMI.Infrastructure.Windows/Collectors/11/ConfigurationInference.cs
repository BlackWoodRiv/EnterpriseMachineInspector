using EMI.Domain;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Xml;

namespace EMI.Infrastructure.Windows.Collectors;

public enum InferenceInput { Json, Xml, Text }
public sealed record InferenceCriterion(string Id, InferenceInput Format, string Category, string Signal, string Description);
public sealed record InferenceFinding(string Id, string Category, string Outcome, string Description)
{
    public string Basis { get; init; } = string.Empty;
    public ConfigurationEvidenceLocation? Location { get; init; }
}
public sealed record InferenceResult(string Coverage, InferenceInput Format, int CriteriaAvailable, IReadOnlyList<InferenceFinding> Findings)
{
    [System.Text.Json.Serialization.JsonIgnore]
    public IReadOnlyDictionary<string, string>? ComparableSettings { get; init; }
}

/// <summary>Bounded format-aware categorization. Evaluates fixed signals and never emits extracted values.</summary>
public static class ConfigurationInference
{
    public const int MaximumBytes = 32 * 1024;
    private const int MaximumLines = 2048;

    private sealed record Rule(InferenceCriterion Criterion, string Condition);
    private static Rule J(int n, string category, string signal, string condition, string description) =>
        Make('J', n, InferenceInput.Json, category, signal, condition, description);
    private static Rule X(int n, string category, string signal, string condition, string description) =>
        Make('X', n, InferenceInput.Xml, category, signal, condition, description);
    private static Rule T(int n, string category, string signal, string pattern, string description) =>
        Make('T', n, InferenceInput.Text, category, signal, pattern, description);
    private static Rule Make(char id, int n, InferenceInput format, string category, string signal, string condition, string description) =>
        new(new(FormattableString.Invariant($"{id}{n:00}"), format, category, signal, description), condition);

    private static readonly Rule[] Rules =
    [
        J(1, "Diagnostics", "Logging/LogLevel/Default", "verbose", "Verbose default logging declared"),
        J(2, "Diagnostics", "Logging/LogLevel/Microsoft", "verbose", "Verbose Microsoft logging declared"),
        J(3, "Diagnostics", "Logging/LogLevel/Microsoft.AspNetCore", "verbose", "Verbose ASP.NET Core logging declared"),
        J(4, "Diagnostics", "Logging/LogLevel/System", "verbose", "Verbose system logging declared"),
        J(5, "Diagnostics", "Serilog/MinimumLevel/Default", "verbose", "Verbose Serilog logging declared"),
        J(6, "Diagnostics", "Logging/Console/FormatterName", "formatter", "Recognized console log format declared"),
        J(7, "Configuration", "Kestrel/AddServerHeader", "true", "Kestrel server header explicitly enabled"),
        J(8, "Configuration", "Kestrel/AllowSynchronousIO", "true", "Synchronous Kestrel I/O explicitly enabled"),
        J(9, "Configuration", "Kestrel/Limits/MaxRequestBodySize", "largeBody", "Request-body limit above 64 MiB declared"),
        J(10, "Configuration", "Kestrel/Limits/MaxRequestHeadersTotalSize", "largeHeaders", "Request-header limit above 64 KiB declared"),
        J(11, "Configuration", "Kestrel/Limits/MaxConcurrentConnections", "positive", "Positive concurrent connection limit declared"),
        J(12, "Configuration", "DetailedErrors", "true", "Detailed errors explicitly enabled"),
        J(13, "Configuration", "Swagger/Enabled", "true", "Swagger explicitly enabled"),
        J(14, "Configuration", "AllowedHosts", "wildcard", "Unrestricted host setting declared"),
        J(15, "Diagnostics", "HealthChecks/Enabled", "true", "Health checks explicitly enabled"),
        J(16, "Diagnostics", "Metrics/Enabled", "true", "Metrics explicitly enabled"),
        J(17, "Diagnostics", "OpenTelemetry/Enabled", "true", "OpenTelemetry explicitly enabled"),
        J(18, "Configuration", "FeatureManagement", "object", "Feature-management section declared"),
        J(19, "Data handling", "ConnectionStrings", "object", "Potentially sensitive connection section declared; no values inspected"),
        J(20, "Data handling", "Security/CredentialStorage", "mode", "Credential storage mode claimed by configuration, not verified"),

        J(21, "Comments", "DetailedErrors in comment", "diagnostic", "Comment mentions enabled detailed errors. No active setting inferred."),
        J(22, "Comments", "AllowedHosts in comment", "diagnostic", "Comment mentions wildcard hosts. No active setting inferred."),
        J(23, "Structure", "JSON parse failure", "diagnostic", "JSON parsing failed. Check syntax and nesting depth."),
        J(24, "Structure", "DetailedErrors before parse failure", "diagnostic", "An enabled detailed-errors token precedes a parse error. Effective setting unknown."),

        X(1, "Diagnostics", "system.web/compilation@debug", "true", "ASP.NET compilation debug enabled"),
        X(2, "Configuration", "system.web/compilation@targetFramework", "present", "ASP.NET target framework declaration present"),
        X(3, "Configuration", "system.web/customErrors@mode", "off", "Custom errors explicitly disabled"),
        X(4, "Configuration", "system.webServer/httpErrors@errorMode", "detailed", "Detailed IIS HTTP errors declared"),
        X(5, "Diagnostics", "system.webServer/httpLogging@dontLog", "true", "IIS HTTP logging explicitly disabled"),
        X(6, "Configuration", "system.webServer/directoryBrowse@enabled", "true", "Directory browsing explicitly enabled"),
        X(7, "Configuration", "system.webServer/security/access@sslFlags", "ssl", "TLS requirement explicitly declared"),
        X(8, "Configuration", "system.web/httpRuntime@maxRequestLength", "largeKb", "ASP.NET request limit above 64 MiB declared"),
        X(9, "Configuration", "system.webServer/security/requestFiltering/requestLimits@maxAllowedContentLength", "largeBody", "IIS request limit above 64 MiB declared"),
        X(10, "Configuration", "system.webServer/security/requestFiltering@allowDoubleEscaping", "true", "Double escaping explicitly allowed by configuration"),
        X(11, "Diagnostics", "system.webServer/aspNetCore@stdoutLogEnabled", "true", "ASP.NET Core stdout logging enabled"),
        X(12, "Configuration", "system.webServer/aspNetCore@hostingModel", "hosting", "Recognized ASP.NET Core hosting model declared"),
        X(13, "Diagnostics", "system.web/trace@enabled", "true", "ASP.NET trace explicitly enabled"),
        X(14, "Configuration", "system.webServer/security/authentication/anonymousAuthentication@enabled", "true", "Anonymous authentication explicitly enabled"),
        X(15, "Data handling", "connectionStrings", "element", "Potentially sensitive connection section declared; no values inspected"),

        X(16, "Comments", "compilation@debug", "comment", "Commented compilation debug flag"),
        X(17, "Comments", "trace@enabled", "comment", "Commented trace flag"),
        X(18, "Comments", "customErrors@mode", "comment", "Commented custom error suppression override"),

        T(1, "Format hints", "W3C fields header", @"^#Fields:[ \t]+\S", "W3C-style fields header"),
        T(2, "Format hints", "W3C software or version header", @"^#(Software|Version):[ \t]+\S", "W3C-style metadata header"),
        T(3, "Format hints", "Common HTTP log line shape", @"^\S+[ \t]+\S+[ \t]+\S+[ \t]+\[[^\]\r\n]{4,80}\][ \t]+""[^""\r\n]{1,512}""[ \t]+[1-5][0-9]{2}", "Common HTTP log structure"),
        T(4, "Diagnostics", "ISO-style timestamp line", @"^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}", "Timestamped line present"),
        T(5, "Diagnostics", "Severity label prefix", @"^\[?(trace|debug|info|information|warn|warning|error|fatal|critical)\]?(?:[ \t:]|$)", "Diagnostic severity marker"),
        T(6, "Diagnostics", "Stack frame shape", @"^[ \t]+at[ \t]+[A-Za-z_][\w.]{1,120}\(", "Stack-frame-like line"),
        T(7, "Diagnostics", ".NET exception type shape", @"^(System|Microsoft)\.[\w.]{1,100}Exception:", ".NET exception-like line"),
        T(8, "Format hints", "INI section shape", @"^\[[A-Za-z][A-Za-z0-9_. -]{0,80}\][ \t]*$", "INI-style section header"),
        T(9, "Format hints", "Key assignment shape", @"^[A-Za-z_][A-Za-z0-9_.-]{0,80}[ \t]*=", "Key/value assignment structure, values not retained"),
        T(10, "Format hints", "Technical CSV header", @"^(timestamp|date),(level|severity),(message|event)[ \t]*$", "Diagnostic CSV header"),
        T(11, "Format hints", "Technical TSV header", @"^(timestamp|date)\t(level|severity)\t(message|event)[ \t]*$", "Diagnostic TSV header"),
        T(12, "Diagnostics", "HTTP response line shape", @"^HTTP/(1\.0|1\.1|2|3)[ \t]+[1-5][0-9]{2}(?:[ \t]|$)", "HTTP status-line structure"),
        T(13, "Data handling", "Sensitive key-like assignment", @"^[ \t]*(password|passwd|secret|api[_-]?key|token|connection[_-]?string)[ \t]*[:=]", "Potentially sensitive key label; does not prove a plaintext value"),
        T(14, "Data handling", "Explicit credential_storage declaration", "mode", "Credential storage mode claimed by text, not verified"),
        T(15, "Data handling", "Recognized hash-envelope prefix", @"^[ \t]*\$(argon2id|argon2i|2a|2b|2y)\$[^\r\n]{12,512}$", "Hash-like envelope; neither hashing nor protection is verified"),
        T(16, "Comments", "Debug", "comment", "Comment mentions enabled debugging"),
        T(17, "Comments", "DetailedErrors", "comment", "Comment mentions detailed errors"),
        T(18, "Comments", "LogLevel", "comment", "Comment mentions verbose logging")
    ];

    public static IReadOnlyList<InferenceCriterion> Catalog { get; } =
        Array.AsReadOnly(Rules.Select(rule => rule.Criterion).Concat(ConfigurationValues.Specs.Select(spec => spec.Criterion)).ToArray());

    public static InferenceResult Check(InferenceInput format, ReadOnlyMemory<byte> bytes) =>
        CheckWithBound(format, bytes, MaximumBytes);

    // A project file may be mislabeled. Supplemental evidence never changes a failed parse to success.
    internal static InferenceResult CheckExplicitFile(InferenceInput format, ReadOnlyMemory<byte> bytes, bool projectFile = false)
    {
        int limit = projectFile ? ExplicitTextSelectionLimits.MaximumProjectFileBytes : ExplicitTextSelectionLimits.MaximumFileBytes;
        var primary = CheckWithBound(format, bytes, limit);
        if (primary.Coverage is not ("Evaluated" or "Malformed" or "UnsupportedShape")) return primary;
        if (format is InferenceInput.Xml or InferenceInput.Json && primary.Coverage == "Evaluated")
            return primary;

        var findings = primary.Findings.ToList();
        var ids = findings.Select(f => f.Id).ToHashSet(StringComparer.Ordinal);
        int available = primary.CriteriaAvailable;
        if (format is InferenceInput.Json or InferenceInput.Xml)
        {
            var text = CheckWithBound(InferenceInput.Text, bytes, limit);
            if (text.Coverage != "Evaluated") return primary;
            available += text.CriteriaAvailable;
            foreach (var item in text.Findings.Where(f => f.Id.StartsWith("VT", StringComparison.Ordinal) || f.Outcome == "Commented"))
                Include(item, "Text-only evidence in an unparsed document.");
        }
        else
        {
            string content = DecodeText(bytes.Span).TrimStart('\uFEFF');
            bool attempted = false;
            if (content.AsSpan().TrimStart().StartsWith("{", StringComparison.Ordinal))
            {
                var document = System.Text.Unicode.Utf8.IsValid(bytes.Span)
                    ? CheckWithBound(InferenceInput.Json, bytes, limit)
                    : CheckWithBound(InferenceInput.Json, Encoding.UTF8.GetBytes(content), limit);
                if (document.Coverage == "Evaluated")
                {
                    attempted = true;
                    foreach (var item in document.Findings) Include(item, "JSON document in a text file.");
                }
            }
            if (!attempted)
            {
                if (!TrySplitTextLines(content, out var lines))
                    return primary with { Coverage = "PartialCoverage" };
                CheckTextComments(lines, (_, _) => { });
                int candidates = 0;
                bool partial = false;
                for (int i = 0; i < lines.Length; i++)
                {
                    if (!lines[i].AsSpan().TrimStart().StartsWith("{", StringComparison.Ordinal)) continue;
                    if (++candidates > 32)
                    {
                        partial = true;
                        break;
                    }
                    int firstLine = i + 1;
                    if (!TryReadEmbeddedObject(lines, i, out int end, out var fragmentBytes))
                    {
                        partial = true;
                        continue;
                    }
                    InferenceResult fragment;
                    try { fragment = CheckWithBound(InferenceInput.Json, fragmentBytes, MaximumBytes); }
                    finally { System.Security.Cryptography.CryptographicOperations.ZeroMemory(fragmentBytes); }
                    if (!attempted) available += fragment.CriteriaAvailable;
                    attempted = true;
                    if (fragment.Coverage != "Evaluated")
                    {
                        partial = true;
                        foreach (var item in fragment.Findings.Where(f => f.Id is "J23" or "J24"))
                            Include(item, FormattableString.Invariant($"Incomplete embedded JSON at file line {firstLine}."), firstLine - 1);
                        i = end;
                        continue;
                    }
                    i = end;
                    foreach (var item in fragment.Findings)
                        Include(item, FormattableString.Invariant($"Embedded JSON at file line {firstLine}. Positions in the explanation are fragment-relative."), firstLine - 1);
                }
                if (partial)
                    return primary with { Coverage = "PartialCoverage", Findings = findings.AsReadOnly(), CriteriaAvailable = available };
            }
            else available += Catalog.Count(c => c.Format == InferenceInput.Json);
        }
        return primary with { Findings = findings.AsReadOnly(), CriteriaAvailable = available };

        void Include(InferenceFinding item, string origin, int lineOffset = 0)
        {
            if (!ids.Add(item.Id)) return;
            findings.Add(item with
            {
                Outcome = item.Outcome is "Commented" or "AmbiguousDeclaration" ? item.Outcome : "SupplementalEvidence",
                Description = "Unverified pattern: " + item.Description,
                Basis = origin + " " + item.Basis,
                Location = item.Location is { } position ? position with { Line = position.Line + lineOffset, Column = null, ColumnUnit = null } : null
            });
        }
    }

    // Only whole-line object fragments, within the standalone byte and 64-line budgets.
    // The full JSON reader still validates syntax before any supplementary evidence is retained.
    private static bool TryReadEmbeddedObject(string[] lines, int start, out int end, out byte[] bytes)
    {
        bytes = [];
        end = start;
        var candidate = new StringBuilder();
        int depth = 0;
        bool quoted = false, escaped = false;
        for (int i = start; i < lines.Length && i - start < 64; i++)
        {
            string line = lines[i];
            if (line.Length > MaximumBytes - candidate.Length - 1) return false;
            candidate.Append(line).Append('\n');
            for (int n = 0; n < line.Length; n++)
            {
                char c = line[n];
                if (quoted)
                {
                    if (escaped) escaped = false;
                    else if (c == '\\') escaped = true;
                    else if (c == '"') quoted = false;
                    continue;
                }
                if (c == '"') quoted = true;
                else if (c == '{') depth++;
                else if (c == '}')
                {
                    if (--depth < 0) return false;
                    if (depth != 0) continue;
                    if (!line.AsSpan(n + 1).Trim().IsEmpty) return false;
                    string document = candidate.ToString();
                    if (Encoding.UTF8.GetByteCount(document) > MaximumBytes) return false;
                    bytes = Encoding.UTF8.GetBytes(document);
                    end = i;
                    return true;
                }
            }
        }
        return false;
    }

    // INI dialects vary. Recognize only simple sections and single-line assignments;
    // never expose section names, keys, or values in structural evidence.
    internal static InferenceResult CheckIniExplicitFile(ReadOnlyMemory<byte> bytes, bool projectFile = false)
    {
        int limit = projectFile ? ExplicitTextSelectionLimits.MaximumProjectFileBytes : ExplicitTextSelectionLimits.MaximumFileBytes;
        var primary = CheckWithBound(InferenceInput.Text, bytes, limit);
        if (primary.Coverage != "Evaluated") return primary;
        var sections = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var keys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        string section = string.Empty;
        int firstSection = 0, firstAssignment = 0, repeatedSection = 0, repeatedKey = 0, unsupported = 0;
        if (!TrySplitTextLines(DecodeText(bytes.Span).TrimStart('\uFEFF'), out var lines))
            return primary with { Coverage = "PartialCoverage" };
        for (int i = 0; i < lines.Length; i++)
        {
            string line = lines[i].Trim();
            if (line.Length == 0 || line[0] is ';' or '#') continue;
            if (line[0] == '[')
            {
                int close = line.IndexOf(']');
                if (close <= 1 || line[(close + 1)..].TrimStart() is { Length: > 0 } tail &&
                    tail[0] is not (';' or '#'))
                {
                    if (unsupported == 0) unsupported = i + 1;
                    continue;
                }
                string name = line[1..close].Trim();
                if (name.Length is 0 or > 1024 || name.Contains('[') || name.Any(char.IsControl))
                {
                    if (unsupported == 0) unsupported = i + 1;
                    continue;
                }
                section = name;
                if (firstSection == 0) firstSection = i + 1;
                if (!sections.Add(section) && repeatedSection == 0) repeatedSection = i + 1;
                continue;
            }
            int separator = line.IndexOf('=');
            // Colon-delimited INI is dialect-dependent. Record its shape, but
            // do not assert active settings or dialect conformance.
            if (separator < 0)
            {
                int colon = line.IndexOf(':');
                if (colon > 0 && colon + 1 < line.Length && char.IsWhiteSpace(line[colon + 1]))
                {
                    separator = colon;
                    if (unsupported == 0) unsupported = i + 1;
                }
            }
            string key = separator > 0 ? line[..separator].TrimEnd() : string.Empty;
            if (key.Length is 0 or > 1024 || key.Any(c => char.IsControl(c) || c is '[' or ']' or ':' or '#' or ';'))
            {
                if (unsupported == 0) unsupported = i + 1;
                continue;
            }
            if (firstAssignment == 0) firstAssignment = i + 1;
            if (!keys.Add(section + "\0" + key) && repeatedKey == 0) repeatedKey = i + 1;
        }
        var findings = primary.Findings.Where(f => f.Id is not ("T08" or "T09")).ToList();
        if (unsupported != 0 || repeatedSection != 0 || repeatedKey != 0)
        {
            for (int i = 0; i < findings.Count; i++)
                if (findings[i].Outcome is not ("Commented" or "AmbiguousDeclaration"))
                    findings[i] = findings[i] with { Outcome = "SupplementalEvidence" };
        }
        AddStructure("T08", firstSection, repeatedSection, "INI section header recognized.",
            "Repeated INI section; effective structure is uncertain.");
        AddStructure("T09", firstAssignment, repeatedKey, "INI assignment recognized within its section.",
            "Repeated INI assignment within one section; effective setting is uncertain.");
        return primary with
        {
            Coverage = unsupported != 0 || repeatedSection != 0 || repeatedKey != 0 ? "PartialCoverage" : primary.Coverage,
            Findings = findings.AsReadOnly()
        };

        void AddStructure(string id, int first, int duplicate, string description, string ambiguous)
        {
            if (first == 0 && (unsupported == 0 || id != "T09")) return;
            var criterion = Catalog.Single(c => c.Id == id);
            int position = duplicate != 0 ? duplicate : first != 0 ? first : unsupported;
            string basis = FormattableString.Invariant($"INI structure at line {position}.");
            if (unsupported != 0)
                basis += FormattableString.Invariant($" Unsupported syntax at line {unsupported}; dialect not resolved.");
            findings.Add(new(id, criterion.Category, duplicate != 0 ? "AmbiguousDeclaration" :
                unsupported != 0 ? "SupplementalEvidence" : "InferredFromStructure",
                duplicate != 0 ? ambiguous : first == 0 ? "Unsupported INI declaration syntax." : description) { Basis = basis, Location = new(position) });
        }
    }

    // Conservative structural subset only; no external references, tags, or evaluation.
    internal static InferenceResult CheckStructuredTextFile(ReadOnlyMemory<byte> bytes, bool yaml, bool projectFile = false)
    {
        int limit = projectFile ? ExplicitTextSelectionLimits.MaximumProjectFileBytes : ExplicitTextSelectionLimits.MaximumFileBytes;
        var primary = CheckWithBound(InferenceInput.Text, bytes, limit, hashCommentsOnly: true, hashRequiresBoundary: yaml);
        if (primary.Coverage != "Evaluated") return primary;
        if (!TrySplitTextLines(DecodeText(bytes.Span).TrimStart('\uFEFF'), out var lines))
            return primary with { Coverage = "PartialCoverage" };
        var tomlRoot = new ConfigurationTomlKeys.Node();
        var tomlTable = tomlRoot;
        var keys = new HashSet<string>(StringComparer.Ordinal);
        var yamlKinds = new Dictionary<int, bool>();
        var anchors = new HashSet<string>(StringComparer.Ordinal);
        var mappingAnchors = new HashSet<string>(StringComparer.Ordinal);
        var levels = new Stack<(int Indent, int Scope)>();
        levels.Push((0, 0));
        int nextScope = 0, first = 0, duplicate = 0, unsupported = 0;
        bool canNest = false, hasTomlMultiline = false, hasYamlBlockScalar = false, hasYamlMerge = false;
        for (int i = 0; i < lines.Length; i++)
        {
            string raw = lines[i];
            string line = raw.Trim();
            if (line.Length == 0 || line.StartsWith('#')) continue;
            if (!yaml && line.StartsWith('['))
            {
                bool arrayTable = line.StartsWith("[[", StringComparison.Ordinal);
                int position = arrayTable ? 2 : 1;
                if (!ConfigurationTomlKeys.Read(line, ref position, ']', out var header) ||
                    arrayTable && (position == line.Length || line[position++] != ']') ||
                    !CommentOrEmpty(line[position..]))
                { unsupported = i + 1; break; }
                if (!tomlRoot.Header(header, out tomlTable, arrayTable)) { duplicate = i + 1; break; }
                continue;
            }
            int positionAfterKey;
            bool sequence = false, compactMapping = false;
            int compactIndent = 0;
            string key = string.Empty;
            string[] tomlKey = [];
            if (yaml)
            {
                sequence = line == "-" || line.StartsWith("- ", StringComparison.Ordinal);
                int keyStart = 0;
                if (sequence)
                {
                    keyStart = 1;
                    while (keyStart < line.Length && line[keyStart] == ' ') keyStart++;
                }
                int separator = line.IndexOf(':', keyStart);
                if (sequence && separator > keyStart &&
                    BareKey(line[keyStart..separator].TrimEnd()) &&
                    (separator + 1 == line.Length || char.IsWhiteSpace(line[separator + 1])))
                {
                    compactMapping = true;
                    compactIndent = keyStart;
                }
                if (!sequence || compactMapping)
                {
                    if (separator <= keyStart || !YamlKey(line[keyStart..separator].TrimEnd()) ||
                        separator + 1 < line.Length && !char.IsWhiteSpace(line[separator + 1]))
                    { unsupported = i + 1; break; }
                    key = line[keyStart..separator].TrimEnd();
                    positionAfterKey = separator + 1;
                }
                else positionAfterKey = 1;
            }
            else
            {
                positionAfterKey = 0;
                if (!ConfigurationTomlKeys.Read(line, ref positionAfterKey, '=', out tomlKey))
                { unsupported = i + 1; break; }
            }
            string value = line[positionAfterKey..].TrimStart();
            bool nested = yaml && CommentOrEmpty(value);
            if (yaml && value.StartsWith('&'))
            {
                if (!ReadYamlReference(value, '&', out string anchor, out value) || !anchors.Add(anchor))
                { unsupported = i + 1; break; }
                nested = CommentOrEmpty(value);
                if (value.StartsWith('{')) mappingAnchors.Add(anchor);
            }
            if (yaml && key == "<<")
            {
                if (!YamlMerge(value, mappingAnchors))
                { unsupported = i + 1; break; }
                hasYamlMerge = true;
            }
            if (!yaml && (value.Contains("\"\"\"", StringComparison.Ordinal) ||
                value.Contains("'''", StringComparison.Ordinal))) hasTomlMultiline = true;
            int declarationLine = i + 1;
            if (yaml && value.Length != 0 && (value[0] is '|' or '>'))
            {
                hasYamlBlockScalar = true;
                int comment = value.IndexOf('#');
                if (comment >= 0 && (comment == 0 || !char.IsWhiteSpace(value[comment - 1])))
                { unsupported = declarationLine; break; }
                string indicator = (comment >= 0 ? value[..comment] : value).TrimEnd();
                // YAML permits one indentation digit (1–9) and one chomp marker,
                // in either order. These describe structure only, not decoded values.
                int explicitIndent = 0;
                bool hasChomp = false, validIndicator = true;
                for (int marker = 1; marker < indicator.Length; marker++)
                {
                    char c = indicator[marker];
                    if (c is >= '1' and <= '9' && explicitIndent == 0)
                        explicitIndent = c - '0';
                    else if ((c is '+' or '-') && !hasChomp)
                        hasChomp = true;
                    else
                    { validIndicator = false; break; }
                }
                if (!validIndicator)
                { unsupported = declarationLine; break; }
                int parentIndent = raw.Length - raw.TrimStart(' ').Length + (compactMapping ? compactIndent : 0);
                int contentIndent = explicitIndent == 0 ? -1 : parentIndent + explicitIndent;
                int leadingBlankIndent = 0;
                int end = i;
                int characters = 0;
                for (int j = i + 1; j < lines.Length; j++)
                {
                    string body = lines[j];
                    bool blank = body.AsSpan().Trim().IsEmpty;
                    int indent = body.Length - body.TrimStart(' ').Length;
                    if (!blank && indent <= parentIndent) break;
                    if (body.Length > MaximumBytes - characters || j - i > 64)
                    { unsupported = declarationLine; break; }
                    if (blank)
                    {
                        if (contentIndent < 0) leadingBlankIndent = Math.Max(leadingBlankIndent, indent);
                        characters += body.Length;
                        end = j;
                        continue;
                    }
                    if (contentIndent < 0)
                    {
                        contentIndent = indent;
                        if (leadingBlankIndent > contentIndent)
                        { unsupported = j + 1; break; }
                    }
                    if (indent < contentIndent) { unsupported = j + 1; break; }
                    characters += body.Length;
                    end = j;
                }
                if (unsupported != 0) break;
                i = end;
                nested = false;
            }
            else if (!yaml && IsTomlMultiline(value))
            {
                hasTomlMultiline = true;
                if (!TryReadTomlMultiline(lines, i, value, out int end))
                { unsupported = declarationLine; break; }
                i = end;
            }
            else if (!nested && !(yaml ? YamlValue(value, anchors) : ConfigurationTomlScalar.IsSupported(value)))
            {
                if (yaml || !(value.StartsWith('[') || value.StartsWith('{')))
                { unsupported = declarationLine; break; }
                // Failed multiline candidates can still contain string bodies.
                // Never promote their line-oriented matches to comment evidence.
                bool parsed = TryReadTomlArray(lines, i, value, out int end);
                for (int consumed = i + 1; consumed <= end; consumed++)
                    if (lines[consumed].Contains("\"\"\"", StringComparison.Ordinal) ||
                        lines[consumed].Contains("'''", StringComparison.Ordinal)) hasTomlMultiline = true;
                if (!parsed) { unsupported = declarationLine; break; }
                i = end;
            }
            string scope = string.Empty;
            if (yaml)
            {
                int indent = raw.Length - raw.TrimStart(' ').Length;
                if (indent < raw.Length && raw[indent] == '\t') { unsupported = i + 1; break; }
                if (indent > levels.Peek().Indent)
                {
                    if (!canNest) { unsupported = i + 1; break; }
                    levels.Push((indent, ++nextScope));
                }
                else
                {
                    while (levels.Count > 1 && levels.Peek().Indent > indent) levels.Pop();
                    if (levels.Peek().Indent != indent) { unsupported = i + 1; break; }
                }
                int currentScope = levels.Peek().Scope;
                if (yamlKinds.TryGetValue(currentScope, out bool priorSequence) && priorSequence != sequence)
                { unsupported = declarationLine; break; }
                yamlKinds[currentScope] = sequence;
                if (compactMapping)
                {
                    // A new sequence item owns a fresh mapping scope.
                    int mappingScope = ++nextScope;
                    levels.Push((indent + compactIndent, mappingScope));
                    yamlKinds[mappingScope] = false;
                }
                canNest = nested;
                scope = levels.Peek().Scope.ToString(System.Globalization.CultureInfo.InvariantCulture);
            }
            if (first == 0) first = declarationLine;
            if (yaml ? (!sequence || compactMapping) && !keys.Add(scope + "\0" + key) : !tomlTable.Assignment(tomlKey))
            { duplicate = declarationLine; break; }
        }

        // Generic text matches are supplemental: nested or dialect-specific semantics are not established.
        // Line-oriented heuristics cannot distinguish multiline string contents from
        // declarations or comments. Withhold them rather than report misleading evidence.
        var findings = primary.Findings.Where(f => !hasTomlMultiline && !hasYamlBlockScalar && unsupported == 0 && f.Id is not ("T08" or "T09"))
            .Select(f => f.Outcome == "Commented" ? f : f with { Outcome = "SupplementalEvidence" }).ToList();
        string format = yaml ? "YAML" : "TOML";
        if (first != 0 || duplicate != 0 || unsupported != 0)
        {
            int line = duplicate != 0 ? duplicate : unsupported != 0 ? unsupported : first;
            findings.Add(new("T09", "Format hints",
                duplicate != 0 ? "AmbiguousDeclaration" : unsupported != 0 || hasYamlMerge ? "SupplementalEvidence" : "InferredFromStructure",
                duplicate != 0 ? "Repeated declaration in one structural scope." :
                unsupported != 0 ? "Syntax outside the supported structural subset." : hasYamlMerge ? "Merge declaration recognized; effective values unresolved." : "Scoped key assignment recognized.")
                { Basis = FormattableString.Invariant($"{format} structure at line {line}. Effective settings not verified."), Location = new(line) });
        }
        return primary with
        {
            Coverage = duplicate != 0 || unsupported != 0 || hasYamlMerge ? "PartialCoverage" : primary.Coverage,
            Findings = findings.AsReadOnly()
        };

        static bool IsTomlMultiline(string value) =>
            value.Length >= 3 && (value[0] is '"' or '\'') &&
            value[1] == value[0] && value[2] == value[0];

        // Validate only the bounded string shape, without decoding or returning its contents.
        static bool TryReadTomlMultiline(string[] source, int start, string value, out int end)
        {
            end = start;
            char quote = value[0];
            int total = 0;
            for (int line = start; line < source.Length && line - start < 64; line++)
            {
                string current = line == start ? value : source[line];
                if (current.Length > MaximumBytes - total) return false;
                total += current.Length;
                int p = line == start ? 3 : 0;
                while (p < current.Length)
                {
                    char c = current[p++];
                    if (c == quote)
                    {
                        int run = 1;
                        while (p < current.Length && current[p] == quote) { p++; run++; }
                        if (run < 3) continue;
                        if (run > 5 || !CommentOrEmpty(current[p..])) return false;
                        end = line;
                        return true;
                    }
                    if (c < ' ' && c != '\t' || c == '\u007f') return false;
                    if (quote == '\'' || c != '\\') continue;
                    // A basic-string continuation may end in horizontal whitespace.
                    if (p == current.Length || current.AsSpan(p).Trim(" \t".AsSpan()).IsEmpty)
                        break;
                    c = current[p++];
                    if (c is 'b' or 't' or 'n' or 'f' or 'r' or '"' or '\\') continue;
                    int digits = c == 'u' ? 4 : c == 'U' ? 8 : 0;
                    if (digits == 0 || digits > current.Length - p ||
                        !uint.TryParse(current.AsSpan(p, digits), System.Globalization.NumberStyles.AllowHexSpecifier,
                            System.Globalization.CultureInfo.InvariantCulture, out uint code) ||
                        code > 0x10ffff || code is >= 0xd800 and <= 0xdfff) return false;
                    p += digits;
                }
                if (total == MaximumBytes) return false;
                total++; // Account for the physical newline.
            }
            return false;
        }

        static bool TryReadTomlArray(string[] source, int start, string value, out int end)
        {
            end = start;
            if (value.Length > MaximumBytes) return false;
            var candidate = new StringBuilder(value);
            // Bound both the accumulated input and repeated validation work.
            for (int line = start + 1; line < source.Length && line - start < 64; line++)
            {
                end = line; // Preserve attempted range even if syntax remains incomplete.
                if (source[line].Length > MaximumBytes - candidate.Length - 1) return false;
                candidate.Append('\n').Append(source[line]);
                if (!ConfigurationTomlScalar.IsSupported(candidate.ToString())) continue;
                end = line;
                return true;
            }
            return false;
        }

        static bool ReadYamlReference(string value, char marker, out string name, out string rest)
        {
            name = rest = string.Empty;
            if (value.Length < 2 || value[0] != marker) return false;
            int p = 1;
            while (p < value.Length && (char.IsAsciiLetterOrDigit(value[p]) || value[p] is '_' or '-')) p++;
            if (p == 1 || p > 129 || p < value.Length && !char.IsWhiteSpace(value[p])) return false;
            name = value[1..p];
            rest = value[p..].TrimStart();
            return true;
        }

        static bool YamlValue(string value, HashSet<string> anchors)
        {
            if (value.StartsWith('*'))
                return ReadYamlReference(value, '*', out string name, out string rest) &&
                    anchors.Contains(name) && CommentOrEmpty(rest);
            if (!value.StartsWith('[') && !value.StartsWith('{')) return SimpleScalar(value, true);
            if (value.Length > MaximumBytes) return false;
            int p = 0, items = 0;
            return Collection(0) && CommentOrEmpty(value[p..]);

            // Recognize a bounded single-line subset only. No expansion or value export.
            bool Collection(int depth)
            {
                if (depth >= 16 || p >= value.Length) return false;
                bool mapping = value[p++] == '{';
                char close = mapping ? '}' : ']';
                var names = mapping ? new HashSet<string>(StringComparer.Ordinal) : null;
                Space();
                if (p < value.Length && value[p] == close) { p++; return true; }
                while (p < value.Length && ++items <= 256)
                {
                    if (mapping)
                    {
                        int keyStart = p;
                        while (p < value.Length && (char.IsAsciiLetterOrDigit(value[p]) || value[p] is '_' or '-')) p++;
                        if (p == keyStart || p - keyStart > 128 || !names!.Add(value[keyStart..p])) return false;
                        Space();
                        if (p >= value.Length || value[p++] != ':') return false;
                        if (p >= value.Length || !char.IsWhiteSpace(value[p])) return false;
                        Space();
                    }
                    if (p >= value.Length) return false;
                    if (value[p] is '[' or '{')
                    {
                        if (!Collection(depth + 1)) return false;
                    }
                    else
                    {
                        int start = p;
                        char quote = '\0';
                        while (p < value.Length)
                        {
                            char c = value[p];
                            if (quote != '\0')
                            {
                                if (c == quote) quote = '\0';
                                p++;
                                continue;
                            }
                            if (c is '"' or '\'') { quote = c; p++; continue; }
                            if (c is ',' or ']' or '}') break;
                            if (c is '[' or '{') return false;
                            p++;
                        }
                        if (quote != '\0') return false;
                        string atom = value[start..p].Trim();
                        if (atom.Length == 0) return false;
                        if (atom.StartsWith('*'))
                        {
                            if (!ReadYamlReference(atom, '*', out string name, out string rest) ||
                                !anchors.Contains(name) || rest.Length != 0) return false;
                        }
                        else if (!SimpleScalar(atom, true)) return false;
                    }
                    Space();
                    if (p >= value.Length) return false;
                    if (value[p] == close) { p++; return true; }
                    if (value[p++] != ',') return false;
                    Space();
                    if (p < value.Length && value[p] == close) { p++; return true; }
                }
                return false;
            }

            void Space()
            {
                while (p < value.Length && value[p] is ' ' or '\t') p++;
            }
        }

        static bool YamlKey(string key) => key == "<<" || BareKey(key);

        // Recognize merge declarations targeting already validated flow mappings.
        // Never expand aliases, calculate precedence, or infer merged values.
        static bool YamlMerge(string value, HashSet<string> mappingAnchors)
        {
            if (value.StartsWith('*'))
                return ReadYamlReference(value, '*', out string name, out string rest) &&
                    mappingAnchors.Contains(name) && CommentOrEmpty(rest);
            if (!value.StartsWith('[') || value.Length > MaximumBytes) return false;
            int end = value.IndexOf(']');
            if (end < 0 || !CommentOrEmpty(value[(end + 1)..])) return false;
            var parts = value[1..end].Split(',');
            if (parts.Length is 0 or > 256) return false;
            for (int i = 0; i < parts.Length; i++)
            {
                string part = parts[i].Trim();
                if (part.Length == 0 && i == parts.Length - 1 && i > 0) continue;
                if (!ReadYamlReference(part, '*', out string name, out string rest) ||
                    rest.Length != 0 || !mappingAnchors.Contains(name)) return false;
            }
            return true;
        }

        static bool BareKey(string key) => key.Length is > 0 and <= 128 &&
            key.All(c => char.IsAsciiLetterOrDigit(c) || c is '_' or '-');
        static bool CommentOrEmpty(string value) => value.TrimStart() is { } trimmed &&
            (trimmed.Length == 0 || trimmed.StartsWith('#'));
        static bool SimpleScalar(string value, bool yaml)
        {
            if (value.Length == 0 || value.StartsWith('#')) return false;
            if (value[0] is '"' or '\'')
            {
                if (value.Length < 2 || value[1] == value[0] && value.Length > 2 && value[2] == value[0]) return false;
                int close = value.IndexOf(value[0], 1);
                return close >= 1 && !value[1..close].Contains('\\') && CommentOrEmpty(value[(close + 1)..]);
            }
            int comment = value.IndexOf('#');
            if (comment >= 0)
            {
                if (comment == 0 || yaml && !char.IsWhiteSpace(value[comment - 1])) return false;
                value = value[..comment].TrimEnd();
            }
            if (value.Length == 0 || value.Any(c => char.IsControl(c) || c is '[' or ']' or '{' or '}' or '|' or '>' or '&' or '*' or '!' or '"' or '\'' or '\\' or ':' or '=')) return false;
            // TOML bare values are restricted here to simple numeric and boolean shapes.
            return yaml || value is "true" or "false" || value.Any(char.IsAsciiDigit) &&
                value.All(c => char.IsAsciiDigit(c) || c is '+' or '-' or '.' or '_');
        }
    }

    // Java-style Properties logical lines: separators, escapes and continuations.
    // Retain normalized structure only; never export the source keys or values.
    internal static InferenceResult CheckPropertiesFile(ReadOnlyMemory<byte> bytes, bool projectFile = false)
    {
        int limit = projectFile ? ExplicitTextSelectionLimits.MaximumProjectFileBytes : ExplicitTextSelectionLimits.MaximumFileBytes;
        var primary = CheckWithBound(InferenceInput.Text, bytes, limit);
        if (primary.Coverage != "Evaluated") return primary;
        if (!TrySplitTextLines(DecodeText(bytes.Span).TrimStart('\uFEFF'), out var lines))
            return primary with { Coverage = "PartialCoverage" };
        var comments = new string[lines.Length];
        Array.Fill(comments, string.Empty);
        var keys = new HashSet<string>(StringComparer.Ordinal);
        int first = 0, duplicate = 0, unsupported = 0;
        var logical = new StringBuilder();
        for (int i = 0; i < lines.Length; i++)
        {
            int start = i + 1;
            string line = lines[i].TrimStart(' ', '\t', '\f');
            if (line.Length == 0) continue;
            if (line[0] is '#' or '!')
            {
                comments[i] = "#" + line[1..];
                continue;
            }
            logical.Clear();
            while (true)
            {
                int slashes = 0;
                for (int j = line.Length - 1; j >= 0 && line[j] == '\\'; j--) slashes++;
                bool continued = (slashes & 1) != 0;
                logical.Append(line.AsSpan(0, line.Length - (continued ? 1 : 0)));
                if (!continued) break;
                if (++i >= lines.Length)
                {
                    if (unsupported == 0) unsupported = start;
                    break;
                }
                line = lines[i].TrimStart(' ', '\t', '\f');
            }
            string text = logical.ToString();
            int split = 0;
            while (split < text.Length)
            {
                char c = text[split];
                if (c == '\\' && split + 1 < text.Length) { split += 2; continue; }
                if (c is '=' or ':' or ' ' or '\t' or '\f') break;
                split++;
            }
            int valueStart = split;
            while (valueStart < text.Length && text[valueStart] is ' ' or '\t' or '\f') valueStart++;
            if (valueStart < text.Length && text[valueStart] is '=' or ':') valueStart++;
            while (valueStart < text.Length && text[valueStart] is ' ' or '\t' or '\f') valueStart++;
            if (!TryPropertyEscapes(text.AsSpan(0, split), decode: true, out string key) ||
                !TryPropertyEscapes(text.AsSpan(valueStart), decode: false, out _))
            {
                if (unsupported == 0) unsupported = start;
                continue;
            }
            if (first == 0) first = start;
            if (!keys.Add(key) && duplicate == 0) duplicate = start;
        }
        var findings = primary.Findings.Where(f => f.Id is not ("T08" or "T09") && f.Outcome != "Commented")
            .Select(f => f with { Outcome = "SupplementalEvidence" }).ToList();
        var commentIds = new HashSet<string>(StringComparer.Ordinal);
        CheckTextComments(comments, (id, line) =>
        {
            if (!commentIds.Add(id)) return;
            var criterion = Catalog.Single(c => c.Id == id);
            findings.Add(new(id, criterion.Category, "Commented", criterion.Description)
            { Basis = FormattableString.Invariant($"Properties comment at line {line}."), Location = new(line) });
        });
        if (first != 0 || unsupported != 0)
        {
            int line = duplicate != 0 ? duplicate : unsupported != 0 ? unsupported : first;
            findings.Add(new("T09", "Format hints",
                duplicate != 0 ? "AmbiguousDeclaration" : unsupported != 0 ? "SupplementalEvidence" : "InferredFromStructure",
                duplicate != 0 ? "Repeated Properties key; effective setting is uncertain." :
                unsupported != 0 ? "Incomplete or invalid Properties escape sequence." : "Properties logical assignment recognized.")
            { Basis = FormattableString.Invariant($"Properties structure at line {line}."), Location = new(line) });
        }
        return primary with
        {
            Coverage = duplicate != 0 || unsupported != 0 ? "PartialCoverage" : primary.Coverage,
            Findings = findings.AsReadOnly()
        };
    }

    private static bool TryPropertyEscapes(ReadOnlySpan<char> text, bool decode, out string key)
    {
        key = string.Empty;
        StringBuilder? result = decode ? new StringBuilder(text.Length) : null;
        for (int i = 0; i < text.Length; i++)
        {
            char c = text[i];
            if (c == '\\')
            {
                if (++i >= text.Length) return false;
                c = text[i];
                if (c == 'u')
                {
                    if (i + 4 >= text.Length ||
                        !ushort.TryParse(text.Slice(i + 1, 4), System.Globalization.NumberStyles.AllowHexSpecifier,
                            System.Globalization.CultureInfo.InvariantCulture, out ushort code)) return false;
                    c = (char)code;
                    i += 4;
                }
                else c = c switch { 't' => '\t', 'n' => '\n', 'r' => '\r', 'f' => '\f', _ => c };
            }
            result?.Append(c);
        }
        if (result is not null) key = result.ToString();
        return true;
    }

    // Structural review only. No shell evaluation, image fetch, frontend invocation,
    // variable interpolation, build context access or instruction argument export.
    internal static InferenceResult CheckDockerfile(ReadOnlyMemory<byte> bytes, bool projectFile = false)
    {
        int limit = projectFile ? ExplicitTextSelectionLimits.MaximumProjectFileBytes : ExplicitTextSelectionLimits.MaximumFileBytes;
        InferenceResult Result(string status, int assignmentLine = 0) =>
            new(status, InferenceInput.Text, 1, assignmentLine == 0 ? [] :
                [new InferenceFinding("T09", "Format hints",
                    status == "Evaluated" ? "InferredFromStructure" : "SupplementalEvidence",
                    "Dockerfile assignment instruction structure; no arguments retained.")
                {
                    Basis = "Recognized assignment instruction; build-time behavior was not evaluated.",
                    Location = new(assignmentLine)
                }]);
        if (bytes.Length > limit) return Result("LimitExceeded");
        if (bytes.IsEmpty) return Result("Empty");
        string text;
        try { text = DecodeText(bytes.Span).TrimStart('\uFEFF'); }
        catch (DecoderFallbackException) { return Result("InvalidEncoding"); }
        if (!TrySplitTextLines(text, out string[] lines)) return Result("LimitExceeded");

        char escape = '\\';
        bool header = true, stage = false, partial = false, continuing = false;
        int assignment = 0, instructionLine = 0;
        var directives = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var stageNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var logical = new StringBuilder();
        for (int i = 0; i < lines.Length; i++)
        {
            string trimmed = lines[i].Trim();
            if (trimmed.Length == 0)
            {
                if (!continuing) header = false;
                continue;
            }
            if (trimmed.StartsWith('#'))
            {
                if (header)
                {
                    string body = trimmed[1..].Trim();
                    int equals = body.IndexOf('=');
                    string directive = equals < 0 ? "" : body[..equals].Trim().ToLowerInvariant();
                    if (directive is "escape" or "syntax" or "check")
                    {
                        if (!directives.Add(directive)) return Result("Malformed");
                        string value = body[(equals + 1)..].Trim();
                        if (directive == "escape")
                        {
                            if (value is not ("\\" or "\u0060")) return Result("Malformed");
                            escape = value[0];
                        }
                        // A custom frontend can redefine the grammar. Never invoke it.
                        else if (directive == "syntax" && value != "docker/dockerfile:1")
                            return Result("PartialCoverage");
                    }
                    else header = false;
                }
                continue;
            }
            header = false;
            if (!continuing) instructionLine = i + 1;
            string line = lines[i].TrimEnd();
            int suffix = 0;
            for (int j = line.Length - 1; j >= 0 && line[j] == escape; j--) suffix++;
            continuing = (suffix & 1) != 0;
            int length = line.Length - (continuing ? 1 : 0);
            if (length > MaximumBytes - logical.Length) return Result("PartialCoverage", assignment);
            logical.Append(line.AsSpan(0, length));
            if (continuing) continue;
            string instruction = logical.ToString().Trim();
            logical.Clear();
            int split = instruction.IndexOfAny([' ', '\t']);
            if (split <= 0) return Result("Malformed");
            string verb = instruction[..split].ToUpperInvariant();
            string args = instruction[(split + 1)..].Trim();
            if (args.Length == 0) return Result("Malformed");
            // Do not mistake a here-document body for Dockerfile instructions.
            if (args.Contains("<<", StringComparison.Ordinal)) return Result("PartialCoverage", assignment);
            if (verb == "FROM")
            {
                var parts = args.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
                int start = parts[0].StartsWith("--platform=", StringComparison.Ordinal) ? 1 : 0;
                if (parts.Length - start != 1 &&
                    (parts.Length - start != 3 || !parts[start + 1].Equals("AS", StringComparison.OrdinalIgnoreCase)))
                    return Result("PartialCoverage", assignment);
                if (parts.Length <= start || parts[start].StartsWith("--", StringComparison.Ordinal) ||
                    start == 1 && parts[0].Length == "--platform=".Length)
                    return Result("Malformed");
                if (parts.Length - start == 3)
                {
                    string alias = parts[start + 2];
                    if (alias.Length is 0 or > 128 || !char.IsAsciiLetter(alias[0]) ||
                        !alias.All(c => char.IsAsciiLetterOrDigit(c) || c is '_' or '-' or '.'))
                        return Result("PartialCoverage", assignment);
                    if (!stageNames.Add(alias)) return Result("PartialCoverage", assignment);
                }
                stage = true;
                continue;
            }
            if (!stage && verb != "ARG") return Result("Malformed");
            if (verb is not ("ARG" or "ENV" or "LABEL" or "RUN" or "CMD" or "ENTRYPOINT" or "COPY" or
                "ADD" or "SHELL" or "VOLUME" or "WORKDIR" or "USER" or "EXPOSE" or "STOPSIGNAL" or
                "HEALTHCHECK" or "ONBUILD" or "MAINTAINER"))
                return Result("PartialCoverage", assignment);
            if (verb == "ONBUILD") { partial = true; continue; }

            if (verb is "ARG" or "ENV" or "LABEL")
            {
                int separator = args.IndexOfAny(['=', ' ', '\t']);
                string key = separator < 0 ? args : args[..separator];
                if (key.Length == 0 || !key.All(c => char.IsAsciiLetterOrDigit(c) || c is '_' or '.' or '-'))
                { partial = true; continue; }
                bool hasAssignment = separator >= 0 &&
                    (args[separator] == '=' || verb == "ENV" && args[(separator + 1)..].Trim().Length > 0);
                if (verb != "ARG" && !hasAssignment) { partial = true; continue; }
                if (verb == "ARG" && separator >= 0 && args[separator] != '=') { partial = true; continue; }
                if (hasAssignment && assignment == 0) assignment = instructionLine;
                continue;
            }

            if (verb is "RUN" or "CMD" or "ENTRYPOINT" or "COPY" or "ADD" or "SHELL" or "VOLUME")
            {
                if (args.StartsWith("--", StringComparison.Ordinal))
                { partial = true; continue; } // Flag grammar depends on the frontend.
                if (args.StartsWith('['))
                {
                    try
                    {
                        using var document = JsonDocument.Parse(args, new JsonDocumentOptions { MaxDepth = 16 });
                        if (document.RootElement.ValueKind != JsonValueKind.Array ||
                            document.RootElement.EnumerateArray().Any(item => item.ValueKind != JsonValueKind.String))
                            return Result("Malformed");
                        int count = document.RootElement.GetArrayLength();
                        if (verb is "COPY" or "ADD" && count < 2 ||
                            verb is "RUN" or "SHELL" or "VOLUME" && count == 0)
                            return Result("Malformed", assignment);
                    }
                    catch (JsonException) { return Result("Malformed"); }
                }
                else if (verb == "SHELL") return Result("Malformed");
            }
        }
        if (continuing || !stage) return Result("Malformed");
        return Result(partial ? "PartialCoverage" : "Evaluated", assignment);
    }

    internal static InferenceResult CheckConfFile(ReadOnlyMemory<byte> bytes, bool projectFile = false)
    {
        int limit = projectFile ? ExplicitTextSelectionLimits.MaximumProjectFileBytes : ExplicitTextSelectionLimits.MaximumFileBytes;
        InferenceResult Result(string status, IReadOnlyList<InferenceFinding>? findings = null) =>
            new(status, InferenceInput.Text, 2, findings ?? []);
        if (bytes.Length > limit) return Result("LimitExceeded");
        if (bytes.IsEmpty) return Result("Empty");
        string text;
        try { text = DecodeText(bytes.Span).TrimStart('\uFEFF'); }
        catch (DecoderFallbackException) { return Result("InvalidEncoding"); }
        if (!TrySplitTextLines(text, out string[] lines)) return Result("LimitExceeded");
        var primary = CheckWithBound(InferenceInput.Text, bytes, limit);
        if (primary.Coverage != "Evaluated") return primary;
        var structure = ConfigurationConf.Review(lines);
        bool partial = structure.Duplicate != 0 || structure.Uncertain != 0;
        // Existing generic checks remain available as unverified, dialect-independent evidence.
        var findings = primary.Findings.Where(f => f.Id is not ("T08" or "T09"))
            .Select(f => f.Outcome == "Commented" ? f : f with { Outcome = "SupplementalEvidence" }).ToList();
        if (structure.Section != 0)
            findings.Add(new("T08", "Format hints", "SupplementalEvidence",
                "Configuration section or block shape recognized; dialect not established.")
                { Basis = "Static structural evidence only.", Location = new(structure.Section) });
        int first = structure.Assignment != 0 ? structure.Assignment : structure.Directive;
        if (first != 0 || partial)
            findings.Add(new("T09", "Format hints",
                structure.Duplicate != 0 ? "AmbiguousDeclaration" : "SupplementalEvidence",
                structure.Duplicate != 0 ? "Repeated configuration declaration; effective setting uncertain." :
                structure.Uncertain != 0 ? "Unsupported or unresolved configuration structure." :
                "Configuration assignment or directive recognized; dialect not established.")
                {
                    Basis = "No source arguments, external references or effective values retained.",
                    Location = new(structure.Duplicate != 0 ? structure.Duplicate :
                        structure.Uncertain != 0 ? structure.Uncertain : first)
                });
        // Preserve the distinction between recognizing structure and evaluating
        // an application-specific grammar or profile.
        return primary with
        {
            Coverage = partial || structure.Directive != 0 || structure.Section != 0 || structure.Assignment != 0
                ? "PartialCoverage" : "Evaluated",
            Findings = findings.AsReadOnly()
        };
    }

    internal static InferenceResult CheckJson5File(ReadOnlyMemory<byte> bytes, bool projectFile = false)
    {
        int limit = projectFile ? ExplicitTextSelectionLimits.MaximumProjectFileBytes : ExplicitTextSelectionLimits.MaximumFileBytes;
        string status = ConfigurationJson5.Normalize(bytes.Span, limit, out byte[] normalized);
        if (status != "Evaluated")
            return new(status, InferenceInput.Json, Catalog.Count(c => c.Format == InferenceInput.Json), []);
        try
        {
            var result = CheckWithBound(InferenceInput.Json, normalized, limit);
            // Normalization preserves logical source lines, but not byte columns.
            // Retain fixed evidence only; never export the normalized document.
            return result with
            {
                ComparableSettings = null,
                Findings = result.Findings.Select(f => f with
                {
                    Location = f.Location is { } location ? new ConfigurationEvidenceLocation(location.Line) : null,
                    Basis = f.Outcome == "Commented"
                        ? "JSON5 comment evidence only; no active setting inferred."
                        : "JSON5 normalized declaration; effective runtime settings not established."
                }).ToArray()
            };
        }
        finally { System.Security.Cryptography.CryptographicOperations.ZeroMemory(normalized); }
    }

    private static InferenceResult CheckWithBound(InferenceInput format, ReadOnlyMemory<byte> bytes, int maximumBytes,
        bool hashCommentsOnly = false, bool hashRequiresBoundary = true)
    {
        if (!Enum.IsDefined(format)) throw new ArgumentOutOfRangeException(nameof(format));
        var rules = Rules.Where(rule => rule.Criterion.Format == format).ToArray();
        int available = Catalog.Count(item => item.Format == format && !item.Id.StartsWith("VP", StringComparison.Ordinal));
        IReadOnlyDictionary<string, string>? comparableSettings = null;
        var review = new ConfigurationValues.Review();
        InferenceResult Result(string coverage, IReadOnlyList<InferenceFinding>? items = null) =>
            new(coverage, format, available, items ?? []);
        if (bytes.Length > maximumBytes) return Result("LimitExceeded");
        if (bytes.IsEmpty) return Result("Empty");
        if (bytes.Span.StartsWith(new byte[] { 0xEF, 0xBB, 0xBF })) bytes = bytes[3..];
        var findings = new List<InferenceFinding>();
        try
        {
            switch (format)
            {
                case InferenceInput.Json:
                    if (!System.Text.Unicode.Utf8.IsValid(bytes.Span)) return Result("InvalidEncoding");
                    using (var document = JsonDocument.Parse(bytes, new JsonDocumentOptions
                    { MaxDepth = 16, AllowTrailingCommas = true, CommentHandling = JsonCommentHandling.Skip }))
                    {
                        if (document.RootElement.ValueKind != JsonValueKind.Object) return Result("UnsupportedShape");
                        comparableSettings = ReadComparableSettings(document.RootElement);
                        foreach (var rule in rules)
                        {
                            if (rule.Condition == "diagnostic") continue;
                            var outcome = JsonRule(document.RootElement, rule);
                            if (outcome == "StringBoolean")
                                Add(rule, "SignalObserved", "String-form boolean. Runtime conversion was not verified.");
                            else Add(rule, outcome);
                        }
                    }
                    review.ReadJson(bytes.Span);
                    JsonDiagnostics(bytes.Span, null, Add, findings);
                    break;
                case InferenceInput.Xml:
                    if (!MemoryMarshal.TryGetArray(bytes, out var segment) || segment.Array is null)
                        return Result("UnsupportedInput");
                    using (var input = new MemoryStream(segment.Array, segment.Offset, segment.Count, writable: false))
                    using (var xml = XmlReader.Create(input, new XmlReaderSettings
                    { DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null, MaxCharactersInDocument = maximumBytes }))
                    {
                        if (xml.MoveToContent() != XmlNodeType.Element) return Result("UnsupportedShape");
                        if (xml.LocalName == "Project" && xml.NamespaceURI is "" or "http://schemas.microsoft.com/developer/msbuild/2003")
                        {
                            available = ConfigurationValues.Specs.Count(item => item.Id[1] == 'P');
                            if (!review.ReadProject(xml)) return Result("LimitExceeded");
                            break;
                        }
                        if (xml.Name != "configuration" || xml.NamespaceURI.Length != 0)
                            return Result("UnsupportedShape");
                        if (xml.GetAttribute("configSource") is not null) return Result("ExternalDeclaration");
                        var names = new string[17];
                        var external = new bool[17];
                        var matches = new Dictionary<Rule, (int Count, string? Outcome, int Line, int Column)>();
                        var xmlSettings = new Dictionary<string, string>(StringComparer.Ordinal);
                        bool hasTransform = HasXmlTransform(xml);
                        while (xml.Read())
                        {
                            if (xml.Depth >= names.Length) return Result("LimitExceeded");
                            if (xml.NodeType == XmlNodeType.Comment && xml.Depth > 0)
                            {
                                var position = (IXmlLineInfo)xml;
                                foreach (var id in XmlCommentRules(xml.Value, maximumBytes))
                                    RecordComment(id, position.LineNumber);
                            }
                            if (xml.NodeType != XmlNodeType.Element || xml.Depth == 0) continue;
                            hasTransform |= HasXmlTransform(xml);
                            names[xml.Depth] = xml.NamespaceURI.Length == 0 ? xml.Name : string.Empty;
                            external[xml.Depth] = external[xml.Depth - 1] || xml.GetAttribute("configSource") is not null;
                            string path = string.Join('/', names, 1, xml.Depth);
                            if (!external[xml.Depth]) review.ReadXml(xml, path);
                            foreach (var rule in rules)
                            {
                                if (rule.Condition == "comment") continue;
                                int at = rule.Criterion.Signal.IndexOf('@');
                                string target = at < 0 ? rule.Criterion.Signal : rule.Criterion.Signal[..at];
                                if (!path.Equals(target, StringComparison.Ordinal)) continue;
                                var count = matches.GetValueOrDefault(rule).Count;
                                string? outcome = external[xml.Depth] ? "ExternalDeclaration" :
                                    at < 0 ? "SignalObserved" : Evaluate(xml.GetAttribute(rule.Criterion.Signal[(at + 1)..]), rule.Condition);
                                if (at >= 0)
                                {
                                    string key = rule.Criterion.Signal;
                                    xmlSettings.Remove(key);
                                    if (count == 0 && !external[xml.Depth] &&
                                        NormalizeXmlComparison(rule.Condition, xml.GetAttribute(key[(at + 1)..])) is { } literal)
                                        xmlSettings[key] = literal;
                                }
                                var location = (IXmlLineInfo)xml;
                                matches[rule] = (count + 1, outcome, location.LineNumber, location.LinePosition);
                            }
                        }
                        // A transform is an operation on a configuration, not a standalone effective file.
                        if (!hasTransform) comparableSettings = xmlSettings;
                        foreach (var rule in rules)
                            if (matches.TryGetValue(rule, out var match))
                                Add(rule, match.Count == 1 ? match.Outcome : "AmbiguousDeclaration",
                                    match.Count == 1 ? FormattableString.Invariant($"Element at line {match.Line}, column {match.Column}.") : null,
                                    match.Count == 1 && match.Line > 0 ? new(match.Line, match.Column, "XmlReaderCharacter") : null);
                    }
                    break;
                case InferenceInput.Text:
                    string text = DecodeText(bytes.Span);
                    if (!TrySplitTextLines(text, out string[] lines)) return Result("LimitExceeded");
                    CheckTextComments(lines, RecordComment, hashCommentsOnly, hashRequiresBoundary);
                    review.ReadText(lines);
                    foreach (var rule in rules)
                    {
                        if (rule.Condition == "comment") continue;
                        if (rule.Condition == "mode")
                        {
                            var declarations = lines.Select(line => line.Split('=', 2))
                                .Where(pair => pair.Length == 2 && pair[0].Trim().Equals("credential_storage", StringComparison.OrdinalIgnoreCase))
                                .Select(pair => Evaluate(pair[1], "mode"))
                                .OfType<string>().Distinct().Take(2).ToArray();
                            Add(rule, declarations.Length switch { 0 => null, 1 => declarations[0], _ => "AmbiguousDeclaration" });
                        }
                        else
                        {
                            int index = Array.FindIndex(lines, line => Regex.IsMatch(line.TrimEnd('\r'), rule.Condition,
                                RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(50)));
                            if (index >= 0)
                                Add(rule, rule.Criterion.Id == "T15" ? "HashLikeNotVerified" :
                                    rule.Criterion.Id == "T13" ? "PotentiallySensitiveLabel" : "InferredFromStructure",
                                    location: rule.Criterion.Category == "Data handling" ? null : new(index + 1));
                        }
                    }
                    break;
            }
        }
        catch (JsonException error)
        {
            findings.Clear();
            JsonDiagnostics(bytes.Span, error, Add);
            return Result("Malformed", findings.AsReadOnly());
        }
        catch (InvalidOperationException) when (format == InferenceInput.Json)
        {
            // Escaped lone UTF-16 surrogates can pass structural parsing but fail string decoding.
            return Result("InvalidEncoding");
        }
        catch (XmlException) { return Result("Malformed"); }
        catch (DecoderFallbackException) { return Result("InvalidEncoding"); }
        catch (RegexMatchTimeoutException) { return Result("LimitExceeded"); }
        review.AppendTo(findings);
        return Result("Evaluated", findings.AsReadOnly()) with { ComparableSettings = comparableSettings };

        void RecordComment(string id, int line)
        {
            if (findings.Any(f => f.Id == id)) return;
            Add(Rules.Single(r => r.Criterion.Id == id), "Commented", FormattableString.Invariant($"Line {line}."), line > 0 ? new(line) : null);
        }

        void Add(Rule rule, string? outcome, string? detail = null, ConfigurationEvidenceLocation? location = null)
        {
            if (outcome is null) return;
            var description = outcome switch
            {
                "AmbiguousDeclaration" => "Conflicting or repeated settings. Effective value unknown.",
                "ExternalDeclaration" => "Configuration supplied externally. Effective value unknown.",
                _ => rule.Criterion.Description
            };
            var basis = Explain(rule, outcome);
            findings.Add(new(rule.Criterion.Id, rule.Criterion.Category, outcome, description)
            { Basis = detail is null ? basis : basis + " " + detail, Location = rule.Criterion.Category == "Data handling" ? null : location });
        }
    }

    // Compare only allowlisted scalar declarations. Skip missing, inherited and ambiguous values.
    private static bool HasXmlTransform(XmlReader reader)
    {
        const string transformNamespace = "http://schemas.microsoft.com/XML-Document-Transform";
        bool transform = reader.NamespaceURI == transformNamespace;
        if (reader.MoveToFirstAttribute())
        {
            do
            {
                transform |= reader.NamespaceURI == transformNamespace ||
                    reader.NamespaceURI == "http://www.w3.org/2000/xmlns/" && reader.Value == transformNamespace;
            } while (reader.MoveToNextAttribute());
            reader.MoveToElement();
        }
        return transform;
    }

    private static string? NormalizeXmlComparison(string condition, string? raw)
    {
        if (raw is null) return null;
        if (condition == "true" && bool.TryParse(raw.Trim(), out bool value))
            return value ? "true" : "false";
        string normalized = raw.Trim().ToUpperInvariant();
        return condition switch
        {
            "off" when normalized is "ON" or "OFF" or "REMOTEONLY" => normalized,
            "detailed" when normalized is "DETAILED" or "CUSTOM" or "DETAILEDLOCALONLY" => normalized,
            "hosting" when normalized is "INPROCESS" or "OUTOFPROCESS" => normalized,
            _ => null
        };
    }

    private static Dictionary<string, string> ReadComparableSettings(JsonElement root)
    {
        var result = new Dictionary<string, string>(StringComparer.Ordinal);
        string[] numeric = ["Kestrel/Limits/MaxRequestBodySize", "Kestrel/Limits/MaxRequestHeadersTotalSize",
            "Kestrel/Limits/MaxConcurrentConnections"];
        string[] logLevels = ["Logging/LogLevel/Default", "Logging/LogLevel/Microsoft",
            "Logging/LogLevel/Microsoft.AspNetCore", "Logging/LogLevel/System"];
        foreach (var path in Rules.Where(r => r.Criterion.Format == InferenceInput.Json && r.Condition == "true")
            .Select(r => r.Criterion.Signal).Concat(ConfigurationValues.Specs.Where(s =>
                s.Format == InferenceInput.Json && s.Condition == "bool").Select(s => s.Key)).Concat(numeric).Concat(logLevels))
        {
            JsonElement current = root;
            foreach (var segment in path.Split('/'))
            {
                if (current.ValueKind != JsonValueKind.Object) { current = default; break; }
                JsonElement next = default;
                foreach (var property in current.EnumerateObject())
                {
                    if (!property.Name.Equals(segment, StringComparison.OrdinalIgnoreCase)) continue;
                    if (next.ValueKind != JsonValueKind.Undefined) { next = default; break; }
                    next = property.Value;
                }
                current = next;
            }
            if (numeric.Contains(path))
            {
                if (current.ValueKind == JsonValueKind.Number && current.TryGetInt64(out long number) && number > 0)
                    result[path] = number.ToString(System.Globalization.CultureInfo.InvariantCulture);
            }
            else if (logLevels.Contains(path))
            {
                if (current.ValueKind == JsonValueKind.String)
                {
                    var level = current.GetString()?.Trim().ToUpperInvariant();
                    if (level is "TRACE" or "DEBUG" or "INFORMATION" or "WARNING" or "ERROR" or "CRITICAL" or "NONE")
                        result[path] = level;
                }
            }
            else if (current.ValueKind is JsonValueKind.True or JsonValueKind.False)
                result[path] = current.GetBoolean() ? "true" : "false";
            else if (current.ValueKind == JsonValueKind.String && bool.TryParse(current.GetString(), out var value))
                result[path] = value ? "true" : "false";
        }
        return result;
    }

    private static IEnumerable<string> XmlCommentRules(string text, int limit)
    {
        if (!text.AsSpan().TrimStart().StartsWith("<", StringComparison.Ordinal)) return [];
        var ids = new HashSet<string>();
        try
        {
            using var fragment = XmlReader.Create(new StringReader(text), new XmlReaderSettings
            {
                ConformanceLevel = ConformanceLevel.Fragment, DtdProcessing = DtdProcessing.Prohibit,
                XmlResolver = null, MaxCharactersInDocument = limit
            });
            while (fragment.Read())
            {
                if (fragment.Depth > 16) return [];
                if (fragment.NodeType != XmlNodeType.Element || fragment.NamespaceURI.Length != 0) continue;
                if (fragment.Name == "compilation" && Evaluate(fragment.GetAttribute("debug"), "true") is not null)
                    ids.Add("X16");
                if (fragment.Name == "trace" && Evaluate(fragment.GetAttribute("enabled"), "true") is not null)
                    ids.Add("X17");
                if (fragment.Name == "customErrors" && Evaluate(fragment.GetAttribute("mode"), "off") is not null)
                    ids.Add("X18");
            }
        }
        catch (XmlException) { return []; }
        return ids;
    }

    private static string DecodeText(ReadOnlySpan<byte> bytes)
    {
        if (bytes.StartsWith(new byte[] { 0xff, 0xfe, 0, 0 }) || bytes.StartsWith(new byte[] { 0, 0, 0xfe, 0xff }))
            return new UTF32Encoding(bytes[0] == 0, false, true).GetString(bytes[4..]);
        if (bytes.StartsWith(new byte[] { 0xff, 0xfe }) || bytes.StartsWith(new byte[] { 0xfe, 0xff }))
            return new UnicodeEncoding(bytes[0] == 0xfe, false, true).GetString(bytes[2..]);
        return new UTF8Encoding(false, true).GetString(bytes);
    }

    // Count the same newline sequences as ReplaceLineEndings before allocating a line array.
    // CRLF is one separator; the final empty line still counts toward the limit.
    private static bool TrySplitTextLines(string text, out string[] lines)
    {
        lines = [];
        int count = 1;
        for (int i = 0; i < text.Length; i++)
        {
            char c = text[i];
            if (c is not ('\r' or '\n' or '\f' or '\u0085' or '\u2028' or '\u2029')) continue;
            if (++count > MaximumLines) return false;
            if (c == '\r' && i + 1 < text.Length && text[i + 1] == '\n') i++;
        }
        lines = new string[count];
        int start = 0, index = 0;
        for (int i = 0; i < text.Length; i++)
        {
            char c = text[i];
            if (c is not ('\r' or '\n' or '\f' or '\u0085' or '\u2028' or '\u2029')) continue;
            lines[index++] = text[start..i];
            if (c == '\r' && i + 1 < text.Length && text[i + 1] == '\n') i++;
            start = i + 1;
        }
        lines[index] = text[start..];
        return true;
    }

    private static void CheckTextComments(string[] lines, Action<string, int> record,
        bool hashCommentsOnly = false, bool hashRequiresBoundary = true)
    {
        bool block = false;
        for (int i = 0; i < lines.Length; i++)
        {
            string line = lines[i];
            // With no possible comment delimiter there is nothing to strip. Avoid a
            // line-sized builder and copy, especially for large plain-text lines.
            if (!block && (hashCommentsOnly ? !line.Contains('#') :
                line.AsSpan().IndexOfAny('#', ';', '/') < 0))
            {
                lines[i] = line.TrimEnd();
                continue;
            }
            var active = new StringBuilder(Math.Min(line.Length, 4096));
            char quote = '\0';
            for (int j = 0; j < line.Length; j++)
            {
                if (block)
                {
                    int end = line.IndexOf("*/", j, StringComparison.Ordinal);
                    Inspect(line.AsSpan(j, (end < 0 ? line.Length : end) - j).TrimStart().TrimStart('*'), i + 1);
                    if (end < 0) break;
                    block = false;
                    j = end + 1;
                    active.Append(' ');
                    continue;
                }
                char c = line[j];
                if (quote != '\0')
                {
                    active.Append(c);
                    if (c == '\\' && j + 1 < line.Length) active.Append(line[++j]);
                    else if (c == quote) quote = '\0';
                    continue;
                }
                if (c is '"' or '\'') quote = c;
                bool boundary = j == 0 || char.IsWhiteSpace(line[j - 1]);
                if (!hashCommentsOnly && boundary && c == '/' && j + 1 < line.Length && line[j + 1] == '*')
                {
                    block = true;
                    j++;
                    continue;
                }
                bool slash = c == '/' && j + 1 < line.Length && line[j + 1] == '/';
                if (hashCommentsOnly ? c == '#' && (!hashRequiresBoundary || boundary) : boundary && (c is '#' or ';' || slash))
                {
                    // W3C log headers are data for the existing format checks.
                    if (!hashCommentsOnly && j == 0 && c == '#' && (line.StartsWith("#Fields:", StringComparison.OrdinalIgnoreCase) ||
                        line.StartsWith("#Version:", StringComparison.OrdinalIgnoreCase) ||
                        line.StartsWith("#Software:", StringComparison.OrdinalIgnoreCase))) active.Append(line);
                    else Inspect(line.AsSpan(j + (slash ? 2 : 1)), i + 1);
                    break;
                }
                active.Append(c);
            }
            lines[i] = active.ToString().TrimEnd();
        }

        void Inspect(ReadOnlySpan<char> body, int lineNumber)
        {
            int split = body.IndexOfAny('=', ':');
            if (split <= 0) return;
            var key = body[..split].Trim();
            var value = body[(split + 1)..].Trim();
            if (key.Equals("debug", StringComparison.OrdinalIgnoreCase) &&
                value.Equals("true", StringComparison.OrdinalIgnoreCase)) record("T16", lineNumber);
            if (key.Equals("detailederrors", StringComparison.OrdinalIgnoreCase) &&
                value.Equals("true", StringComparison.OrdinalIgnoreCase)) record("T17", lineNumber);
            if (key.Equals("loglevel", StringComparison.OrdinalIgnoreCase) &&
                (value.Equals("trace", StringComparison.OrdinalIgnoreCase) ||
                 value.Equals("verbose", StringComparison.OrdinalIgnoreCase) ||
                 value.Equals("debug", StringComparison.OrdinalIgnoreCase))) record("T18", lineNumber);
        }
    }

    private static void JsonDiagnostics(ReadOnlySpan<byte> bytes, JsonException? error,
        Action<Rule, string?, string?, ConfigurationEvidenceLocation?> add, List<InferenceFinding>? activeFindings = null)
    {
        var reader = new Utf8JsonReader(bytes, new JsonReaderOptions
        {
            AllowTrailingCommas = true, MaxDepth = 16, CommentHandling = JsonCommentHandling.Allow
        });
        var seen = new HashSet<string>();
        int line = 1, start = 0, scanned = 0;
        bool detailed = false;
        var activeIds = activeFindings?.Where(f => f.Outcome != "AmbiguousDeclaration" && f.Category != "Data handling")
            .Select(f => f.Id).ToHashSet(StringComparer.Ordinal) ?? [];
        var locationsByPath = Rules.Where(r => activeIds.Contains(r.Criterion.Id))
            .ToDictionary(r => r.Criterion.Signal, r => r.Criterion.Id, StringComparer.OrdinalIgnoreCase);
        var prefixes = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { string.Empty };
        foreach (string path in locationsByPath.Keys)
        {
            for (int slash = path.IndexOf('/'); slash >= 0; slash = path.IndexOf('/', slash + 1))
                prefixes.Add(path[..slash]);
        }
        var paths = new string?[17];
        var positions = new Dictionary<string, (int Count, ConfigurationEvidenceLocation Location)>(StringComparer.Ordinal);
        bool propertyPending = false;
        try
        {
            while (reader.Read())
            {
                int offset = (int)reader.TokenStartIndex;
                while (scanned < offset)
                {
                    if (bytes[scanned++] == (byte)'\n') { line++; start = scanned; }
                }
                if (reader.TokenType == JsonTokenType.Comment)
                {
                    var comment = reader.GetComment();
                    if (Matches(comment, "DetailedErrors", "true")) Record("J21", "Commented", line, offset - start + 1);
                    if (Matches(comment, "AllowedHosts", "\"*\"")) Record("J22", "Commented", line, offset - start + 1);
                    continue;
                }
                if (locationsByPath.Count != 0)
                {
                    int depth = reader.CurrentDepth;
                    if (reader.TokenType == JsonTokenType.PropertyName)
                    {
                        string? prefix = paths[depth - 1];
                        string? path = null;
                        if (prefix is not null)
                        {
                            string name = reader.GetString()!;
                            if (name.Length <= 100 && !name.Contains('/'))
                            {
                                string candidate = prefix.Length == 0 ? name : prefix + "/" + name;
                                if (locationsByPath.TryGetValue(candidate, out string? id))
                                {
                                    var previous = positions.GetValueOrDefault(id);
                                    positions[id] = (previous.Count + 1, new(line, offset - start + 1, "Utf8Byte"));
                                }
                                if (prefixes.Contains(candidate)) path = candidate;
                            }
                        }
                        paths[depth] = path;
                    }
                    else if (reader.TokenType == JsonTokenType.StartObject)
                    {
                        if (depth == 0) paths[0] = string.Empty;
                        else if (!propertyPending) paths[depth] = null;
                    }
                    else if (reader.TokenType == JsonTokenType.StartArray) paths[depth] = null;
                    propertyPending = reader.TokenType == JsonTokenType.PropertyName;
                }
                if (error is not null && detailed && reader.TokenType == JsonTokenType.True)
                    Record("J24", "IncompleteDeclaration", line, offset - start + 1);
                detailed = reader.TokenType == JsonTokenType.PropertyName && reader.CurrentDepth == 1 &&
                    reader.ValueTextEquals("DetailedErrors"u8);
            }
        }
        catch (JsonException) when (error is not null) { /* Stop at the first unreadable token. */ }
        if (error is not null)
            Record("J23", "ParseFailure", (error.LineNumber ?? 0) + 1, (error.BytePositionInLine ?? 0) + 1);
        if (activeFindings is not null)
            for (int i = 0; i < activeFindings.Count; i++)
                if (positions.TryGetValue(activeFindings[i].Id, out var position) && position.Count == 1)
                    activeFindings[i] = activeFindings[i] with { Location = position.Location };

        void Record(string id, string outcome, long row, long column)
        {
            if (!seen.Add(id)) return;
            add(Rules.Single(rule => rule.Criterion.Id == id), outcome,
                FormattableString.Invariant($"Line {row}, UTF-8 byte column {column}."), new(row, column, "Utf8Byte"));
        }

        static bool Matches(string text, string name, string expected)
        {
            foreach (var line in text.Split('\n'))
            {
                var value = line.Trim().TrimStart('*').Trim().TrimEnd(',').TrimEnd();
                int colon = value.IndexOf(':');
                if (colon > 0 && value[..colon].TrimEnd().Equals("\"" + name + "\"", StringComparison.OrdinalIgnoreCase) &&
                    value[(colon + 1)..].TrimStart().Equals(expected, StringComparison.Ordinal)) return true;
            }
            return false;
        }
    }

    private static string Explain(Rule rule, string outcome)
    {
        string method = outcome switch
        {
            "Commented" => "Comment evidence only. No active setting inferred.",
            "IncompleteDeclaration" => "Only the prefix was readable. No active declaration established.",
            "ParseFailure" => "Parser stopped at this position. Structured analysis is incomplete.",
            "AmbiguousDeclaration" => "Repeated or conflicting declarations; no value is established.",
            "ExternalDeclaration" => "A redirect was declared; the target was not opened.",
            "PotentiallySensitiveLabel" => "Matched a key label only; its value was not collected.",
            "HashLikeNotVerified" => "Matched a recognized prefix and shape, not a cryptographic verification.",
            _ when rule.Condition == "mode" => "Matched a recognized storage-mode declaration; actual storage was not verified.",
            _ when rule.Criterion.Format == InferenceInput.Text => "Matched a bounded line-shape rule, not the content's identity.",
            _ => rule.Condition switch
            {
                "verbose" => "Matched a recognized verbose logging level.",
                "formatter" => "Matched a recognized console formatter.",
                "hosting" => "Matched a recognized hosting model.",
                "ssl" => "Matched the declared TLS flag; no network check was performed.",
                "true" => "Matched an explicit enabled declaration.",
                "off" => "Matched an explicit disabled declaration.",
                "detailed" => "Matched the detailed-errors declaration.",
                "largeBody" or "largeKb" => "The declared size exceeds 64 MiB after accounting for the setting's units.",
                "largeHeaders" => "The declared header size exceeds 64 KiB.",
                "positive" => "Matched a positive numeric limit declaration.",
                "wildcard" => "Matched the wildcard declaration; reachability was not tested.",
                "element" or "object" or "present" => "Matched the presence or structure only, not the values inside.",
                _ => "Matched an allowlisted declaration; effective behavior was not verified."
            }
        };
        return $"{rule.Criterion.Format} · {rule.Criterion.Signal}: {method}";
    }

    private static string? JsonRule(JsonElement state, Rule rule)
    {
        var keys = rule.Criterion.Signal.Split('/');
        return Visit(state, 0);

        string? Visit(JsonElement node, int depth)
        {
            if (depth == keys.Length) return EvaluateJsonValue(node, rule);
            if (node.ValueKind != JsonValueKind.Object) return null;
            int matches = 0;
            string? outcome = null;
            foreach (var property in node.EnumerateObject())
            {
                if (!property.Name.Equals(keys[depth], StringComparison.OrdinalIgnoreCase)) continue;
                matches++;
                if (matches > 1 && depth == keys.Length - 1) return "AmbiguousDeclaration";
                outcome ??= Visit(property.Value, depth + 1);
            }
            return matches > 1 && outcome is not null ? "AmbiguousDeclaration" : outcome;
        }
    }

    private static string? EvaluateJsonValue(JsonElement state, Rule rule)
    {
        return rule.Condition switch
        {
            "object" => state.ValueKind == JsonValueKind.Object &&
                (rule.Criterion.Id != "J19" || state.EnumerateObject().Any()) ? "SignalObserved" : null,
            "true" => state.ValueKind == JsonValueKind.True ? "SignalObserved" :
                state.ValueKind == JsonValueKind.String &&
                string.Equals(state.GetString()?.Trim(), "true", StringComparison.OrdinalIgnoreCase) ? "StringBoolean" : null,
            "largeBody" or "largeHeaders" or "positive" => state.ValueKind == JsonValueKind.Number && state.TryGetInt64(out long n) && TestNumber(n, rule.Condition)
                ? "SignalObserved" : null,
            _ => state.ValueKind == JsonValueKind.String ? Evaluate(state.GetString(), rule.Condition) : null
        };
    }

    private static string? Evaluate(string? value, string condition)
    {
        if (string.IsNullOrWhiteSpace(value)) return null;
        string normalized = value.Trim().ToLowerInvariant();
        if (condition == "mode")
            return normalized switch
            {
                "plaintext" => "DeclaredPlaintextUnverified",
                "hashed" => "DeclaredHashedUnverified",
                "encrypted" => "DeclaredEncryptedUnverified",
                "external" or "externalreference" => "DeclaredExternalReferenceUnverified",
                _ => null
            };
        bool match = condition switch
        {
            "verbose" => normalized is "trace" or "verbose" or "debug",
            "formatter" => normalized is "json" or "simple" or "systemd",
            "hosting" => normalized is "inprocess" or "outofprocess",
            "ssl" => normalized.Split(',').Any(flag => flag.Trim() == "ssl"),
            "present" => true,
            "wildcard" => normalized == "*",
            "largeBody" or "largeKb" => long.TryParse(normalized, System.Globalization.NumberStyles.None,
                System.Globalization.CultureInfo.InvariantCulture, out long n) && TestNumber(n, condition),
            _ => normalized == condition
        };
        return match ? "SignalObserved" : null;
    }

    private static bool TestNumber(long n, string condition) => n > (condition switch
    {
        "largeBody" => 64 * 1024 * 1024,
        "largeHeaders" or "largeKb" => 64 * 1024,
        _ => 0
    });
}
