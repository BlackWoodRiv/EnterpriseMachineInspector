using System.Globalization;
using EMI.Domain;
using System.Text.Json;
using System.Xml;

namespace EMI.Infrastructure.Windows.Collectors;

// Profile checks operate on literal declarations only. Never include a source value in a finding.
internal static partial class ConfigurationValues
{
    internal sealed record Spec(string Id, string Category, string Key, string Condition, string Expected)
    {
        public InferenceInput Format => Id[1] switch
        {
            'J' => InferenceInput.Json,
            'T' => InferenceInput.Text,
            _ => InferenceInput.Xml
        };
        public InferenceCriterion Criterion => new(Id, Format, Category, Key, $"{Key} expects {Expected}.");

        public bool Accepts(string raw)
        {
            var value = raw.Trim();
            var parts = Condition.Split(':');
            var culture = CultureInfo.InvariantCulture;
            return parts[0] switch
            {
                "blank" => value.Length > 0,
                "bool" => bool.TryParse(value, out _),
                "enum" => parts[1].Split(',').Contains(value, StringComparer.OrdinalIgnoreCase),
                "duration" => TimeSpan.TryParse(value, culture, out var time) && time > TimeSpan.Zero,
                "fraction" => decimal.TryParse(value, NumberStyles.Float, culture, out decimal fraction) && fraction is >= 0 and <= 1,
                "lt" or "range" => long.TryParse(value, NumberStyles.Integer, culture, out long n) &&
                    n >= long.Parse(parts[1], culture) && (parts.Length < 3 || n <= long.Parse(parts[2], culture)),
                _ => throw new InvalidOperationException("Unknown validation condition.")
            };
        }
    }

    private static class Index
    {
        internal static readonly Dictionary<string, Spec> Json = Keys('J');
        internal static readonly Dictionary<string, Spec> Text = Keys('T');
        internal static readonly Dictionary<string, Spec> Build = Keys('P');
        internal static readonly ILookup<string, Spec> Xml = Specs.Where(s => s.Id[1] == 'X')
            .ToLookup(s => s.Key.Split('@')[0], StringComparer.Ordinal);
        private static Dictionary<string, Spec> Keys(char kind) =>
            Specs.Where(s => s.Id[1] == kind).ToDictionary(s => s.Key, StringComparer.OrdinalIgnoreCase);
    }

    internal sealed class Review
    {
        private readonly Dictionary<Spec, (int Count, bool Failed, int Line)> checks = [];

        private void Observe(Spec spec, string value, int line, bool wrongType = false)
        {
            var prior = checks.GetValueOrDefault(spec);
            bool expression = value.Contains("$(", StringComparison.Ordinal) || value.Contains("${", StringComparison.Ordinal)
                || value.Contains("@(", StringComparison.Ordinal) || value.Contains("%(", StringComparison.Ordinal);
            bool invalid = wrongType || (!expression && !spec.Accepts(value));
            checks[spec] = (prior.Count + 1, prior.Failed || invalid, line);
        }

        public void AppendTo(List<InferenceFinding> findings)
        {
            foreach (var (spec, state) in checks)
            {
                if (!state.Failed) continue;
                bool ambiguous = state.Count > 1;
                string detail = ambiguous ? "Repeated setting. Verify the effective declaration." :
                    FormattableString.Invariant($"Line {state.Line}. Literal differs from the review profile.");
                findings.Add(new(spec.Id, spec.Category, ambiguous ? "AmbiguousDeclaration" : "ProfileMismatch",
                    spec.Criterion.Description) { Basis = detail, Location = ambiguous || state.Line <= 0 || spec.Category == "Data handling" ? null : new ConfigurationEvidenceLocation(state.Line) });
            }
        }

        public void ReadJson(ReadOnlySpan<byte> bytes)
        {
            var reader = new Utf8JsonReader(bytes, new JsonReaderOptions
            {
                AllowTrailingCommas = true, MaxDepth = 16, CommentHandling = JsonCommentHandling.Skip
            });
            var paths = new string?[17];
            paths[0] = "";
            Spec? pending = null;
            int line = 1, cursor = 0, keyLine = 1;
            while (reader.Read())
            {
                int depth = reader.CurrentDepth;
                if (reader.TokenType == JsonTokenType.PropertyName)
                {
                    while (cursor < reader.TokenStartIndex)
                        if (bytes[cursor++] == (byte)'\n') line++;
                    keyLine = line;
                    string key = reader.GetString()!;
                    string? prefix = paths[depth - 1];
                    string? path = prefix is null || key.Length is 0 or > 100 || key.Contains('/') ? null :
                        prefix.Length == 0 ? key : prefix + "/" + key;
                    paths[depth] = path;
                    pending = path is null ? null : Index.Json.GetValueOrDefault(path);
                    continue;
                }
                // Array members have no named segment in this literal-path profile.
                if (reader.TokenType == JsonTokenType.StartArray ||
                    reader.TokenType == JsonTokenType.StartObject && depth > 1 && paths[depth - 1] is null)
                    paths[depth] = null;
                if (pending is null) continue;
                string literal = reader.TokenType switch
                {
                    JsonTokenType.String => reader.GetString()!,
                    JsonTokenType.Number => System.Text.Encoding.UTF8.GetString(reader.ValueSpan),
                    JsonTokenType.True => "true",
                    JsonTokenType.False => "false",
                    _ => ""
                };
                bool wrongType = reader.TokenType is JsonTokenType.Null or JsonTokenType.StartObject or JsonTokenType.StartArray ||
                    pending.Condition == "blank" && reader.TokenType != JsonTokenType.String;
                Observe(pending, literal, keyLine, wrongType);
                pending = null;
            }
        }

        public void ReadXml(XmlReader reader, string path)
        {
            foreach (var spec in Index.Xml[path])
                if (reader.GetAttribute(spec.Key.Split('@')[1]) is string value)
                    Observe(spec, value, ((IXmlLineInfo)reader).LineNumber);
        }

        public bool ReadProject(XmlReader reader)
        {
            string ns = reader.NamespaceURI;
            bool group = false;
            while (reader.Read())
            {
                if (reader.Depth > 16) return false;
                if (reader.NodeType != XmlNodeType.Element) continue;
                if (reader.Depth == 1)
                    group = reader.LocalName == "PropertyGroup" && reader.NamespaceURI == ns && reader.GetAttribute("Condition") is null;
                if (reader.Depth != 2 || !group || reader.NamespaceURI != ns || reader.GetAttribute("Condition") is not null ||
                    !Index.Build.TryGetValue(reader.LocalName, out var spec)) continue;
                int line = ((IXmlLineInfo)reader).LineNumber;
                using var element = reader.ReadSubtree();
                element.Read();
                Observe(spec, element.ReadElementContentAsString(), line);
            }
            return true;
        }

        public void ReadText(string[] lines)
        {
            for (int i = 0; i < lines.Length; i++)
            {
                var line = lines[i].Trim();
                int separator = line.IndexOfAny(['=', ':']);
                if (separator <= 0 || !Index.Text.TryGetValue(line[..separator].TrimEnd(), out var spec)) continue;
                string value = line[(separator + 1)..].Trim();
                if (value is "|" or ">" or "|-" or ">-" || value.Length == 0 && line[separator] == ':') continue;
                if (value.Length >= 2 && value[0] is '"' or '\'' && value[^1] == value[0]) value = value[1..^1];
                Observe(spec, value, i + 1);
            }
        }
    }
}
