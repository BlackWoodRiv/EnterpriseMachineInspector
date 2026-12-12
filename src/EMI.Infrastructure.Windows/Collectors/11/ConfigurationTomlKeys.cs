using System.Globalization;
using System.Text;

namespace EMI.Infrastructure.Windows.Collectors;

// Internal structural identities only. Names never leave the parser.
internal static class ConfigurationTomlKeys
{
    internal static bool Read(string text, ref int p, char terminator, out string[] path)
    {
        path = [];
        var parts = new List<string>();
        while (parts.Count < 16)
        {
            Space(text, ref p);
            if (p == text.Length) return false;
            string part;
            if (text[p] is '"' or '\'')
            {
                if (!Quoted(text, ref p, out part)) return false;
            }
            else
            {
                int start = p;
                while (p < text.Length && (char.IsAsciiLetterOrDigit(text[p]) || text[p] is '_' or '-')) p++;
                if (p == start || p - start > 128) return false;
                part = text[start..p];
            }
            parts.Add(part);
            Space(text, ref p);
            if (p == text.Length) return false;
            if (text[p] == terminator)
            {
                p++;
                path = parts.ToArray();
                return true;
            }
            if (text[p++] != '.') return false;
        }
        return false;
    }

    private static void Space(string text, ref int p)
    {
        while (p < text.Length && text[p] is ' ' or '\t') p++;
    }

    private static bool Quoted(string text, ref int p, out string result)
    {
        result = "";
        char quote = text[p++];
        var value = new StringBuilder();
        while (p < text.Length)
        {
            char c = text[p++];
            if (c == quote)
            {
                result = value.ToString();
                return true;
            }
            if (c < ' ' && c != '\t' || c == '\u007f' || value.Length >= 128) return false;
            if (quote == '"' && c == '\\')
            {
                if (p == text.Length) return false;
                c = text[p++];
                int digits = c == 'u' ? 4 : c == 'U' ? 8 : 0;
                if (digits != 0)
                {
                    if (digits > text.Length - p ||
                        !uint.TryParse(text.AsSpan(p, digits), NumberStyles.AllowHexSpecifier,
                            CultureInfo.InvariantCulture, out uint code) ||
                        code > 0x10ffff || code is >= 0xd800 and <= 0xdfff) return false;
                    value.Append(char.ConvertFromUtf32((int)code));
                    p += digits;
                    if (value.Length > 128) return false;
                    continue;
                }
                c = c switch
                {
                    'b' => '\b', 't' => '\t', 'n' => '\n', 'f' => '\f', 'r' => '\r',
                    '"' => '"', '\\' => '\\', _ => '\0'
                };
                if (c == '\0') return false;
            }
            value.Append(c);
        }
        return false;
    }

    internal sealed class Node
    {
        private enum Kind { ImplicitHeader, ExplicitHeader, Dotted, Value, ArrayTable }
        private Kind kind;
        private Node? latestElement;
        private readonly Dictionary<string, Node> children = new(StringComparer.Ordinal);

        // A table declared as an implicit parent by a header can later receive
        // its own explicit header. A dotted definition and a scalar cannot.
        internal bool Header(string[] path, out Node table, bool array = false)
        {
            table = this;
            for (int i = 0; i < path.Length; i++)
            {
                string part = path[i];
                bool last = i == path.Length - 1;
                if (!table.children.TryGetValue(part, out var next))
                {
                    next = new Node { kind = last && array ? Kind.ArrayTable : Kind.ImplicitHeader };
                    table.children.Add(part, next);
                }
                if (last && array)
                {
                    if (next.kind != Kind.ArrayTable) return false;
                    // Only the most recent element is addressable by subsequent headers.
                    next.latestElement = new Node { kind = Kind.ExplicitHeader };
                    table = next.latestElement;
                    return true;
                }
                if (next.kind == Kind.Value) return false;
                if (next.kind == Kind.ArrayTable)
                {
                    if (last || next.latestElement is null) return false;
                    next = next.latestElement;
                }
                table = next;
            }
            if (table.kind != Kind.ImplicitHeader) return false;
            table.kind = Kind.ExplicitHeader;
            return true;
        }

        internal bool Assignment(string[] path)
        {
            var node = this;
            for (int i = 0; i < path.Length - 1; i++)
            {
                if (!node.children.TryGetValue(path[i], out var next))
                    node.children.Add(path[i], next = new Node { kind = Kind.Dotted });
                if (next.kind != Kind.Dotted) return false;
                node = next;
            }
            return node.children.TryAdd(path[^1], new Node { kind = Kind.Value });
        }
    }
}
