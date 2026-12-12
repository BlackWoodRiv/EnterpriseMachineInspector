namespace EMI.Infrastructure.Windows.Collectors;

// CONF/CNF are filename conventions, not a standardized grammar.
internal static class ConfigurationConf
{
    internal sealed record Structure(int Section, int Assignment, int Directive, int Duplicate, int Uncertain);

    internal static Structure Review(string[] lines)
    {
        int section = 0, assignment = 0, directive = 0, duplicate = 0, uncertain = 0;
        var sections = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var keys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var blocks = new Stack<(string Name, int Line)>();
        string scope = "";
        bool scopeKnown = true;
        int dialect = 0;
        void Unknown(int n) { if (uncertain == 0) uncertain = n; }
        void Dialect(int d, int n) { if (dialect != 0 && dialect != d) Unknown(n); else dialect = d; }

        for (int i = 0; i < lines.Length; i++)
        {
            int n = i + 1;
            string line = lines[i].Trim();
            if (line.Length == 0 || line[0] is '#' or ';') continue;
            if (!StripComment(line, out line)) { Unknown(n); continue; }
            if (line.Length == 0) continue;
            if (line.EndsWith('\\')) { Unknown(n); break; }
            if (line[0] == '[')
            {
                Dialect(1, n);
                int end = line.IndexOf(']');
                if (end < 2 || !string.IsNullOrWhiteSpace(line[(end + 1)..]) || blocks.Count != 0)
                { scopeKnown = false; Unknown(n); continue; }
                scope = line[1..end].Trim();
                if (scope.Length is 0 or > 1024 || scope.Any(char.IsControl))
                { scopeKnown = false; Unknown(n); continue; }
                scopeKnown = true;
                if (section == 0) section = n;
                if (!sections.Add(scope) && duplicate == 0) duplicate = n;
                continue;
            }
            if (line[0] == '<')
            {
                Dialect(3, n);
                if (!line.EndsWith('>')) { Unknown(n); continue; }
                string body = line[1..^1].Trim();
                bool closing = body.StartsWith('/');
                if (closing) body = body[1..];
                string name = FirstWord(body);
                if (!Name(name) || closing && name != body) { Unknown(n); continue; }
                if (closing)
                {
                    if (blocks.Count == 0 || !blocks.Peek().Name.Equals(name, StringComparison.OrdinalIgnoreCase))
                    { Unknown(n); continue; }
                    blocks.Pop();
                }
                else
                {
                    if (blocks.Count >= 16) { Unknown(n); break; }
                    blocks.Push((name, n));
                    if (section == 0) section = n;
                }
                continue;
            }
            if (line == "}")
            {
                Dialect(2, n);
                if (blocks.Count == 0 || blocks.Peek().Name != "{") { Unknown(n); continue; }
                blocks.Pop();
                continue;
            }
            if (line.EndsWith('{'))
            {
                Dialect(2, n);
                if (!Name(FirstWord(line[..^1].TrimEnd())) || blocks.Count >= 16) { Unknown(n); continue; }
                blocks.Push(("{", n));
                if (section == 0) section = n;
                continue;
            }
            if (line.StartsWith('!') || line.StartsWith('.') || line.Contains("$" + "{", StringComparison.Ordinal) ||
                line.Contains("$(", StringComparison.Ordinal) || line.Contains('{') || line.Contains('}'))
            { Unknown(n); continue; }

            int equals = line.IndexOf('=');
            string key = equals > 0 ? line[..equals].TrimEnd() : "";
            if (Name(key) && dialect is not (2 or 3))
            {
                Dialect(1, n);
                if (!scopeKnown || External(key)) { Unknown(n); continue; }
                if (assignment == 0) assignment = n;
                if (!keys.Add(scope + "\0" + key) && duplicate == 0) duplicate = n;
                continue;
            }
            string verb = FirstWord(line);
            if (!Name(verb) || verb == line || External(verb)) { Unknown(n); continue; }
            if (dialect == 1 || dialect == 2 && !line.EndsWith(';')) Unknown(n);
            if (directive == 0) directive = n;
        }
        if (blocks.Count != 0) Unknown(blocks.Last().Line);
        if (dialect == 0 && directive != 0) Unknown(directive);
        return new(section, assignment, directive, duplicate, uncertain);
    }

    private static string FirstWord(string text)
    {
        int end = text.IndexOfAny([' ', '\t']);
        return end < 0 ? text : text[..end];
    }

    private static bool Name(string value) => value.Length is > 0 and <= 128 &&
        (char.IsAsciiLetter(value[0]) || value[0] == '_') &&
        value.All(c => char.IsAsciiLetterOrDigit(c) || c is '_' or '-' or '.');

    private static bool External(string name) =>
        name.Equals("include", StringComparison.OrdinalIgnoreCase) ||
        name.Equals("includedir", StringComparison.OrdinalIgnoreCase) ||
        name.Equals("include_dir", StringComparison.OrdinalIgnoreCase) ||
        name.Equals("includeoptional", StringComparison.OrdinalIgnoreCase);

    private static bool StripComment(string line, out string active)
    {
        char quote = '\0';
        bool escaped = false;
        for (int i = 0; i < line.Length; i++)
        {
            char c = line[i];
            if (escaped) { escaped = false; continue; }
            if (c == '\\' && quote != '\0') { escaped = true; continue; }
            if (quote != '\0') { if (c == quote) quote = '\0'; continue; }
            if (c is '\'' or '"') { quote = c; continue; }
            if (c == '#' && (i == 0 || char.IsWhiteSpace(line[i - 1])))
            { active = line[..i].TrimEnd(); return true; }
        }
        active = line;
        return quote == '\0' && !escaped;
    }
}
