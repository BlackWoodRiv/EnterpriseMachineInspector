using System.Globalization;
using System.Text.RegularExpressions;

namespace EMI.Infrastructure.Windows.Collectors;

// Bounded TOML value recognition. No values are returned or persisted.
internal static class ConfigurationTomlScalar
{
    private static readonly Regex Number = new(
        @"\A(?:[+-]?(?:0|[1-9](?:_?[0-9])*)(?:\.[0-9](?:_?[0-9])*)?(?:[eE][+-]?[0-9](?:_?[0-9])*)?|0x[0-9a-fA-F](?:_?[0-9a-fA-F])*|0o[0-7](?:_?[0-7])*|0b[01](?:_?[01])*)\z",
        RegexOptions.CultureInvariant | RegexOptions.NonBacktracking);

    internal static bool IsSupported(string text)
    {
        int position = 0;
        if (!ReadValue(text, ref position, 0)) return false;
        SkipSpace(text, ref position);
        return position == text.Length || text[position] == '#';
    }

    private static void SkipSpace(string text, ref int p)
    {
        while (p < text.Length && text[p] is ' ' or '\t') p++;
    }

    private static void SkipArraySpace(string text, ref int p)
    {
        while (p < text.Length)
        {
            if (text[p] is ' ' or '\t' or '\n' or '\r') { p++; continue; }
            if (text[p] != '#') break;
            while (p < text.Length && text[p] is not ('\n' or '\r')) p++;
        }
    }

    private static readonly Regex Temporal = new(
        @"\A(?:(?<date>[0-9]{4}-[0-9]{2}-[0-9]{2})(?:[Tt ](?<time>[0-9]{2}:[0-9]{2}:[0-9]{2})(?:\.[0-9]+)?(?<zone>[Zz]|[+-][0-9]{2}:[0-9]{2})?)?|(?<time>[0-9]{2}:[0-9]{2}:[0-9]{2})(?:\.[0-9]+)?)\z",
        RegexOptions.CultureInvariant | RegexOptions.NonBacktracking);

    private static bool IsTemporal(string atom)
    {
        var match = Temporal.Match(atom);
        if (!match.Success) return false;
        var date = match.Groups["date"];
        var time = match.Groups["time"];
        var zone = match.Groups["zone"];
        if (date.Success && !DateOnly.TryParseExact(date.Value, "yyyy-MM-dd",
            CultureInfo.InvariantCulture, DateTimeStyles.None, out _)) return false;
        if (time.Success && !TimeOnly.TryParseExact(time.Value, "HH:mm:ss",
            CultureInfo.InvariantCulture, DateTimeStyles.None, out _)) return false;
        if (zone.Success && zone.Value.Length > 1)
        {
            var z = zone.Value;
            if (!int.TryParse(z.AsSpan(1, 2), NumberStyles.None, CultureInfo.InvariantCulture, out int h) ||
                !int.TryParse(z.AsSpan(4, 2), NumberStyles.None, CultureInfo.InvariantCulture, out int m) ||
                h > 23 || m > 59) return false;
        }
        return true;
    }

    // Inline table key paths are independently scoped at each depth.
    // Repeated or conflicting keys make coverage incomplete, not successful.
    private static bool ReadInlineTable(string text, ref int p, int depth)
    {
        p++;
        var keys = new ConfigurationTomlKeys.Node();
        SkipSpace(text, ref p);
        if (p < text.Length && text[p] == '}') { p++; return true; }
        while (p < text.Length)
        {
            if (!ConfigurationTomlKeys.Read(text, ref p, '=', out var key) ||
                !keys.Assignment(key)) return false;
            if (!ReadValue(text, ref p, depth + 1)) return false;
            // Newlines inside a value are permitted; separators remain horizontal-only.
            SkipSpace(text, ref p);
            if (p == text.Length) return false;
            if (text[p] == '}') { p++; return true; }
            if (text[p++] != ',') return false;
            SkipSpace(text, ref p);
        }
        return false;
    }

    private static bool ReadValue(string text, ref int p, int depth)
    {
        if (depth > 16) return false;
        SkipSpace(text, ref p);
        if (p == text.Length) return false;
        if (text[p] is '"' or '\'') return ReadString(text, ref p);
        if (text[p] == '{') return ReadInlineTable(text, ref p, depth);
        if (text[p] == '[')
        {
            p++;
            SkipArraySpace(text, ref p);
            if (p < text.Length && text[p] == ']') { p++; return true; }
            while (ReadValue(text, ref p, depth + 1))
            {
                SkipArraySpace(text, ref p);
                if (p == text.Length) return false;
                if (text[p] == ']') { p++; return true; }
                if (text[p++] != ',') return false;
                SkipArraySpace(text, ref p);
                if (p < text.Length && text[p] == ']') { p++; return true; }
            }
            return false;
        }
        int start = p;
        while (p < text.Length && text[p] is not (',' or ']' or '}' or '#' or '\r' or '\n'))
        {
            if (p - start >= 256) return false;
            p++;
        }
        string atom = text[start..p].TrimEnd(' ', '\t');
        return atom is "true" or "false" or "inf" or "+inf" or "-inf" or "nan" or "+nan" or "-nan" ||
            Number.IsMatch(atom) && IsRepresentableNumber(atom) || IsTemporal(atom);
    }

    // The portable profile guarantees signed 64-bit integer representation.
    // Larger integers remain partial instead of being silently rounded.
    private static bool IsRepresentableNumber(string atom)
    {
        if (atom.StartsWith("0x", StringComparison.Ordinal) ||
            atom.StartsWith("0o", StringComparison.Ordinal) ||
            atom.StartsWith("0b", StringComparison.Ordinal))
        {
            int radix = atom[1] == 'x' ? 16 : atom[1] == 'o' ? 8 : 2;
            long number = 0;
            foreach (char c in atom.AsSpan(2))
            {
                if (c == '_') continue;
                int digit = c is >= '0' and <= '9' ? c - '0' : char.ToLowerInvariant(c) - 'a' + 10;
                if (number > (long.MaxValue - digit) / radix) return false;
                number = number * radix + digit;
            }
            return true;
        }
        if (atom.AsSpan().IndexOfAny('.', 'e', 'E') >= 0)
            return true; // Float syntax is recognized; runtime numeric conversion is not inferred.
        return long.TryParse(atom.Replace("_", "", StringComparison.Ordinal),
            NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out _);
    }

    private static bool ReadString(string text, ref int p)
    {
        char quote = text[p++];
        if (p + 1 < text.Length && text[p] == quote && text[p + 1] == quote)
        {
            p += 2;
            return ReadMultiline(text, ref p, quote);
        }
        while (p < text.Length)
        {
            char c = text[p++];
            if (c == quote) return true;
            if (c < ' ' && c != '\t' || c == '\u007f') return false;
            if (quote == '\'' || c != '\\') continue;
            if (p == text.Length) return false;
            c = text[p++];
            if (c is 'b' or 't' or 'n' or 'f' or 'r' or '"' or '\\') continue;
            int digits = c == 'u' ? 4 : c == 'U' ? 8 : 0;
            if (digits == 0 || digits > text.Length - p ||
                !uint.TryParse(text.AsSpan(p, digits), NumberStyles.AllowHexSpecifier,
                    CultureInfo.InvariantCulture, out uint code) ||
                code > 0x10ffff || code is >= 0xd800 and <= 0xdfff) return false;
            p += digits;
        }
        return false;
    }

    private static bool ReadMultiline(string text, ref int p, char quote)
    {
        int start = p, lines = 1;
        while (p < text.Length)
        {
            if (p - start >= 32 * 1024 || lines > 64) return false;
            char c = text[p++];
            if (c == quote)
            {
                int run = 1;
                while (p < text.Length && text[p] == quote) { p++; run++; }
                if (run >= 3) return run <= 5 && p - start <= 32 * 1024;
                continue;
            }
            if (c == '\n') { lines++; continue; }
            if (c == '\r')
            {
                if (p == text.Length || text[p++] != '\n') return false;
                lines++;
                continue;
            }
            if (c < ' ' && c != '\t' || c == '\u007f') return false;
            if (quote == '\'' || c != '\\') continue;
            if (p == text.Length) return false;
            int next = p;
            SkipSpace(text, ref next);
            if (next < text.Length && text[next] is '\n' or '\r')
            {
                p = next;
                continue; // The following iteration validates and counts the newline.
            }
            c = text[p++];
            if (c is 'b' or 't' or 'n' or 'f' or 'r' or '"' or '\\') continue;
            int digits = c == 'u' ? 4 : c == 'U' ? 8 : 0;
            if (digits == 0 || digits > text.Length - p ||
                !uint.TryParse(text.AsSpan(p, digits), NumberStyles.AllowHexSpecifier,
                    CultureInfo.InvariantCulture, out uint code) ||
                code > 0x10ffff || code is >= 0xd800 and <= 0xdfff) return false;
            p += digits;
        }
        return false;
    }
}
