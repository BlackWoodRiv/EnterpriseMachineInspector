using System.Globalization;
using System.Text.RegularExpressions;

namespace EMI.Infrastructure.Windows.Collectors;

// Bounded single-line TOML value recognition. No values are returned or persisted.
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

    private static bool ReadValue(string text, ref int p, int depth)
    {
        if (depth > 16) return false;
        SkipSpace(text, ref p);
        if (p == text.Length) return false;
        if (text[p] is '"' or '\'') return ReadString(text, ref p);
        if (text[p] == '[')
        {
            p++;
            SkipSpace(text, ref p);
            if (p < text.Length && text[p] == ']') { p++; return true; }
            while (ReadValue(text, ref p, depth + 1))
            {
                SkipSpace(text, ref p);
                if (p == text.Length) return false;
                if (text[p] == ']') { p++; return true; }
                if (text[p++] != ',') return false;
                SkipSpace(text, ref p);
                if (p < text.Length && text[p] == ']') { p++; return true; }
            }
            return false;
        }
        int start = p;
        while (p < text.Length && text[p] is not (',' or ']' or '#'))
        {
            if (p - start >= 256) return false;
            p++;
        }
        string atom = text[start..p].TrimEnd(' ', '\t');
        return atom is "true" or "false" or "inf" or "+inf" or "-inf" or "nan" or "+nan" or "-nan" ||
            Number.IsMatch(atom);
    }

    private static bool ReadString(string text, ref int p)
    {
        char quote = text[p++];
        if (p + 1 < text.Length && text[p] == quote && text[p + 1] == quote)
            return false; // Multiline strings require a separate grammar.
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
}
