using System.Globalization;
using System.Numerics;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace EMI.Infrastructure.Windows.Collectors;

// JSON5 is data, never JavaScript. Normalize supported syntax into JSON only in memory.
// Non-finite numbers and identifiers outside the supported character repertoire are
// reported as partial instead of being silently coerced to different values.
internal static class ConfigurationJson5
{
    internal static string Normalize(ReadOnlySpan<byte> bytes, int limit, out byte[] normalized)
    {
        normalized = [];
        if (bytes.Length > limit) return "LimitExceeded";
        if (bytes.IsEmpty) return "Empty";
        try
        {
            if (bytes.StartsWith("\uFEFF"u8)) bytes = bytes[3..];
            var source = new UTF8Encoding(false, true).GetString(bytes);
            var parser = new Parser(source, limit);
            string json = parser.Parse();
            if (Encoding.UTF8.GetByteCount(json) > limit) return "LimitExceeded";
            normalized = Encoding.UTF8.GetBytes(json);
            return "Evaluated";
        }
        catch (DecoderFallbackException) { return "InvalidEncoding"; }
        catch (UnsupportedSyntax) { return "PartialCoverage"; }
        catch (BudgetExceeded) { return "LimitExceeded"; }
        catch (FormatException) { return "Malformed"; }
    }

    private sealed class UnsupportedSyntax : Exception { }
    private sealed class BudgetExceeded : Exception { }

    private sealed class Parser(string source, int limit)
    {
        private int index;
        private readonly StringBuilder output = new(Math.Min(source.Length, 4096));
        private char Current => index < source.Length ? source[index] : '\0';
        private bool End => index >= source.Length;

        internal string Parse()
        {
            Space();
            Value(0);
            Space();
            if (!End) throw new FormatException();
            return output.ToString();
        }

        private void Emit(string value)
        {
            if (value.Length > limit - output.Length) throw new BudgetExceeded();
            output.Append(value);
        }

        private void Emit(char value)
        {
            if (output.Length == limit) throw new BudgetExceeded();
            output.Append(value);
        }

        // Preserve original logical line numbers while normalizing syntax. CRLF counts
        // once; JSON5 Unicode line separators become LF. No normalized column is a
        // source column, so the caller must discard it.
        private int synchronizedIndex;
        private void SyncLines()
        {
            while (synchronizedIndex < index)
            {
                char c = source[synchronizedIndex++];
                if (c is '\r' or '\u2028' or '\u2029' ||
                    c == '\n' && (synchronizedIndex < 2 || source[synchronizedIndex - 2] != '\r'))
                    Emit('\n');
            }
        }

        private void Space()
        {
            while (!End)
            {
                if (Json5Whitespace(Current) || LineEnd(Current)) { index++; continue; }
                SyncLines();
                if (Current != '/' || index + 1 >= source.Length) return;
                if (source[index + 1] == '/')
                {
                    index += 2;
                    int end = index;
                    while (end < source.Length && !LineEnd(source[end])) end++;
                    Comment(end);
                    continue;
                }
                if (source[index + 1] == '*')
                {
                    int close = source.IndexOf("*/", index + 2, StringComparison.Ordinal);
                    if (close < 0) throw new FormatException();
                    index += 2;
                    Comment(close);
                    index = close + 2;
                    continue;
                }
                return;
            }
            SyncLines();
        }

        // Retain only canonical representations of the two existing fixed JSON
        // comment signals, at their source line. Arbitrary comment text is discarded.
        private void Comment(int end)
        {
            while (index < end)
            {
                SyncLines();
                int start = index;
                while (index < end && !LineEnd(Current)) index++;
                var body = source.AsSpan(start, index - start).Trim();
                if (!body.IsEmpty && body[0] == '*') body = body[1..].TrimStart();
                if (!body.IsEmpty && body[^1] == ',') body = body[..^1].TrimEnd();
                int colon = body.IndexOf(':');
                if (colon > 0)
                {
                    var key = body[..colon].Trim();
                    var value = body[(colon + 1)..].Trim();
                    if (key.Length >= 2 && (key[0] is '"' or '\'') && key[^1] == key[0])
                        key = key[1..^1];
                    if (key.Equals("DetailedErrors", StringComparison.OrdinalIgnoreCase) && value.SequenceEqual("true"))
                        Emit("/*\"DetailedErrors\":true*/");
                    else if (key.Equals("AllowedHosts", StringComparison.OrdinalIgnoreCase) &&
                        value.Length == 3 && (value[0] is '"' or '\'') && value[1] == '*' && value[2] == value[0])
                        Emit("/*\"AllowedHosts\":\"*\"*/");
                }
                if (index < end) index++;
            }
        }

        // ECMAScript whitespace is narrower than .NET's IsWhiteSpace (e.g. NEL).
        private static bool Json5Whitespace(char c) =>
            c is '\t' or '\v' or '\f' or '\uFEFF' ||
            char.GetUnicodeCategory(c) == UnicodeCategory.SpaceSeparator;

        private static bool LineEnd(char c) => c is '\r' or '\n' or '\u2028' or '\u2029';
        private bool Take(char c)
        {
            if (End || Current != c) return false;
            index++;
            return true;
        }

        private void Require(char c)
        {
            if (!Take(c)) throw new FormatException();
        }

        private void Value(int depth)
        {
            if (depth > 16) throw new BudgetExceeded();
            Space();
            if (End) throw new FormatException();
            if (Current is '"' or '\'') { Emit(JsonSerializer.Serialize(Quoted())); return; }
            if (Current is '{' or '[')
            {
                bool obj = Take('{');
                if (!obj) Require('[');
                char close = obj ? '}' : ']';
                Emit(obj ? '{' : '[');
                Space();
                if (Take(close)) { Emit(close); return; }
                while (true)
                {
                    if (obj)
                    {
                        Space();
                        string key = Current is '"' or '\'' ? Quoted() : Identifier();
                        Emit(JsonSerializer.Serialize(key));
                        Space();
                        Require(':');
                        Emit(':');
                    }
                    Value(depth + 1);
                    Space();
                    if (Take(close)) { Emit(close); return; }
                    Require(',');
                    Space();
                    if (Take(close)) { Emit(close); return; }
                    Emit(',');
                }
            }
            int start = index;
            while (!End && !Json5Whitespace(Current) && !LineEnd(Current) && Current is not (',' or ']' or '}' or '/'))
            {
                if (index - start >= 256) throw new BudgetExceeded();
                index++;
            }
            if (start == index) throw new FormatException();
            string token = source[start..index];
            if (token is "true" or "false" or "null") { Emit(token); return; }
            if (token is "Infinity" or "+Infinity" or "-Infinity" or "NaN" or "+NaN" or "-NaN") throw new UnsupportedSyntax();
            Emit(Number(token));
        }

        private string Identifier()
        {
            var name = new StringBuilder();
            while (!End)
            {
                char c = Current;
                if (c == '\\')
                {
                    index++;
                    Require('u');
                    c = Hex(4);
                }
                else
                {
                    if (!IdentifierChar(c, name.Length == 0))
                    {
                        if (char.IsSurrogate(c)) throw new UnsupportedSyntax();
                        break;
                    }
                    index++;
                }
                if (!IdentifierChar(c, name.Length == 0)) throw new FormatException();
                name.Append(c);
            }
            if (name.Length == 0) throw new FormatException();
            return name.ToString();
        }

        private static bool IdentifierChar(char c, bool first)
        {
            if (c is '_' or '$' || char.IsLetter(c) ||
                char.GetUnicodeCategory(c) == UnicodeCategory.LetterNumber) return true;
            return !first && (char.GetUnicodeCategory(c) is UnicodeCategory.NonSpacingMark or
                UnicodeCategory.SpacingCombiningMark or UnicodeCategory.DecimalDigitNumber or UnicodeCategory.ConnectorPunctuation
                || c is '\u200C' or '\u200D');
        }

        private string Quoted()
        {
            char quote = Current;
            index++;
            var value = new StringBuilder();
            while (!End)
            {
                char c = source[index++];
                if (c == quote)
                {
                    string result = value.ToString();
                    // A lone UTF-16 surrogate must not silently become a replacement character.
                    for (int i = 0; i < result.Length; i++)
                    {
                        if (!char.IsSurrogate(result[i])) continue;
                        if (!char.IsHighSurrogate(result[i]) || i + 1 == result.Length ||
                            !char.IsLowSurrogate(result[i + 1])) throw new UnsupportedSyntax();
                        i++;
                    }
                    return result;
                }
                if (LineEnd(c)) throw new FormatException();
                if (c != '\\') { value.Append(c); continue; }
                if (End) throw new FormatException();
                c = source[index++];
                if (LineEnd(c))
                {
                    if (c == '\r') Take('\n');
                    continue;
                }
                if (c == '0')
                {
                    if (!End && char.IsAsciiDigit(Current)) throw new FormatException();
                    value.Append('\0');
                }
                else if (char.IsAsciiDigit(c)) throw new FormatException();
                else value.Append(c switch
                {
                    'b' => '\b', 'f' => '\f', 'n' => '\n', 'r' => '\r', 't' => '\t',
                    'v' => '\v', 'x' => Hex(2), 'u' => Hex(4), _ => c
                });
            }
            throw new FormatException();
        }

        private char Hex(int count)
        {
            if (count > source.Length - index) throw new FormatException();
            for (int i = 0; i < count; i++)
                if (!char.IsAsciiHexDigit(source[index + i])) throw new FormatException();
            if (!ushort.TryParse(source.AsSpan(index, count), NumberStyles.AllowHexSpecifier,
                    CultureInfo.InvariantCulture, out ushort code)) throw new FormatException();
            index += count;
            return (char)code;
        }

        private static string Number(string token)
        {
            bool negative = token.StartsWith('-');
            string digits = token.TrimStart('+', '-');
            if (token.Length - digits.Length > 1 || digits.Length == 0) throw new FormatException();
            if (digits.StartsWith("0x", StringComparison.OrdinalIgnoreCase))
            {
                if (digits.Length == 2 || !BigInteger.TryParse("0" + digits[2..], NumberStyles.AllowHexSpecifier,
                    CultureInfo.InvariantCulture, out BigInteger hex)) throw new FormatException();
                return (negative ? -hex : hex).ToString(CultureInfo.InvariantCulture);
            }
            if (!Regex.IsMatch(digits, @"\A(?:0|[1-9][0-9]*)(?:\.[0-9]*)?(?:[eE][+-]?[0-9]+)?\z|\A\.[0-9]+(?:[eE][+-]?[0-9]+)?\z",
                RegexOptions.CultureInvariant | RegexOptions.NonBacktracking)) throw new FormatException();
            if (digits.StartsWith('.')) digits = "0" + digits;
            int exponent = digits.IndexOfAny(['e', 'E']);
            int point = digits.IndexOf('.');
            if (point >= 0 && point + 1 == (exponent < 0 ? digits.Length : exponent))
                digits = digits.Insert(point + 1, "0");
            return (negative ? "-" : "") + digits;
        }
    }
}
