using System.Text;
using System.Text.Json;

namespace EMI.Application.Analysis;

public enum LogSegmentFormat { W3c, JsonLines, NcsaCommon }
public readonly record struct LogSegmentInput(LogSegmentFormat Format, ReadOnlyMemory<byte> Bytes);
public readonly record struct LogSegmentBudget(int Bytes, int Lines);
public enum LogSegmentLimit { None, Segments, Bytes, Lines }

/// <summary>Counts only; no line, field, source ID, value, timestamp or error detail is retained.</summary>
public readonly record struct LogSegmentSummary(
    int CompletedSegments, int UnsupportedSegments, int LinesExamined,
    int ValidRecords, int MalformedLines, LogSegmentLimit Limit);

/// <summary>Analyzes caller-supplied UTF-8 byte segments; no paths, discovery, decompression or I/O.</summary>
public static class BoundedLogSegmentSummary
{
    public const int MaxSegments = 16;
    public const int MaxBytes = 1024 * 1024;
    public const int MaxLines = 4096;
    public const int MaxLineBytes = 16 * 1024;
    private const int MaxW3cFields = 128;
    private static readonly UTF8Encoding StrictUtf8 = new(false, true);

    /// <summary>
    /// Segments are processed in caller order, without rotation inference or cross-segment header inheritance.
    /// The byte budget reserves a whole segment before inspecting it. Every physical LF/CRLF line, even a header
    /// or malformed line, consumes one line allowance. No raw fields or payloads are exported.
    /// </summary>
    public static LogSegmentSummary Analyze(IReadOnlyList<LogSegmentInput> segments, LogSegmentBudget budget)
    {
        ArgumentNullException.ThrowIfNull(segments);
        if (budget.Bytes is < 1 or > MaxBytes || budget.Lines is < 1 or > MaxLines)
            throw new ArgumentOutOfRangeException(nameof(budget));

        int completed = 0, unsupported = 0, lines = 0, valid = 0, malformed = 0, remaining = budget.Bytes;
        LogSegmentSummary Finish(LogSegmentLimit limit) => new(completed, unsupported, lines, valid, malformed, limit);
        if (segments.Count > MaxSegments)
            return Finish(LogSegmentLimit.Segments);

        foreach (var segment in segments)
        {
            var bytes = segment.Bytes.Span;
            if (bytes.Length > remaining)
                return Finish(LogSegmentLimit.Bytes);
            remaining -= bytes.Length;

            // Explicit format and UTF-8 only; refuse known encodings instead of trying an unsafe fallback.
            if (!Enum.IsDefined(segment.Format) || bytes.StartsWith(new byte[] { 0xff, 0xfe }) ||
                bytes.StartsWith(new byte[] { 0xfe, 0xff }) || bytes.StartsWith(new byte[] { 0, 0, 0xfe, 0xff }))
            {
                unsupported++;
                continue;
            }

            // Tolerate one UTF-8 BOM at the start of an independently supplied segment.
            if (bytes.StartsWith(new byte[] { 0xef, 0xbb, 0xbf }))
                bytes = bytes[3..];
            int fields = 0;
            while (!bytes.IsEmpty)
            {
                if (lines == budget.Lines)
                    return Finish(LogSegmentLimit.Lines);
                lines++;
                int delimiter = bytes.IndexOf((byte)'\n');
                var line = delimiter < 0 ? bytes : bytes[..delimiter];
                bytes = delimiter < 0 ? [] : bytes[(delimiter + 1)..];
                bool exceedsLineLimit = line.Length > MaxLineBytes;
                line = TrimLine(line);
                bool w3c = segment.Format == LogSegmentFormat.W3c;
                bool header = w3c && line.StartsWith("#Fields:"u8);
                if (exceedsLineLimit || !IsUtf8(line) || line.Contains((byte)0))
                {
                    if (header) fields = 0;
                    malformed++;
                    continue;
                }
                if (line.IsEmpty)
                    continue;
                if (header)
                {
                    fields = HeaderFields(line[8..]);
                    if (fields == 0) malformed++;
                    continue;
                }
                if (w3c && line[0] == '#')
                    continue;

                bool good = segment.Format switch
                {
                    LogSegmentFormat.W3c => fields > 0 && CountDataFields(line) == fields,
                    LogSegmentFormat.JsonLines => IsJsonObject(line),
                    LogSegmentFormat.NcsaCommon => NcsaCommonLogLine.IsRecord(line),
                    _ => false
                };
                if (good) valid++;
                else malformed++;
            }
            completed++;
        }
        return Finish(LogSegmentLimit.None);
    }

    private static bool IsUtf8(ReadOnlySpan<byte> line)
    {
        try { _ = StrictUtf8.GetCharCount(line); return true; }
        catch (DecoderFallbackException) { return false; }
    }

    private static bool IsJsonObject(ReadOnlySpan<byte> line)
    {
        try
        {
            var reader = new Utf8JsonReader(line, new JsonReaderOptions { MaxDepth = 16 });
            if (!reader.Read() || reader.TokenType != JsonTokenType.StartObject)
                return false;
            while (reader.Read()) { }
            return reader.TokenType == JsonTokenType.EndObject;
        }
        catch (JsonException) { return false; }
    }

    private static int HeaderFields(ReadOnlySpan<byte> line)
    {
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        while (!line.IsEmpty)
        {
            var field = TakeField(ref line);
            if (field.IsEmpty)
                break;
            if (field.Length > 64 || seen.Count == MaxW3cFields)
                return 0;
            foreach (byte value in field)
                if (!char.IsAsciiLetterOrDigit((char)value) && value is not ((byte)'_' or (byte)'-' or (byte)'.' or (byte)'(' or (byte)')'))
                    return 0;
            if (!seen.Add(Encoding.ASCII.GetString(field)))
                return 0;
        }
        return seen.Count;
    }

    private static int CountDataFields(ReadOnlySpan<byte> line)
    {
        int count = 0;
        while (!line.IsEmpty && !TakeField(ref line).IsEmpty)
            if (++count > MaxW3cFields) break;
        return count;
    }

    private static ReadOnlySpan<byte> TakeField(ref ReadOnlySpan<byte> line)
    {
        while (!line.IsEmpty && IsSeparator(line[0])) line = line[1..];
        int i = 0;
        while (i < line.Length && !IsSeparator(line[i])) i++;
        var field = line[..i];
        line = line[i..];
        return field;
    }

    private static ReadOnlySpan<byte> TrimLine(ReadOnlySpan<byte> line)
    {
        if (!line.IsEmpty && line[^1] == '\r') line = line[..^1];
        while (!line.IsEmpty && IsSeparator(line[0])) line = line[1..];
        while (!line.IsEmpty && IsSeparator(line[^1])) line = line[..^1];
        return line;
    }

    private static bool IsSeparator(byte value) => value is (byte)' ' or (byte)'\t';
}
