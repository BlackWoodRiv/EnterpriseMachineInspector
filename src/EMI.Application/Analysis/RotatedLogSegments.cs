using System.Buffers.Binary;
using System.IO.Compression;
using System.Text;
using EMI.Domain;

namespace EMI.Application.Analysis;

public enum RotatedLogEncoding { Utf8, Utf16LittleEndianWithBom }
public enum RotatedLogCompression { Plain, Gzip }
public readonly record struct RotatedLogBudget(int InputBytes, int ExpandedBytes, int Lines);
public readonly record struct RotatedLogInput(int Ordinal, LogSegmentFormat Format, RotatedLogEncoding Encoding,
    RotatedLogCompression Compression, ReadOnlyMemory<byte> Bytes);

/// <summary>Examines bounded, explicitly supplied rotation segments without touching a filesystem.</summary>
public static class RotatedLogSegments
{
    private static readonly UTF8Encoding StrictUtf8 = new(false, true);
    private static readonly UnicodeEncoding StrictUtf16 = new(false, true, true);

    public static Collection Project(int expectedSegments, IReadOnlyList<RotatedLogInput> supplied,
        RotatedLogBudget budget, DateTimeOffset evidenceAt)
    {
        ArgumentNullException.ThrowIfNull(supplied);
        if (expectedSegments is < 1 or > BoundedLogSegmentSummary.MaxSegments ||
            evidenceAt == default ||
            budget.InputBytes is < 1 or > BoundedLogSegmentSummary.MaxBytes ||
            budget.ExpandedBytes is < 1 or > BoundedLogSegmentSummary.MaxBytes ||
            budget.Lines is < 1 or > BoundedLogSegmentSummary.MaxLines)
            throw new ArgumentOutOfRangeException(nameof(budget));

        const string guidance = "Ordered supplied log segments only. No raw fields, records or archive paths are emitted.";
        if (supplied.Count > BoundedLogSegmentSummary.MaxSegments * 2)
            return new(RunStatus.Partial, guidance, [], "RotationCountLimitExceeded");
        int outside = supplied.Count(item => item.Ordinal < 0 || item.Ordinal >= expectedSegments);
        var groups = supplied.Where(item => item.Ordinal >= 0 && item.Ordinal < expectedSegments).ToLookup(item => item.Ordinal);
        int inputRemaining = budget.InputBytes, expandedRemaining = budget.ExpandedBytes;
        int utf8Remaining = budget.ExpandedBytes, linesRemaining = budget.Lines;
        bool complete = outside == 0;
        var rows = new List<Observation>();
        var at = evidenceAt.ToUniversalTime();
        const string source = "Scoped diagnostic rotation summary";

        for (int ordinal = 0; ordinal < expectedSegments; ordinal++)
        {
            string entity = $"log.rotation.{ordinal}";
            var items = groups[ordinal].Take(2).ToArray();
            LogSegmentSummary? summary = null;
            string state;
            if (items.Length == 0)
                state = "Unobserved";
            else if (items.Length > 1)
                state = "AmbiguousOrdinal";
            else if (items[0].Bytes.Length > inputRemaining)
            {
                inputRemaining = 0;
                state = "InputByteLimitExceeded";
            }
            else
            {
                var item = items[0];
                inputRemaining -= item.Bytes.Length;
                var decoded = Decode(item, expandedRemaining);
                expandedRemaining -= decoded.ExpandedBytes;
                state = decoded.State;
                if (decoded.Bytes is { } bytes)
                {
                    if (bytes.Length > utf8Remaining)
                    {
                        utf8Remaining = 0;
                        state = "NormalizedByteLimitExceeded";
                    }
                    else if (bytes.Length > 0 && linesRemaining == 0)
                        state = "LineBudgetExceeded";
                    else
                    {
                        utf8Remaining -= bytes.Length;
                        summary = BoundedLogSegmentSummary.Analyze([new(item.Format, bytes)],
                            new(Math.Max(bytes.Length, 1), Math.Max(linesRemaining, 1)));
                        linesRemaining = Math.Max(0, linesRemaining - summary.Value.LinesExamined);
                        state = summary.Value switch
                        {
                            { Limit: not LogSegmentLimit.None } => "IncompleteLineBudget",
                            { UnsupportedSegments: > 0 } => "UnsupportedSegment",
                            { MalformedLines: > 0 } => "MalformedRecords",
                            _ => "Observed"
                        };
                    }
                }
            }

            complete &= state == "Observed";
            rows.Add(Field(entity, "segmentCoverage", state));
            rows.Add(Field(entity, "linesExamined", summary?.LinesExamined, "count"));
            rows.Add(Field(entity, "validRecords", summary?.ValidRecords, "count"));
            rows.Add(Field(entity, "malformedLines", summary?.MalformedLines, "count"));
        }
        rows.Add(Field("log.rotation", "outOfScopeOrdinalCount", outside, "count"));
        return new(complete ? RunStatus.Success : RunStatus.Partial, guidance, rows.AsReadOnly());

        Observation Field(string entity, string field, object? value, string? unit = null) =>
            new(entity, field, value, source, at, unit, value is null ? "Unresolved" : "Present", "Inferred",
                Classification: DataClassification.Restricted);
    }

    private static (string State, byte[]? Bytes, int ExpandedBytes) Decode(RotatedLogInput input, int limit)
    {
        if (!Enum.IsDefined(input.Format) || !Enum.IsDefined(input.Encoding) || !Enum.IsDefined(input.Compression))
            return ("UnsupportedMetadata", null, 0);
        ReadOnlySpan<byte> original = input.Bytes.Span;
        byte[] expanded;
        int consumed = 0;
        if (input.Compression == RotatedLogCompression.Plain)
        {
            if (original.Length > limit)
                return ("ExpandedByteLimitExceeded", null, limit);
            expanded = original.ToArray();
            consumed = expanded.Length;
        }
        else
        {
            if (original.Length < 18 || original[0] != 0x1f || original[1] != 0x8b || original[2] != 8)
                return ("InvalidArchive", null, 0);
            try
            {
                using var inputStream = new MemoryStream(original.ToArray(), writable: false);
                using var gzip = new GZipStream(inputStream, CompressionMode.Decompress);
                using var output = new MemoryStream();
                Span<byte> block = stackalloc byte[4096];
                while (true)
                {
                    int read = gzip.Read(block[..Math.Min(block.Length, limit - consumed + 1)]);
                    if (read == 0)
                        break;
                    if (read > limit - consumed)
                        return ("ExpandedByteLimitExceeded", null, limit);
                    output.Write(block[..read]);
                    consumed += read;
                }

                expanded = output.ToArray();
                uint expectedSize = BinaryPrimitives.ReadUInt32LittleEndian(original[^4..]);
                uint expectedCrc = BinaryPrimitives.ReadUInt32LittleEndian(original[^8..]);
                if (expectedSize != (uint)expanded.Length || expectedCrc != Crc32(expanded))
                    return ("InvalidArchive", null, consumed);
            }
            catch (InvalidDataException)
            {
                return ("InvalidArchive", null, consumed);
            }
        }

        try
        {
            if (input.Encoding == RotatedLogEncoding.Utf16LittleEndianWithBom)
            {
                if (!expanded.AsSpan().StartsWith(new byte[] { 0xff, 0xfe }))
                    return ("InvalidEncoding", null, consumed);
                string text = StrictUtf16.GetString(expanded.AsSpan(2));
                int size = StrictUtf8.GetByteCount(text);
                if (size > BoundedLogSegmentSummary.MaxBytes)
                    return ("NormalizedByteLimitExceeded", null, consumed);
                return ("Decoded", StrictUtf8.GetBytes(text), consumed);
            }

            StrictUtf8.GetCharCount(expanded);
            return ("Decoded", expanded, consumed);
        }
        catch (DecoderFallbackException)
        {
            return ("InvalidEncoding", null, consumed);
        }
    }

    private static uint Crc32(ReadOnlySpan<byte> bytes)
    {
        uint crc = uint.MaxValue;
        foreach (byte value in bytes)
        {
            crc ^= value;
            for (int bit = 0; bit < 8; bit++)
                crc = (crc >> 1) ^ ((crc & 1) != 0 ? 0xedb88320u : 0u);
        }
        return ~crc;
    }
}
