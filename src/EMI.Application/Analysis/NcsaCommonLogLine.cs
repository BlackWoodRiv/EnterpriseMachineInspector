using System.Buffers.Text;
using System.Globalization;

namespace EMI.Application.Analysis;

/// <summary>Recognizes a bounded NCSA Common Log Format record without constructing or keeping field values.</summary>
internal static class NcsaCommonLogLine
{
    internal static bool IsRecord(ReadOnlySpan<byte> line)
    {
        foreach (byte value in line)
            if ((value < 32 && value != (byte)'\t') || value == 127)
                return false;

        for (int field = 0; field < 3; field++)
            if (TakeToken(ref line).IsEmpty)
                return false;

        line = SkipSeparators(line);
        // [dd/MMM/yyyy:HH:mm:ss +hhmm] requires exactly 26 ASCII characters inside brackets.
        if (line.Length < 29 || line[0] != (byte)'[' || line[27] != (byte)']' ||
            !IsSeparator(line[28]) || !ValidTimestamp(line[1..27]))
            return false;

        line = SkipSeparators(line[28..]);
        if (!TakeQuotedRequest(ref line))
            return false;

        var status = TakeToken(ref line);
        if (status.Length != 3 || status[0] is < (byte)'1' or > (byte)'5' ||
            !IsDigit(status[1]) || !IsDigit(status[2]))
            return false;

        var size = TakeToken(ref line);
        if (size.IsEmpty || !SkipSeparators(line).IsEmpty)
            return false;
        if (size.SequenceEqual("-"u8))
            return true;
        foreach (byte value in size)
            if (!IsDigit(value))
                return false;
        return Utf8Parser.TryParse(size, out ulong _, out int consumed) && consumed == size.Length;
    }

    private static bool ValidTimestamp(ReadOnlySpan<byte> timestamp)
    {
        Span<char> formatted = stackalloc char[27];
        for (int index = 0; index < timestamp.Length; index++)
        {
            if (timestamp[index] > 127)
                return false;
            formatted[index < 24 ? index : index + 1] = (char)timestamp[index];
        }
        formatted[24] = ':';
        return DateTimeOffset.TryParseExact(formatted, "dd/MMM/yyyy:HH:mm:ss zzz",
            CultureInfo.InvariantCulture, DateTimeStyles.None, out _);
    }

    private static bool TakeQuotedRequest(ref ReadOnlySpan<byte> line)
    {
        if (line.IsEmpty || line[0] != (byte)'"')
            return false;
        for (int index = 1; index < line.Length; index++)
        {
            if (line[index] == (byte)'"')
            {
                if (index <= 1 || index + 1 >= line.Length || !IsSeparator(line[index + 1]))
                    return false;
                line = line[(index + 1)..];
                return true;
            }

            if (line[index] != (byte)'\\')
                continue;
            if (++index >= line.Length)
                return false;
            if (line[index] is (byte)'\\' or (byte)'"')
                continue;
            if (line[index] == (byte)'x' && index + 2 < line.Length &&
                IsHex(line[index + 1]) && IsHex(line[index + 2]))
            {
                index += 2;
                continue;
            }
            return false;
        }

        return false;
    }

    private static ReadOnlySpan<byte> TakeToken(ref ReadOnlySpan<byte> line)
    {
        line = SkipSeparators(line);
        int length = 0;
        while (length < line.Length && !IsSeparator(line[length]))
            length++;
        var result = line[..length];
        line = line[length..];
        return result;
    }

    private static ReadOnlySpan<byte> SkipSeparators(ReadOnlySpan<byte> line)
    {
        int count = 0;
        while (count < line.Length && IsSeparator(line[count]))
            count++;
        return line[count..];
    }

    private static bool IsSeparator(byte value) => value is (byte)' ' or (byte)'\t';
    private static bool IsDigit(byte value) => value is >= (byte)'0' and <= (byte)'9';
    private static bool IsHex(byte value) => IsDigit(value) ||
        value is >= (byte)'a' and <= (byte)'f' or >= (byte)'A' and <= (byte)'F';
}
