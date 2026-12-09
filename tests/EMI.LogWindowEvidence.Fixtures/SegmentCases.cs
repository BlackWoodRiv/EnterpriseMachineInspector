using System.Text;
using System.Text.Json;
using EMI.Application.Analysis;

internal static class SegmentCases
{
    internal static void Run(Action<bool, string> check)
    {
        LogSegmentInput Input(LogSegmentFormat format, string value) => new(format, Encoding.UTF8.GetBytes(value));
        LogSegmentSummary Analyze(params LogSegmentInput[] input) => BoundedLogSegmentSummary.Analyze(input, new(20000, 50));
        const string Canary = "synthetic-canary-do-not-retain";
        var first = Input(LogSegmentFormat.W3c,
            "#Version: 1.0\r\n#Fields: date time cs-uri-stem\r\n2026-12-09 00:01:00 /" + Canary + "\r\nmissing\n");
        var rotated = Input(LogSegmentFormat.W3c,
            "without header\n#Fields: date Date\n2026-12-09 00:01:00\n#Fields: time cs(User-Agent)\n01:02:03 probe");
        var logs = Analyze(first, rotated);
        check(logs == new LogSegmentSummary(2, 0, 9, 2, 4, LogSegmentLimit.None),
            "W3C handles mixed newlines and file rotation without inheriting or accepting duplicate headers");
        check(!JsonSerializer.Serialize(logs).Contains(Canary, StringComparison.Ordinal),
            "Only aggregate counters leave the parser");

        var json = Input(LogSegmentFormat.JsonLines,
            "\ufeff{\"flag\":true,\"text\":\"" + Canary + "\"}\n[1]\n{} {}\n{bad}\n\n{}");
        check(Analyze(json) == new LogSegmentSummary(1, 0, 6, 2, 3, LogSegmentLimit.None),
            "JSONL allows a segment UTF-8 BOM and accepts only one complete object per nonblank line");
        var invalidUtf8 = new LogSegmentInput(LogSegmentFormat.JsonLines,
            new byte[] { (byte)'{', 0xff, (byte)'}', (byte)'\n', (byte)'{', (byte)'}' });
        var unsupported = new LogSegmentInput(LogSegmentFormat.W3c, new byte[] { 0xff, 0xfe, 0 });
        check(Analyze(unsupported, invalidUtf8) == new LogSegmentSummary(1, 1, 2, 1, 1, LogSegmentLimit.None),
            "Unsupported encoding and malformed UTF-8 are distinguishable without losing a later valid record");
        var deep = Input(LogSegmentFormat.JsonLines, "{\"x\":" + new string('[', 17) + "0" + new string(']', 17) + "}");
        var longLine = Input(LogSegmentFormat.JsonLines, "{\"x\":\"" + new string('a', BoundedLogSegmentSummary.MaxLineBytes) + "\"}");
        var capped = Analyze(deep, longLine);
        check(capped == new LogSegmentSummary(2, 0, 2, 0, 2, LogSegmentLimit.None),
            "Deep JSON and long records count as malformed without parsing outside limits");
        check(BoundedLogSegmentSummary.Analyze([first, rotated], new(first.Bytes.Length, 10)) is
            { CompletedSegments: 1, LinesExamined: 4, ValidRecords: 1, Limit: LogSegmentLimit.Bytes },
            "A segment that exceeds the byte allowance is never sampled");
        check(BoundedLogSegmentSummary.Analyze([first], new(200, 3)) is
            { CompletedSegments: 0, LinesExamined: 3, ValidRecords: 1, Limit: LogSegmentLimit.Lines },
            "Header lines consume the scan allowance and partial coverage is not complete");
        check(BoundedLogSegmentSummary.Analyze(Enumerable.Repeat(first, 17).ToArray(), new(200, 3)) is
            { CompletedSegments: 0, LinesExamined: 0, Limit: LogSegmentLimit.Segments },
            "Too many segments fail closed before processing");
        check(Analyze(Input(LogSegmentFormat.JsonLines,
                new string(' ', BoundedLogSegmentSummary.MaxLineBytes) + "{}")) is
            { MalformedLines: 1, ValidRecords: 0 },
            "A record cannot evade the physical line cap through whitespace trimming");
        Console.WriteLine("Bounded W3C/JSONL synthetic log segment fixture: 9 checks passed.");
    }
}
