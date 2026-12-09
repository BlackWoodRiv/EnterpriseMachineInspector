using EMI.Application.Analysis;

internal static class FileSignatureEvidenceTests
{
    internal static void Run(Action<bool, string> check)
    {
        static FileSignatureResult Classify(params byte[] bytes) => FileSignatureEvidence.Classify(bytes.AsMemory());

        check(FileSignatureEvidence.Classify(null) is { State: FileSignatureState.Missing, Format: null },
            "Missing signature evidence is not an empty observed prefix");
        check(Classify() is { State: FileSignatureState.Incomplete, Format: null },
            "An empty observed prefix is incomplete");
        check(Classify(0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A) is
            { State: FileSignatureState.Recognized, Format: BenignFileFormat.Png }, "Recognize the PNG marker");
        check(Classify(0xFF, 0xD8, 0xFF) is { State: FileSignatureState.Recognized, Format: BenignFileFormat.Jpeg },
            "Recognize the JPEG marker without decoding content");
        check(Classify("GIF87a"u8.ToArray()).Format == BenignFileFormat.Gif &&
            Classify("GIF89a"u8.ToArray()).Format == BenignFileFormat.Gif, "Recognize both GIF markers");
        check(Classify("%PDF-"u8.ToArray()).Format == BenignFileFormat.Pdf, "Recognize the PDF marker only");
        check(Classify("%PDF"u8.ToArray()) is { State: FileSignatureState.Incomplete, Format: null } &&
            Classify("GIF89"u8.ToArray()) is { State: FileSignatureState.Incomplete, Format: null } &&
            Classify(0xFF, 0xD8) is { State: FileSignatureState.Incomplete, Format: null } &&
            Classify(0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A) is { State: FileSignatureState.Incomplete, Format: null },
            "Truncated matches are not classified as known formats");
        check(Classify("GIF88a"u8.ToArray()) is { State: FileSignatureState.Unknown, Format: null } &&
            Classify("x%PDF-"u8.ToArray()) is { State: FileSignatureState.Unknown, Format: null } &&
            Classify("%PDF!"u8.ToArray()) is { State: FileSignatureState.Unknown, Format: null },
            "Nonmatching and embedded markers are not recognized");
        var extra = new byte[FileSignatureEvidence.MaximumInspectedBytes + 100];
        "GIF89a"u8.CopyTo(extra);
        extra[^1] = 0xFF;
        check(Classify(extra) is { State: FileSignatureState.Recognized, Format: BenignFileFormat.Gif },
            "Only leading marker evidence is used");
    }
}
