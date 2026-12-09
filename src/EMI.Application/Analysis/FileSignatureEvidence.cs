namespace EMI.Application.Analysis;

public enum FileSignatureState { Missing, Incomplete, Unknown, Recognized }
public enum BenignFileFormat { Png, Jpeg, Gif, Pdf }

public readonly record struct FileSignatureResult(FileSignatureState State, BenignFileFormat? Format);

/// <summary>Recognizes selected leading markers; this does not validate any file format or content.</summary>
public static class FileSignatureEvidence
{
    public const int MaximumInspectedBytes = 8;

    /// <summary>
    /// Examines no more than eight bytes of supplied evidence. Null means missing;
    /// a supplied proper prefix of a recognized marker (including empty input) means incomplete.
    /// No bytes are retained or returned.
    /// </summary>
    public static FileSignatureResult Classify(ReadOnlyMemory<byte>? evidence)
    {
        if (evidence is not { } supplied)
            return new(FileSignatureState.Missing, null);

        var prefix = supplied.Span[..Math.Min(supplied.Length, MaximumInspectedBytes)];
        ReadOnlySpan<byte> png = [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A];
        ReadOnlySpan<byte> jpeg = [0xFF, 0xD8, 0xFF];
        ReadOnlySpan<byte> gif87 = "GIF87a"u8;
        ReadOnlySpan<byte> gif89 = "GIF89a"u8;
        ReadOnlySpan<byte> pdf = "%PDF-"u8;

        if (prefix.StartsWith(png))
            return new(FileSignatureState.Recognized, BenignFileFormat.Png);
        if (prefix.StartsWith(jpeg))
            return new(FileSignatureState.Recognized, BenignFileFormat.Jpeg);
        if (prefix.StartsWith(gif87) || prefix.StartsWith(gif89))
            return new(FileSignatureState.Recognized, BenignFileFormat.Gif);
        if (prefix.StartsWith(pdf))
            return new(FileSignatureState.Recognized, BenignFileFormat.Pdf);

        return new(png.StartsWith(prefix) || jpeg.StartsWith(prefix) || gif87.StartsWith(prefix) ||
            gif89.StartsWith(prefix) || pdf.StartsWith(prefix) ? FileSignatureState.Incomplete : FileSignatureState.Unknown,
            null);
    }
}
