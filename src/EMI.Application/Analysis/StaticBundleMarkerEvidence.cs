using System.Buffers.Binary;
using EMI.Domain;

namespace EMI.Application.Analysis;

public enum StaticBundleState
{
    NoInput, SizeLimitExceeded, UnsupportedImage, MarkerNotObserved, UnbundledAppHostMarker,
    AmbiguousMarker, InvalidHeader, UnsupportedHeader, BundleHeaderIndicated
}

public readonly record struct StaticBundleAssessment(StaticBundleState State, uint? HeaderMajor = null);

/// <summary>Examines bounded, caller-supplied bytes; never loads, extracts or executes the supplied image.</summary>
public static class StaticBundleMarkerEvidence
{
    public const int MaximumImageBytes = 128 * 1024 * 1024;
    private const int MinimumV6HeaderBytes = 12 + 13 + 40;
    private const int MaxReportedFiles = 100_000;
    // The .NET 10 apphost marker definition: dotnet/runtime v10.0.0, HostModel Bundle/Bundler.cs.
    private static readonly byte[] Marker = Convert.FromHexString("8B1202B96A612038727B930214D7A03213F5B9E6EFAE3318EE3B2DCE24B36AAE");

    public static StaticBundleAssessment Inspect(ReadOnlySpan<byte> image)
    {
        if (image.IsEmpty)
            return new(StaticBundleState.NoInput);
        if (image.Length > MaximumImageBytes)
            return new(StaticBundleState.SizeLimitExceeded);
        if (!HasRecognizedHostFormat(image))
            return new(StaticBundleState.UnsupportedImage);

        int markerAt = image.IndexOf(Marker);
        if (markerAt < 0)
            return new(StaticBundleState.MarkerNotObserved);
        if (image[(markerAt + 1)..].IndexOf(Marker) >= 0)
            return new(StaticBundleState.AmbiguousMarker);
        if (markerAt < sizeof(long))
            return new(StaticBundleState.InvalidHeader);

        long offset = BinaryPrimitives.ReadInt64LittleEndian(image[(markerAt - sizeof(long))..]);
        if (offset == 0)
            return new(StaticBundleState.UnbundledAppHostMarker);
        if (offset < markerAt + Marker.Length || offset > image.Length - 12)
            return new(StaticBundleState.InvalidHeader);
        var header = image[(int)offset..];
        uint major = BinaryPrimitives.ReadUInt32LittleEndian(header);
        uint minor = BinaryPrimitives.ReadUInt32LittleEndian(header[4..]);
        if (major != 6 || minor != 0)
            return new(StaticBundleState.UnsupportedHeader);
        int files = BinaryPrimitives.ReadInt32LittleEndian(header[8..]);
        if (header.Length < MinimumV6HeaderBytes || files is <= 0 or > MaxReportedFiles ||
            header[12] != 12 || !ValidId(header.Slice(13, 12)) ||
            files > (header.Length - MinimumV6HeaderBytes) / 27)
            return new(StaticBundleState.InvalidHeader);

        return new(StaticBundleState.BundleHeaderIndicated, major);
    }

    public static Collection Project(ReadOnlySpan<byte> image, DateTimeOffset evidenceAt)
    {
        if (evidenceAt == default)
            throw new ArgumentOutOfRangeException(nameof(evidenceAt));
        var result = Inspect(image);
        const string entity = "application.bundle";
        const string source = "Scoped PE or ELF .NET apphost marker and fixed header evidence";
        const string coverage = "Header indication only; embedded entries, trust and obfuscation are not verified.";
        var at = evidenceAt.ToUniversalTime();
        return new(RunStatus.Partial, coverage,
            [
                new(entity, "bundleHeaderEvidence", result.State.ToString(), source, at,
                    EvidenceType: "Inferred", Classification: DataClassification.Restricted),
                new(entity, "compatibleHeaderMajor", result.HeaderMajor, source, at,
                    ValueStatus: result.HeaderMajor.HasValue ? "Present" : "Unresolved",
                    EvidenceType: "Inferred", Classification: DataClassification.Restricted)
            ]);
    }

    private static bool ValidId(ReadOnlySpan<byte> id)
    {
        foreach (byte value in id)
            if (!char.IsAsciiLetterOrDigit((char)value) && value != (byte)'-' && value != (byte)'_')
                return false;
        return true;
    }

    private static bool HasRecognizedHostFormat(ReadOnlySpan<byte> image)
    {
        if (image.Length >= 64 && image[..4].SequenceEqual(new byte[] { 0x7f, 0x45, 0x4c, 0x46 }))
            return image[4] == 2 && image[5] == 1 && image[6] == 1;
        if (image.Length < 64 || !image[..2].SequenceEqual("MZ"u8))
            return false;
        int pe = BinaryPrimitives.ReadInt32LittleEndian(image[0x3c..]);
        return pe >= 64 && pe <= image.Length - 24 && image.Slice(pe, 4).SequenceEqual("PE\0\0"u8);
    }
}
