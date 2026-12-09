using System.Reflection.Metadata;
using System.Reflection.PortableExecutable;

namespace EMI.Application.Analysis;

public enum PeAssemblyMetadataState
{
    NoInput, SizeLimitExceeded, UnsupportedFormat, InvalidImage, NoManagedMetadata, ManagedModule, Assembly
}

public sealed record PeAssemblyMetadataResult(
    PeAssemblyMetadataState State, Machine? Architecture = null, PEMagic? Format = null,
    Version? AssemblyVersion = null, string? DeclaredPackageVersion = null);

/// <summary>Reads headers and assembly metadata from explicitly supplied bytes without loading them.</summary>
public static class PeAssemblyMetadata
{
    public const int MaxImageBytes = 8 * 1024 * 1024;
    public const int MaxVersionLength = 96;

    /// <summary>
    /// The package version is an independent caller-supplied declaration, not something inferred
    /// from the binary. Invalid version labels are rejected and missing values stay absent.
    /// This method does not open files, enumerate dependencies or assess executable trust.
    /// </summary>
    public static PeAssemblyMetadataResult Inspect(
        ReadOnlyMemory<byte> suppliedImage, string? declaredPackageVersion = null)
    {
        if (declaredPackageVersion is not null &&
            (declaredPackageVersion.Length is 0 or > MaxVersionLength ||
             !char.IsAsciiDigit(declaredPackageVersion[0]) ||
             !declaredPackageVersion.All(c => char.IsAsciiLetterOrDigit(c) || c is '.' or '+' or '-')))
            throw new ArgumentException("Expected a bounded package version label.", nameof(declaredPackageVersion));

        if (suppliedImage.IsEmpty)
            return new(PeAssemblyMetadataState.NoInput, DeclaredPackageVersion: declaredPackageVersion);
        if (suppliedImage.Length > MaxImageBytes)
            return new(PeAssemblyMetadataState.SizeLimitExceeded, DeclaredPackageVersion: declaredPackageVersion);
        if (suppliedImage.Length < 2 || suppliedImage.Span[0] != (byte)'M' || suppliedImage.Span[1] != (byte)'Z')
            return new(PeAssemblyMetadataState.UnsupportedFormat, DeclaredPackageVersion: declaredPackageVersion);

        try
        {
            using var stream = new MemoryStream(suppliedImage.ToArray(), writable: false);
            using var reader = new PEReader(stream);
            if (reader.PEHeaders.PEHeader is not { } header)
                return new(PeAssemblyMetadataState.InvalidImage, DeclaredPackageVersion: declaredPackageVersion);
            var machine = reader.PEHeaders.CoffHeader.Machine;
            if (!reader.HasMetadata)
                return new(PeAssemblyMetadataState.NoManagedMetadata, machine, header.Magic,
                    DeclaredPackageVersion: declaredPackageVersion);

            var metadata = reader.GetMetadataReader(MetadataReaderOptions.None);
            if (!metadata.IsAssembly)
                return new(PeAssemblyMetadataState.ManagedModule, machine, header.Magic,
                    DeclaredPackageVersion: declaredPackageVersion);

            return new(PeAssemblyMetadataState.Assembly, machine, header.Magic,
                metadata.GetAssemblyDefinition().Version, declaredPackageVersion);
        }
        catch (BadImageFormatException)
        {
            return new(PeAssemblyMetadataState.InvalidImage, DeclaredPackageVersion: declaredPackageVersion);
        }
        catch (IOException)
        {
            return new(PeAssemblyMetadataState.InvalidImage, DeclaredPackageVersion: declaredPackageVersion);
        }
    }
}
