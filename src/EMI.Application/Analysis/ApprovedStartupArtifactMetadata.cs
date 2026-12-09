using System.Security.Cryptography;
using EMI.Domain;

namespace EMI.Application.Analysis;

public enum StartupSignerEvidence { SignerObserved, NoSignerObserved }

public sealed record StartupSignerReceipt(Guid Scope, Guid Artifact, ReadOnlyMemory<byte> Sha256,
    StartupSignerEvidence Finding, DateTimeOffset ObservedAt);

public sealed record StartupArtifactDeclaration(Guid Scope, Guid Artifact, DateTimeOffset DeclaredAt,
    string? FileVersion = null, string? ProductVersion = null);

/// <summary>Reports only caller-approved local evidence; never opens paths, loads programs or validates trust.</summary>
public static class ApprovedStartupArtifactMetadata
{
    public static Collection Project(Guid approvedScope, Guid approvedArtifact, StartupArtifactDeclaration declaration,
        ReadOnlyMemory<byte> suppliedImage, StartupSignerReceipt? signer)
    {
        ArgumentNullException.ThrowIfNull(declaration);
        if (approvedScope == Guid.Empty || approvedArtifact == Guid.Empty ||
            approvedScope != declaration.Scope || approvedArtifact != declaration.Artifact ||
            declaration.DeclaredAt == default)
            return new(RunStatus.Partial, "No approved startup artifact evidence.", [], "StartupArtifactNotApproved");

        const string entity = "startup.artifactMetadata";
        const string declarationSource = "Approved startup artifact version declaration";
        const string imageSource = "Static metadata from approved supplied image bytes";
        const string signerSource = "Supplied signer evidence receipt matched to the approved image";
        var at = declaration.DeclaredAt.ToUniversalTime();
        var rows = new List<Observation>();
        bool incomplete = false;
        void Add(string field, object? value, string state, string source, DateTimeOffset when, string kind)
        {
            incomplete |= state is "Unresolved" or "NotCollected";
            rows.Add(new(entity, field, value, source, when, ValueStatus: state, EvidenceType: kind,
                Classification: DataClassification.Restricted));
        }

        void VersionLabel(string field, string? value)
        {
            bool valid = value is { Length: > 0 and <= PeAssemblyMetadata.MaxVersionLength } &&
                char.IsAsciiDigit(value[0]) &&
                value.All(c => char.IsAsciiLetterOrDigit(c) || c is '.' or '+' or '-');
            Add(field, valid ? value : null, valid ? "Present" : value is null ? "NotCollected" : "Unresolved",
                declarationSource, at, "Configured");
        }

        VersionLabel("declaredFileVersion", declaration.FileVersion);
        VersionLabel("declaredProductVersion", declaration.ProductVersion);
        byte[]? image = suppliedImage.Length is > 0 and <= PeAssemblyMetadata.MaxImageBytes ? suppliedImage.ToArray() : null;
        var pe = image is null && !suppliedImage.IsEmpty
            ? new PeAssemblyMetadataResult(PeAssemblyMetadataState.SizeLimitExceeded)
            : PeAssemblyMetadata.Inspect(image);
        Add("imageMetadataCoverage", pe.State.ToString(), "Present", imageSource, at, "Observed");
        Add("assemblyVersion", pe.AssemblyVersion?.ToString(), pe.AssemblyVersion is not null ? "Present" :
            pe.State is PeAssemblyMetadataState.NoManagedMetadata or PeAssemblyMetadataState.ManagedModule ? "Missing" :
            pe.State == PeAssemblyMetadataState.NoInput ? "NotCollected" : "Unresolved", imageSource, at, "Observed");

        bool receiptMatched = image is not null && signer is not null && signer.Scope == approvedScope &&
            signer.Artifact == approvedArtifact && signer.ObservedAt != default && signer.ObservedAt <= at &&
            Enum.IsDefined(signer.Finding) && signer.Sha256.Length == SHA256.HashSizeInBytes &&
            CryptographicOperations.FixedTimeEquals(SHA256.HashData(image), signer.Sha256.Span);
        Add("reportedSignerEvidence", receiptMatched ? signer!.Finding.ToString() : null,
            receiptMatched ? "Present" : signer is null ? "NotCollected" : "Unresolved",
            signerSource, receiptMatched ? signer!.ObservedAt.ToUniversalTime() : at, "Configured");
        return new(incomplete ? RunStatus.Partial : RunStatus.Success,
            "Approved supplied evidence only. A matching receipt does not verify signature validity or trust; no startup entries were executed.",
            rows.AsReadOnly());
    }
}
