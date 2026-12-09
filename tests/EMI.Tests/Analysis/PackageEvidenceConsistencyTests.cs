using System.Text.Json;
using EMI.Application.Analysis;

internal static class PackageEvidenceConsistencyTests
{
    public static void Run(Action<bool, string> check)
    {
        CheckStaticAssemblyMetadata(check);

        const PackageDependencyRelationship direct = PackageDependencyRelationship.Direct;
        const PackageDependencyRelationship transitive = PackageDependencyRelationship.Transitive;
        const PackageDependencyRelationship unknown = PackageDependencyRelationship.Unknown;
        var a = Guid.Parse("247a0feb-42f3-4848-bccf-92397390d34b");
        var b = Guid.Parse("956e3194-b535-4029-a724-d5d37b049f6c");
        var source1 = Guid.Parse("5a700256-b148-415a-9b99-abc4fcb28b57");
        var source2 = Guid.Parse("3ec1843a-37ce-401e-81db-d80e418c87cb");
        var source3 = Guid.Parse("1ec1e49b-1e1e-4e31-b326-775e43367fcc");

        static PackageConsistencyCounts Summarize(params PackageRelationshipEvidence?[] rows) =>
            PackageEvidenceConsistency.Summarize(rows);

        check(Summarize(new(a, source1, direct), new(a, source1, transitive)) ==
            new PackageConsistencyCounts(0, 1, 0, 0, 0, 0, 0, 0, false),
            "Opposing declared roles for the same canonical package and provenance conflict");
        var split = Summarize(new(a, source1, direct), new(a, source2, transitive));
        check(split == new PackageConsistencyCounts(2, 0, 0, 1, 0, 0, 0, 0, false),
            "Distinct independent provenances can legitimately report two different relationships");
        check(Summarize(new(a, source1, direct), new(b, source1, transitive)).CrossSourceMixedPackages == 0,
            "Distinct canonical package or version keys never coalesce merely because provenance matches");
        check(Summarize(new(a, source1, direct), new(a, source1, transitive),
                new(a, source2, direct)).CrossSourceMixedPackages == 0
            && Summarize(new(a, source1, direct), new(a, source1, transitive),
                new(a, source2, direct), new(a, source3, transitive)) is
                { ConflictingGroups: 1, CrossSourceMixedPackages: 1 },
            "A conflicting source cannot stand in for independent single-role supporting evidence");
        check(Summarize(new(a, source1, direct), new(a, source1, direct), new(a, source1, unknown),
                new(b, source1, unknown)) is { SingleRoleGroups: 1, UnknownGroups: 1, UnknownRelationshipRows: 2 },
            "Agreement is deduplicated and unknown information does not erase an otherwise known role");
        check(Summarize(new(a, null, direct), new(null, source1, transitive), new(null, null, unknown)) ==
            new PackageConsistencyCounts(0, 0, 0, 0, 2, 2, 1, 0, false),
            "Missing opaque identities or provenances are counted without creating synthetic groups");
        check(Summarize(null, new(Guid.Empty, source1, direct), new(a, Guid.Empty, transitive),
                new(a, source1, (PackageDependencyRelationship)99)) ==
            new PackageConsistencyCounts(0, 0, 0, 0, 0, 0, 0, 4, false),
            "Malformed null, empty key and invalid normalized relationship rows are counted");
        check(Summarize(new(a, source2, transitive), new(a, source1, direct)) == split
            && Summarize() == default, "Results are order-independent and empty input invents no evidence");

        var repeated = new PackageRelationshipEvidence(a, source1, direct);
        check(PackageEvidenceConsistency.Summarize(
                Enumerable.Repeat(repeated, PackageEvidenceCoverage.MaximumEvidenceRows).ToArray()) is
            { SingleRoleGroups: 1, LimitExceeded: false }
            && PackageEvidenceConsistency.Summarize(
                Enumerable.Repeat(repeated, PackageEvidenceCoverage.MaximumEvidenceRows + 1).ToArray()) ==
                new PackageConsistencyCounts(0, 0, 0, 0, 0, 0, 0, 0, true),
            "The exact row cap is accepted and over-limit input yields no partial results");
        string json = JsonSerializer.Serialize(split);
        check(!json.Contains(a.ToString(), StringComparison.OrdinalIgnoreCase)
            && !json.Contains(source1.ToString(), StringComparison.OrdinalIgnoreCase)
            && !json.Contains(source2.ToString(), StringComparison.OrdinalIgnoreCase),
            "Neither package nor provenance keys are present in aggregate serialization");
    }
    private static void CheckStaticAssemblyMetadata(Action<bool, string> check)
    {
        var fixture = typeof(PackageEvidenceConsistencyTests).Assembly;
        byte[] image = File.ReadAllBytes(fixture.Location);
        var actual = PeAssemblyMetadata.Inspect(image, "99.2-beta.1+fixture");
        check(actual is { State: PeAssemblyMetadataState.Assembly, Format: not null, Architecture: not null,
                DeclaredPackageVersion: "99.2-beta.1+fixture" } &&
            actual.AssemblyVersion == fixture.GetName().Version,
            "Approved assembly bytes are inspected statically and package version remains an independent declaration");
        check(PeAssemblyMetadata.Inspect(image).DeclaredPackageVersion is null,
            "An absent package declaration is never inferred from assembly metadata");
        check(PeAssemblyMetadata.Inspect(ReadOnlyMemory<byte>.Empty, "3.1") is
                { State: PeAssemblyMetadataState.NoInput, AssemblyVersion: null, DeclaredPackageVersion: "3.1" } &&
            PeAssemblyMetadata.Inspect(new byte[] { 0x7f, 0x45, 0x4c, 0x46 }) is
                { State: PeAssemblyMetadataState.UnsupportedFormat, AssemblyVersion: null },
            "Missing bytes and unsupported formats are distinct from managed assembly metadata");
        check(PeAssemblyMetadata.Inspect(new byte[] { (byte)'M', (byte)'Z' }) is
                { State: PeAssemblyMetadataState.InvalidImage, Architecture: null, AssemblyVersion: null } &&
            PeAssemblyMetadata.Inspect(new byte[PeAssemblyMetadata.MaxImageBytes + 1]) is
                { State: PeAssemblyMetadataState.SizeLimitExceeded, AssemblyVersion: null },
            "Malformed PE images and oversized supplied input fail closed with distinct reasons");

        // For this synthetic fixture only, remove its managed-directory declaration.
        var withNoClrDirectory = image.ToArray();
        using var stream = new MemoryStream(image, writable: false);
        using var reader = new System.Reflection.PortableExecutable.PEReader(stream);
        var headers = reader.PEHeaders;
        int directory = headers.PEHeaderStartOffset +
            (headers.PEHeader!.Magic == System.Reflection.PortableExecutable.PEMagic.PE32Plus ? 112 : 96);
        withNoClrDirectory.AsSpan(directory + 14 * 8, 8).Clear();
        check(PeAssemblyMetadata.Inspect(withNoClrDirectory, "3.1") is
            { State: PeAssemblyMetadataState.NoManagedMetadata, Format: not null, AssemblyVersion: null,
                DeclaredPackageVersion: "3.1" },
            "A valid PE header without a managed directory does not imply an assembly version");
        bool rejected = false;
        try { _ = PeAssemblyMetadata.Inspect(image, "1.2/private"); }
        catch (ArgumentException) { rejected = true; }
        check(rejected, "Non-version path-like strings cannot be embedded as package declarations");
    }

}
