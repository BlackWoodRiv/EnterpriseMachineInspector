using System.Globalization;
using System.Xml;
using System.Xml.Linq;
using EMI.Domain;

namespace EMI.Application.Analysis;

public enum MsixManifestStatus { Observed, Partial, Absent, InvalidXml, UnsupportedSchema, Ambiguous, LimitExceeded }
public enum MsixManifestReadStatus { Read, AccessDenied, NotCollected, Unavailable }

public sealed record MsixManifestEvidence(MsixManifestStatus Status, Version? DeclaredVersion = null,
    string? DeclaredArchitecture = null, int? ApplicationDeclarations = null, int? PackageDependencyDeclarations = null)
{
    internal bool ArchitectureDeclared { get; init; }
}

/// <summary>Reads scoped, supplied MSIX manifest bytes and returns only selected declaration metadata.</summary>
public static class MsixManifestSummary
{
    // Microsoft App package manifest Identity and PackageDependency elements.
    // https://learn.microsoft.com/en-us/uwp/schemas/appxpackage/uapmanifestschema/element-f-identity
    private static readonly XNamespace Foundation = "http://schemas.microsoft.com/appx/manifest/foundation/windows10";
    public const int MaximumBytes = 65536;
    public const int MaximumDeclarations = 128;

    /// <summary>Projects already authorized manifest metadata and source coverage into software report observations.</summary>
    public static Collection CreateReport(MsixManifestReadStatus readStatus, ReadOnlyMemory<byte> supplied,
        DateTimeOffset observedAt)
    {
        if (!Enum.IsDefined(readStatus) || (readStatus != MsixManifestReadStatus.Read && !supplied.IsEmpty))
            throw new ArgumentException("Expected a recognized read status consistent with the supplied manifest.", nameof(readStatus));
        var evidence = readStatus == MsixManifestReadStatus.Read ? Inspect(supplied) : null;
        string coverageStatus = readStatus switch
        {
            MsixManifestReadStatus.AccessDenied => "NotAccessible",
            MsixManifestReadStatus.NotCollected => "NotCollected",
            MsixManifestReadStatus.Unavailable => "Unresolved",
            _ => evidence?.Status == MsixManifestStatus.Absent ? "Missing" : "Unresolved"
        };
        string architectureStatus = evidence switch
        {
            { DeclaredArchitecture: not null } => "Present",
            { ApplicationDeclarations: not null, ArchitectureDeclared: false } => "Missing",
            _ => coverageStatus
        };
        var status = readStatus == MsixManifestReadStatus.AccessDenied ? RunStatus.AccessDenied :
            evidence?.Status == MsixManifestStatus.Observed ? RunStatus.Success : RunStatus.Partial;
        return new(status, "Scoped MSIX/AppX manifest declaration evidence.", [
            Field("sourceReadStatus", readStatus.ToString(), "Present", evidenceType: "Observed"),
            Field("manifestStatus", evidence?.Status.ToString(), evidence is null ? coverageStatus : "Present",
                evidenceType: "Inferred"),
            Field("declaredVersion", evidence?.DeclaredVersion?.ToString(),
                evidence?.DeclaredVersion is null ? coverageStatus : "Present"),
            Field("declaredArchitecture", evidence?.DeclaredArchitecture, architectureStatus),
            Field("applicationDeclarations", evidence?.ApplicationDeclarations,
                evidence?.ApplicationDeclarations is null ? coverageStatus : "Present", "count", "Inferred"),
            Field("packageDependencyDeclarations", evidence?.PackageDependencyDeclarations,
                evidence?.PackageDependencyDeclarations is null ? coverageStatus : "Present", "count", "Inferred")
        ]);

        Observation Field(string field, object? value, string valueStatus, string? unit = null,
            string evidenceType = "Configured") =>
            new("software.msixAppxManifest", field, value, "Supplied MSIX/AppX manifest", observedAt,
                unit, valueStatus, evidenceType);
    }

    /// <summary>No packages are opened or executed. Names, path-like values, publishers and dependency IDs are not retained.</summary>
    public static MsixManifestEvidence Inspect(ReadOnlyMemory<byte> supplied)
    {
        if (supplied.IsEmpty)
            return new(MsixManifestStatus.Absent);
        if (supplied.Length > MaximumBytes)
            return new(MsixManifestStatus.LimitExceeded);

        XDocument parsed;
        try
        {
            using var stream = new MemoryStream(supplied.ToArray(), writable: false);
            using var reader = XmlReader.Create(stream, new XmlReaderSettings
            {
                DtdProcessing = DtdProcessing.Prohibit,
                XmlResolver = null,
                MaxCharactersInDocument = MaximumBytes
            });
            parsed = XDocument.Load(reader);
        }
        catch (XmlException)
        {
            return new(MsixManifestStatus.InvalidXml);
        }

        if (parsed.Root is not { } package || package.Name != Foundation + "Package")
            return new(MsixManifestStatus.UnsupportedSchema);
        var identity = package.Elements(Foundation + "Identity").Take(2).ToArray();
        var applications = package.Elements(Foundation + "Applications").Take(2).ToArray();
        var dependencies = package.Elements(Foundation + "Dependencies").Take(2).ToArray();
        if (identity.Length > 1 || applications.Length > 1 || dependencies.Length > 1)
            return new(MsixManifestStatus.Ambiguous);

        int applicationCount = applications.SelectMany(parent => parent.Elements(Foundation + "Application"))
            .Take(MaximumDeclarations + 1).Count();
        int dependencyCount = dependencies.SelectMany(parent => parent.Elements(Foundation + "PackageDependency"))
            .Take(MaximumDeclarations + 1).Count();
        if (applicationCount > MaximumDeclarations || dependencyCount > MaximumDeclarations)
            return new(MsixManifestStatus.LimitExceeded);

        var declaration = identity.SingleOrDefault();
        var version = ReadVersion((string?)declaration?.Attribute("Version"));
        string? rawArchitecture = (string?)declaration?.Attribute("ProcessorArchitecture");
        string? architecture = rawArchitecture is "x86" or "x64" or "arm" or "arm64" or "x86a64" or "neutral"
            ? rawArchitecture : null;
        return new(version is not null && (rawArchitecture is null || architecture is not null)
            ? MsixManifestStatus.Observed : MsixManifestStatus.Partial, version, architecture, applicationCount, dependencyCount)
        {
            ArchitectureDeclared = rawArchitecture is not null
        };
    }

    private static Version? ReadVersion(string? value)
    {
        if (value is not { Length: >= 7 and <= 23 })
            return null;
        var parts = value.Split('.');
        if (parts.Length != 4)
            return null;
        var numbers = new ushort[4];
        for (int i = 0; i < numbers.Length; i++)
            if (!ushort.TryParse(parts[i], NumberStyles.None, CultureInfo.InvariantCulture, out numbers[i]))
                return null;
        return new Version(numbers[0], numbers[1], numbers[2], numbers[3]);
    }
}
