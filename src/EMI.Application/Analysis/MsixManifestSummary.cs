using System.Globalization;
using System.Xml;
using System.Xml.Linq;

namespace EMI.Application.Analysis;

public enum MsixManifestStatus { Observed, Partial, Absent, InvalidXml, UnsupportedSchema, Ambiguous, LimitExceeded }

public sealed record MsixManifestEvidence(MsixManifestStatus Status, Version? DeclaredVersion = null,
    string? DeclaredArchitecture = null, int? ApplicationDeclarations = null, int? PackageDependencyDeclarations = null);

/// <summary>Reads scoped, supplied MSIX manifest bytes and returns only selected declaration metadata.</summary>
public static class MsixManifestSummary
{
    // Microsoft App package manifest Identity and PackageDependency elements.
    // https://learn.microsoft.com/en-us/uwp/schemas/appxpackage/uapmanifestschema/element-f-identity
    private static readonly XNamespace Foundation = "http://schemas.microsoft.com/appx/manifest/foundation/windows10";
    public const int MaximumBytes = 65536;
    public const int MaximumDeclarations = 128;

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
            ? MsixManifestStatus.Observed : MsixManifestStatus.Partial, version, architecture, applicationCount, dependencyCount);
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
