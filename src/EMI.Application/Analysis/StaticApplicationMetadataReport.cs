using System.Reflection.PortableExecutable;
using EMI.Domain;

namespace EMI.Application.Analysis;

public enum DeclaredApplicationRuntime { DotNet, DotNetFramework, Node, Java, Python, Php }

public sealed record StaticApplicationMetadata(
    string? ApprovedIdentityLabel, string? DeclaredApplicationVersion,
    DeclaredApplicationRuntime? Runtime, string? DeclaredRuntimeVersion);

/// <summary>Combines approved declaration labels and static PE headers, not running-process evidence.</summary>
public static class StaticApplicationMetadataReport
{
    public static Collection Project(StaticApplicationMetadata metadata, ReadOnlyMemory<byte> suppliedImage,
        IReadOnlyList<DeclaredHostingHint> hostingHints, DateTimeOffset evidenceAt)
    {
        ArgumentNullException.ThrowIfNull(metadata);
        ArgumentNullException.ThrowIfNull(hostingHints);
        if (evidenceAt == default)
            throw new ArgumentOutOfRangeException(nameof(evidenceAt));
        var at = evidenceAt.ToUniversalTime();
        const string entity = "application.staticMetadata";
        const string declarations = "Approved static application declarations";
        const string headers = "Supplied PE headers and metadata (not loaded)";
        const string hosting = "Normalized hosting declarations";
        const string coverage = "Static identity, image architecture, hosting and declared runtime; not an observation of a running target.";
        var rows = new List<Observation>();
        bool incomplete = false;

        void Add(string field, object? value, string status, string source, string type = "Configured")
        {
            incomplete |= status is "NotCollected" or "Unresolved" or "Conflicting";
            rows.Add(new(entity, field, value, source, at, ValueStatus: status, EvidenceType: type,
                Classification: DataClassification.Restricted));
        }

        Label("approvedApplicationIdentity", metadata.ApprovedIdentityLabel, IsIdentityLabel, declarations);
        Label("declaredApplicationVersion", metadata.DeclaredApplicationVersion, IsVersion, declarations);
        var image = PeAssemblyMetadata.Inspect(suppliedImage);
        Add("imageMetadataCoverage", image.State.ToString(), "Present", headers, "Observed");
        string? machine = image.Architecture switch
        {
            Machine.I386 => "I386",
            Machine.Amd64 => "AMD64",
            Machine.Arm64 => "ARM64",
            Machine.Arm or Machine.ArmThumb2 => "ARM32",
            Machine.IA64 => "IA64",
            _ => null
        };
        string headerStatus = image.State == PeAssemblyMetadataState.NoInput ? "NotCollected" : "Unresolved";
        Add("imageHeaderMachine", machine, machine is null ? headerStatus : "Present", headers, "Observed");
        Add("assemblyVersion", image.AssemblyVersion?.ToString(),
            image.AssemblyVersion is not null ? "Present" :
                image.State is PeAssemblyMetadataState.NoManagedMetadata or PeAssemblyMetadataState.ManagedModule
                    ? "Missing" : headerStatus, headers, "Observed");

        bool validRuntime = metadata.Runtime is { } family && Enum.IsDefined(family);
        Add("declaredRuntimeFamily", validRuntime ? metadata.Runtime.ToString() : null,
            validRuntime ? "Present" : metadata.Runtime is null ? "NotCollected" : "Unresolved", declarations);
        if (!validRuntime && metadata.DeclaredRuntimeVersion is not null)
            Add("declaredRuntimeVersion", null, "Unresolved", declarations);
        else
            Label("declaredRuntimeVersion", metadata.DeclaredRuntimeVersion, IsVersion, declarations);

        var assessments = ApplicationHostingHints.AssessDeclarations(hostingHints);
        if (assessments is null)
            Add("hostingEvidenceCoverage", "Invalid", "Unresolved", hosting, "Inferred");
        else
        {
            if (assessments.All(item => item.Corroboration == HostingCorroboration.Unknown))
                Add("hostingEvidenceCoverage", "NotCollected", "NotCollected", hosting, "Inferred");
            foreach (var item in assessments)
            {
                string status = item.Corroboration == HostingCorroboration.Contradictory ? "Conflicting" : "Present";
                Add("hosting" + item.Kind, item.Corroboration.ToString(), status, hosting, "Inferred");
            }
        }

        return new(incomplete ? RunStatus.Partial : RunStatus.Success, coverage, rows.AsReadOnly());

        void Label(string field, string? label, Func<string, bool> valid, string source)
        {
            bool accepted = label is not null && valid(label);
            Add(field, accepted ? label : null, accepted ? "Present" : label is null ? "NotCollected" : "Unresolved", source);
        }
    }

    private static bool IsIdentityLabel(string label) =>
        label is { Length: > 0 and <= 64 } && char.IsAsciiLetterOrDigit(label[0]) &&
        label.All(c => char.IsAsciiLetterOrDigit(c) || c is '.' or '-' or '_');

    private static bool IsVersion(string version) =>
        version is { Length: > 0 and <= 64 } && char.IsAsciiDigit(version[0]) &&
        version.All(c => char.IsAsciiLetterOrDigit(c) || c is '.' or '+' or '-');
}
