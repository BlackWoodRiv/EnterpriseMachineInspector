using System.Globalization;
using EMI.Domain;

namespace EMI.Application.Analysis;

public enum SuppliedSoftwareEvidenceSource { PackageManifest, UninstallRegistration, NonRegistryRuntimeLayout }
public enum SuppliedSoftwareCoverage { Complete, Partial, AccessDenied, Unavailable }
public enum SuppliedSoftwareArchitecture { X86, X64, Arm64, Neutral }
public enum SuppliedPackageIdentityKind { MsixPackageFamily, MsiProduct, PortableManifest }

public readonly record struct SuppliedSoftwareEvidence(Guid Scope, Guid Snapshot, Guid PackageReference,
    SuppliedSoftwareEvidenceSource Source, DateTimeOffset ObservedAt, SuppliedSoftwareCoverage Coverage,
    SuppliedSoftwareArchitecture? Architecture = null, SuppliedPackageIdentityKind? IdentityKind = null);

/// <summary>Projects already-supplied, normalized software evidence. References are correlated only within
/// one approved scope and snapshot; registration is never a substitute for application or runtime architecture.</summary>
public static class ApprovedSoftwareArchitectureReport
{
    private const int MaximumPackages = 64, MaximumEvidence = 384;
    private static readonly SuppliedSoftwareEvidenceSource[] Sources = Enum.GetValues<SuppliedSoftwareEvidenceSource>();
    private const string ScopeText = "Approved supplied package and runtime evidence only. No installation, runtime execution, path discovery or inferred installation state.";

    public static Collection Project(Guid scope, Guid snapshot, DateTimeOffset asOf,
        IReadOnlyList<Guid> approvedPackages, IReadOnlyList<SuppliedSoftwareEvidence> input)
    {
        ArgumentNullException.ThrowIfNull(approvedPackages);
        ArgumentNullException.ThrowIfNull(input);
        if (scope == Guid.Empty || snapshot == Guid.Empty || asOf == default ||
            approvedPackages.Count is 0 or > MaximumPackages || input.Count > MaximumEvidence ||
            approvedPackages.Contains(Guid.Empty) || approvedPackages.Distinct().Count() != approvedPackages.Count)
            return new(RunStatus.Partial, ScopeText, [], "SoftwareArchitectureScopeOrLimit");

        DateTimeOffset reportAt = asOf.ToUniversalTime();
        var rows = new List<Observation>();
        var approved = approvedPackages.ToHashSet();
        var evidence = input.Where(e => e.Scope == scope && e.Snapshot == snapshot && approved.Contains(e.PackageReference))
            .ToLookup(e => (e.PackageReference, e.Source));
        bool complete = evidence.All(g => Enum.IsDefined(g.Key.Source));
        if (!complete) Add("software.approvedPackages", "sourceCoverage", "UnsupportedSource", null, reportAt);

        for (int i = 0; i < approvedPackages.Count; i++)
        {
            string package = "software.approvedPackage:" + (i + 1).ToString(CultureInfo.InvariantCulture);
            foreach (var source in Sources)
            {
                string entity = package + "." + source;
                var records = evidence[(approvedPackages[i], source)].Distinct().Take(2).ToArray();
                var item = records.Length == 1 ? records[0] : default;
                string state = records.Length switch
                {
                    0 => "NotCollected",
                    2 => "Ambiguous",
                    _ when !Valid(item, asOf) => "InvalidEvidence",
                    _ => item.Coverage.ToString()
                };
                bool readable = state is "Complete" or "Partial";
                DateTimeOffset at = records.Length == 1 && state != "InvalidEvidence"
                    ? item.ObservedAt.ToUniversalTime() : reportAt;
                Add(entity, "sourceCoverage", state, source, at);
                if (readable && source == SuppliedSoftwareEvidenceSource.PackageManifest)
                {
                    Add(entity, "packageIdentityKind", item.IdentityKind?.ToString(), source, at);
                    Add(entity, "applicationArchitecture", item.Architecture?.ToString(), source, at);
                }
                if (readable && source == SuppliedSoftwareEvidenceSource.NonRegistryRuntimeLayout)
                    Add(entity, "runtimeArchitecture", item.Architecture?.ToString(), source, at);
                if (readable && source == SuppliedSoftwareEvidenceSource.UninstallRegistration)
                    Add(entity, "registrationEvidence", "SuppliedDeclaration", source, at);
                complete &= state == "Complete";
            }
        }

        return new(complete ? RunStatus.Success : RunStatus.Partial, ScopeText, rows.AsReadOnly());

        void Add(string group, string field, string? value, SuppliedSoftwareEvidenceSource? source, DateTimeOffset at) =>
            rows.Add(new(group, field, value, source switch
            {
                SuppliedSoftwareEvidenceSource.PackageManifest => "Approved supplied package identity and architecture manifest",
                SuppliedSoftwareEvidenceSource.UninstallRegistration => "Separate approved supplied uninstall registration",
                SuppliedSoftwareEvidenceSource.NonRegistryRuntimeLayout => "Approved supplied non-registry runtime layout descriptor",
                _ => "Approved supplied software evidence"
            }, at, ValueStatus: value is null ? "NotCollected" : "Present",
                EvidenceType: "Configured", Classification: DataClassification.Restricted));
    }

    private static bool Valid(SuppliedSoftwareEvidence item, DateTimeOffset asOf)
    {
        if (item.ObservedAt == default || item.ObservedAt > asOf || !Enum.IsDefined(item.Coverage) ||
            (item.Architecture is { } architecture && !Enum.IsDefined(architecture)) ||
            (item.IdentityKind is { } identity && !Enum.IsDefined(identity)))
            return false;
        if (item.Coverage is SuppliedSoftwareCoverage.AccessDenied or SuppliedSoftwareCoverage.Unavailable)
            return item.Architecture is null && item.IdentityKind is null;
        return item.Source switch
        {
            SuppliedSoftwareEvidenceSource.PackageManifest =>
                item.Coverage != SuppliedSoftwareCoverage.Complete ||
                (item.Architecture.HasValue && item.IdentityKind.HasValue),
            SuppliedSoftwareEvidenceSource.UninstallRegistration => item.Architecture is null && item.IdentityKind is null,
            SuppliedSoftwareEvidenceSource.NonRegistryRuntimeLayout =>
                item.IdentityKind is null && item.Architecture != SuppliedSoftwareArchitecture.Neutral &&
                (item.Coverage != SuppliedSoftwareCoverage.Complete || item.Architecture.HasValue),
            _ => false
        };
    }
}
