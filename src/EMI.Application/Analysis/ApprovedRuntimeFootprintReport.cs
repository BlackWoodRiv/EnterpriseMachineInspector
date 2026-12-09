using EMI.Domain;

namespace EMI.Application.Analysis;

public enum RuntimeFootprintArchitecture { X86, X64, Arm64 }
public enum RuntimeFootprintKind { Sdk, NetCoreRuntime, AspNetCoreRuntime, WindowsDesktopRuntime, Tool }
public enum RuntimeFootprintTool { DotNetCli, MSBuild, DotNetFormat }
public enum RuntimeFootprintCoverage { Complete, Truncated, Denied, Unavailable }
public sealed record RuntimeFootprintApproval(Guid Scope, Guid Root, RuntimeFootprintArchitecture Architecture);
public readonly record struct RuntimeFootprintClaim(Guid Reference, RuntimeFootprintKind Kind, string Version,
    bool MarkerPresent, bool DescriptorPresent, RuntimeFootprintTool? Tool = null);
public readonly record struct RuntimeInstallerClaim(RuntimeFootprintKind Kind, string Version);
public sealed record SuppliedRuntimeFootprint(Guid Scope, Guid Root, RuntimeFootprintArchitecture Architecture,
    DateTimeOffset ObservedAt, RuntimeFootprintCoverage Coverage, IReadOnlyList<RuntimeFootprintClaim> Claims);
public sealed record SuppliedRuntimeInstallerEvidence(Guid Scope, Guid Root, RuntimeFootprintArchitecture Architecture,
    DateTimeOffset ObservedAt, RuntimeFootprintCoverage Coverage, IReadOnlyList<RuntimeInstallerClaim> Claims);

/// <summary>Reports supplied runtime layout evidence and independently scoped registration; no traversal or runtime execution.</summary>
public static class ApprovedRuntimeFootprintReport
{
    private const int MaximumClaims = 256;
    private const string CoverageText = "Approved supplied SDK, runtime and tool footprints. No directory search, runtime launch, installation, or global registration inference.";
    private const string FootprintSource = "Approved supplied local runtime footprint markers";
    private const string InstallerSource = "Separate supplied installer evidence for exact root and architecture";

    public static Collection Project(RuntimeFootprintApproval approval, SuppliedRuntimeFootprint? footprints,
        SuppliedRuntimeInstallerEvidence? installer, DateTimeOffset asOf)
    {
        ArgumentNullException.ThrowIfNull(approval);
        if (approval.Scope == Guid.Empty || approval.Root == Guid.Empty || !Enum.IsDefined(approval.Architecture) || asOf == default)
            return new(RunStatus.Partial, CoverageText, [], "RuntimeFootprintScopeNotApproved");
        var at = asOf.ToUniversalTime();
        const string entity = "runtime.footprint";
        var rows = new List<Observation>();
        string footprintState = footprints is null ? "NotCollected" :
            Validate(footprints.Scope, footprints.Root, footprints.Architecture, footprints.ObservedAt, footprints.Coverage,
                footprints.Claims?.Count);
        string installerState = installer is null ? "NotCollected" :
            Validate(installer.Scope, installer.Root, installer.Architecture, installer.ObservedAt, installer.Coverage,
                installer.Claims?.Count);
        bool observedFootprints = footprintState is "Complete" or "Truncated";
        bool observedRegistrations = installerState is "Complete" or "Truncated";
        if (observedRegistrations && installer!.Claims!.Any(row => !IsRuntimeKind(row.Kind) || !NumericVersion(row.Version)))
        {
            installerState = "InvalidEvidence";
            observedRegistrations = false;
        }
        var registrations = observedRegistrations ? installer!.Claims!.ToHashSet() : [];
        DateTimeOffset footprintAt = observedFootprints ? footprints!.ObservedAt.ToUniversalTime() : at;
        DateTimeOffset installerAt = observedRegistrations ? installer!.ObservedAt.ToUniversalTime() : at;
        bool paired = observedFootprints && observedRegistrations &&
            (footprintAt - installerAt).Duration() <= TimeSpan.FromMinutes(10);
        Add(entity, "footprintCoverage", footprintState, FootprintSource, footprintAt);
        Add(entity, "installerCoverage", installerState, InstallerSource, installerAt);
        Add(entity, "evidencePairing", paired ? "MatchedScopeAndTime" : "NotComparable", InstallerSource, installerAt);
        bool incomplete = footprintState != "Complete" || installerState != "Complete" || !paired;
        if (observedFootprints)
        {
            var claims = footprints!.Claims!;
            var grouped = claims.Where(row => row.Reference != Guid.Empty).GroupBy(row => row.Reference).OrderBy(row => row.Key).ToArray();
            int invalid = claims.Count(item => item.Reference == Guid.Empty);
            incomplete |= invalid != 0;
            Add(entity, "observedFootprintCount", grouped.Length, FootprintSource, footprintAt);
            Add(entity, "invalidReferenceCount", invalid, FootprintSource, footprintAt);
            foreach (var group in grouped)
            {
                string id = entity + ":" + group.Key.ToString("N");
                var descriptors = group.Distinct().Take(2).ToArray();
                if (descriptors.Length != 1 || !ValidClaim(descriptors[0]))
                {
                    Add(id, "footprintState", descriptors.Length > 1 ? "Ambiguous" : "InvalidEvidence", FootprintSource, footprintAt);
                    incomplete = true;
                    continue;
                }
                var claim = descriptors[0];
                bool corroborated = claim.MarkerPresent && claim.DescriptorPresent;
                Add(id, "footprintState", corroborated ? "CorroboratedSuppliedFootprint" : "InsufficientMarkers", FootprintSource, footprintAt);
                Add(id, "runtimeKind", claim.Kind.ToString(), FootprintSource, footprintAt);
                Add(id, "declaredVersion", claim.Version, FootprintSource, footprintAt);
                Add(id, "architecture", approval.Architecture.ToString(), FootprintSource, footprintAt);
                if (claim.Tool is { } tool)
                    Add(id, "knownTool", tool.ToString(), FootprintSource, footprintAt);
                string registration = claim.Kind == RuntimeFootprintKind.Tool ? "NotApplicable" :
                    !corroborated || !paired ? "Unresolved" :
                    registrations.Contains(new(claim.Kind, claim.Version)) ? "MatchingRegistration" :
                    installerState == "Complete" ? "NoMatchingRegistrationInCompleteScope" : "Unresolved";
                incomplete |= !corroborated || registration == "Unresolved";
                Add(id, "registrationState", registration, InstallerSource, installerAt);
            }
        }
        else Add(entity, "observedFootprintCount", null, FootprintSource, footprintAt);
        return new(incomplete ? RunStatus.Partial : RunStatus.Success, CoverageText, rows.AsReadOnly());

        string Validate(Guid scope, Guid root, RuntimeFootprintArchitecture arch, DateTimeOffset observedAt,
            RuntimeFootprintCoverage coverage, int? count)
        {
            if (scope != approval.Scope || root != approval.Root || arch != approval.Architecture)
                return "ScopeMismatch";
            if (observedAt == default || observedAt > asOf || count is null || !Enum.IsDefined(coverage))
                return "InvalidEvidence";
            if (count > MaximumClaims)
                return "LimitExceeded";
            return (coverage is RuntimeFootprintCoverage.Denied or RuntimeFootprintCoverage.Unavailable && count != 0)
                ? "InvalidEvidence" : coverage.ToString();
        }
        void Add(string id, string field, object? value, string source, DateTimeOffset when) =>
            rows.Add(new(id, field, value, source, when, ValueStatus: value is null ? "NotCollected" : "Present",
                Classification: DataClassification.Restricted));
    }

    private static bool IsRuntimeKind(RuntimeFootprintKind kind) => Enum.IsDefined(kind) && kind != RuntimeFootprintKind.Tool;
    private static bool ValidClaim(RuntimeFootprintClaim claim) =>
        Enum.IsDefined(claim.Kind) && NumericVersion(claim.Version) &&
        (claim.Kind == RuntimeFootprintKind.Tool
            ? claim.Tool is { } tool && Enum.IsDefined(tool)
            : claim.Tool is null);
    private static bool NumericVersion(string? value) => value is { Length: > 0 and <= 24 } &&
        value.Count(c => c == '.') == 2 && value.All(c => char.IsAsciiDigit(c) || c == '.') && Version.TryParse(value, out _);
}
