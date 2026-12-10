using EMI.Domain;

namespace EMI.Application.Analysis;

public enum IisAutoStartDeclarationKind { ExplicitSite, InheritedDefault }

/// <summary>Supplied Boolean declaration for an opaque site. This does not start the site.</summary>
public readonly record struct SuppliedIisAutoStartDeclaration(Guid SiteReference,
    IisAutoStartDeclarationKind Kind, bool Enabled);

/// <summary>Independently supplied effective local observation. No endpoint, path or site name is accepted.</summary>
public readonly record struct SuppliedIisAutoStartRead(Guid SiteReference, IisConfigurationRead Read, bool? Enabled);

internal static class ApprovedIisAutoStartReport
{
    internal static Collection Project(IisConfigurationCollectionScope approval, DateTimeOffset asOf,
        SuppliedIisObservation<SuppliedIisAutoStartDeclaration>? declaration,
        SuppliedIisObservation<SuppliedIisAutoStartRead>? effective, bool localEffectiveReadConfirmed)
    {
        const string coverage = "Supplied IIS auto-start declaration and independent effective setting only; no running-site claim.";
        const string entity = "iis.approvedAutoStart";
        const string configuredSource = "Approved supplied IIS site declaration";
        const string effectiveSource = "Independent approved supplied local IIS setting";
        var rows = new List<Observation>();
        string declaredGate = Gate(declaration, value => value.SiteReference != Guid.Empty && Enum.IsDefined(value.Kind));
        string effectiveGate = Gate(effective, value => value.SiteReference != Guid.Empty && Enum.IsDefined(value.Read) &&
            (value.Read == IisConfigurationRead.Readable) == value.Enabled.HasValue);
        if (effectiveGate == "Accepted" && effective!.Value.Evidence.Read == IisConfigurationRead.Readable &&
            !localEffectiveReadConfirmed)
            effectiveGate = "LocalEffectiveContextUnconfirmed";
        bool hasDeclared = declaredGate == "Accepted";
        bool hasEffective = effectiveGate == "Accepted" && effective!.Value.Evidence.Read == IisConfigurationRead.Readable;

        Add("declarationCoverage", hasDeclared ? declaration!.Value.Evidence.Kind.ToString() : declaredGate,
            configuredSource, hasDeclared ? declaration!.Value.ObservedAt : asOf, "Configured");
        Add("effectiveCoverage", effectiveGate == "Accepted" ? effective!.Value.Evidence.Read.ToString() : effectiveGate,
            effectiveSource, effectiveGate == "Accepted" ? effective!.Value.ObservedAt : asOf, "Observed");

        if (hasDeclared)
            Add("declaredAutoStart", declaration!.Value.Evidence.Enabled, configuredSource, declaration.Value.ObservedAt, "Configured");
        if (hasEffective)
            Add("effectiveAutoStart", effective!.Value.Evidence.Enabled!.Value, effectiveSource, effective.Value.ObservedAt, "Observed");

        string comparison = "NotComparable";
        if (hasDeclared && hasEffective)
        {
            var left = declaration!.Value;
            var right = effective!.Value;
            comparison = left.Evidence.SiteReference != right.Evidence.SiteReference ? "SiteMismatch" :
                (left.ObservedAt - right.ObservedAt).Duration() > TimeSpan.FromMinutes(10) ? "OutsideComparisonWindow" :
                left.Evidence.Enabled != right.Evidence.Enabled ? "SettingMismatch" :
                left.Evidence.Kind == IisAutoStartDeclarationKind.InheritedDefault ? "InheritedDefaultMatchesEffective" :
                "ExplicitDeclarationMatchesEffective";
        }
        Add("autoStartComparison", comparison, "Scoped IIS auto-start comparison", asOf, "Inferred");
        return new(comparison is "InheritedDefaultMatchesEffective" or "ExplicitDeclarationMatchesEffective"
            ? RunStatus.Success : RunStatus.Partial, coverage, rows.AsReadOnly());

        string Gate<T>(SuppliedIisObservation<T>? observation, Func<T, bool> valid) where T : struct
        {
            if (observation is not { } item)
                return "NotCollected";
            if (item.Scope != approval.Scope || item.Snapshot != approval.Snapshot || item.ServerReference != approval.ServerReference)
                return "ScopeMismatch";
            if (item.ObservedAt == default || item.ObservedAt > asOf || !valid(item.Evidence))
                return "InvalidEvidence";
            return item.ObservedAt < approval.StartsAt ? "OutsideCaptureWindow" : "Accepted";
        }

        void Add(string field, object value, string source, DateTimeOffset at, string type) =>
            rows.Add(new(entity, field, value, source, at.ToUniversalTime(),
                EvidenceType: type, Classification: DataClassification.Restricted));
    }
}
