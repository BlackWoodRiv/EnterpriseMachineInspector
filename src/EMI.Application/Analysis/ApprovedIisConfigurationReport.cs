using EMI.Domain;

namespace EMI.Application.Analysis;

public readonly record struct SuppliedIisObservation<T>(Guid Scope, Guid Snapshot, Guid ServerReference,
    DateTimeOffset ObservedAt, T Evidence) where T : struct;
public readonly record struct SuppliedIisEffectiveRead(IisConfigurationRead Read, IisConfigurationSource Source);

/// <summary>Projects supplied IIS role, declared source and local effective-read evidence independently.
/// This is not a native IIS configuration reader and does not resolve or access shared configuration.</summary>
public static class ApprovedIisConfigurationReport
{
    private const string Entity = "iis.approvedLocalConfiguration";
    private const string RoleSource = "Approved supplied IIS role observation";
    private const string DeclarationSource = "Approved supplied IIS configuration declaration";
    private const string EffectiveSource = "Independent approved supplied local IIS effective-read observation";
    private const string CoverageText = "Supplied IIS role and local configuration evidence only. No configuration file access, shared provider, site activation or endpoint health check.";

    public static Collection Project(Guid scope, Guid snapshot, Guid serverReference, DateTimeOffset asOf,
        SuppliedIisObservation<IisInstallationEvidence>? role,
        SuppliedIisObservation<IisConfigurationSource>? declaration,
        SuppliedIisObservation<SuppliedIisEffectiveRead>? effective, DateTimeOffset? notBefore = null)
    {
        if (scope == Guid.Empty || snapshot == Guid.Empty || serverReference == Guid.Empty || asOf == default ||
            notBefore == DateTimeOffset.MinValue || notBefore > asOf)
            return new(RunStatus.Partial, CoverageText, [], "IisConfigurationScopeNotApproved");

        DateTimeOffset reportAt = asOf.ToUniversalTime();
        var rows = new List<Observation>();
        string roleGate = Gate(role, Enum.IsDefined);
        string declarationGate = Gate(declaration, Enum.IsDefined);
        string effectiveGate = Gate(effective, value => Enum.IsDefined(value.Read) && Enum.IsDefined(value.Source) &&
            (value.Read == IisConfigurationRead.Readable || value.Source == IisConfigurationSource.Unknown));

        if (effectiveGate == "Accepted" && effective!.Value.Evidence.Source == IisConfigurationSource.Shared)
            effectiveGate = "SharedOutOfScope";

        var installed = roleGate == "Accepted" ? role!.Value.Evidence : IisInstallationEvidence.Unknown;
        var declared = declarationGate == "Accepted" ? declaration!.Value.Evidence : IisConfigurationSource.Unknown;
        var read = effectiveGate == "Accepted" ? effective!.Value.Evidence :
            new SuppliedIisEffectiveRead(IisConfigurationRead.Unobserved, IisConfigurationSource.Unknown);
        Add("roleEvidence", roleGate == "Accepted" ? installed.ToString() : roleGate, RoleSource, At(role, roleGate), "Observed");
        Add("declaredConfigurationSource", declarationGate == "Accepted" ? declared.ToString() : declarationGate,
            DeclarationSource, At(declaration, declarationGate), "Configured");
        Add("localEffectiveReadEvidence", effectiveGate == "Accepted" ? read.Read.ToString() : effectiveGate,
            EffectiveSource, At(effective, effectiveGate), "Observed");
        if (effectiveGate == "Accepted" && read.Read == IisConfigurationRead.Readable)
            Add("observedEffectiveSource", read.Source.ToString(), EffectiveSource, At(effective, effectiveGate), "Observed");

        var comparableTimes = new[] { (roleGate, role?.ObservedAt), (declarationGate, declaration?.ObservedAt),
            (effectiveGate, effective?.ObservedAt) }
            .Where(item => item.Item1 == "Accepted" && item.Item2.HasValue).Select(item => item.Item2!.Value).ToArray();
        var normalized = IisConfigurationEvidence.Classify(new(installed, declared, read.Read, read.Source));
        string summary = effectiveGate == "SharedOutOfScope" ? "SharedEffectiveConfigurationOutOfScope" :
            new[] {roleGate, declarationGate, effectiveGate}.Any(gate => gate is "InvalidEvidence" or "ScopeMismatch") ?
                "IncompatibleEvidence" :
            new[] {roleGate, declarationGate, effectiveGate}.Contains("OutsideCaptureWindow") ? "OutsideCaptureWindow" :
            comparableTimes.Length > 1 && comparableTimes.Max() - comparableTimes.Min() > TimeSpan.FromMinutes(10) ?
                "OutsideComparisonWindow" :
            normalized == IisConfigurationOutcome.EffectiveLocal && installed != IisInstallationEvidence.Installed ?
                "LocalEffectiveReadWithUnconfirmedRole" : normalized.ToString();
        Add("configurationEvidenceOutcome", summary, "Scoped supplied IIS evidence comparison", reportAt, "Inferred");

        bool complete = (summary == "EffectiveLocal" && declared == IisConfigurationSource.Local) ||
            (summary == "NotInstalled" && effectiveGate == "NotCollected" && declarationGate == "NotCollected");
        return new(complete ? RunStatus.Success : RunStatus.Partial, CoverageText, rows.AsReadOnly());

        string Gate<T>(SuppliedIisObservation<T>? observation, Func<T, bool> valid) where T : struct
        {
            if (observation is not { } item) return "NotCollected";
            if (item.Scope != scope || item.Snapshot != snapshot || item.ServerReference != serverReference) return "ScopeMismatch";
            if (item.ObservedAt == default || !valid(item.Evidence)) return "InvalidEvidence";
            if (item.ObservedAt < notBefore) return "OutsideCaptureWindow";
            return item.ObservedAt <= asOf ? "Accepted" : "InvalidEvidence";
        }

        DateTimeOffset At<T>(SuppliedIisObservation<T>? observation, string gate) where T : struct =>
            gate == "Accepted" && observation is { } item ? item.ObservedAt.ToUniversalTime() : reportAt;

        void Add(string field, string value, string source, DateTimeOffset at, string evidence) =>
            rows.Add(new(Entity, field, value, source, at, ValueStatus: "Present",
                EvidenceType: evidence, Classification: DataClassification.Restricted));
    }
}
