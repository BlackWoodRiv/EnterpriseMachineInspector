using EMI.Domain;

namespace EMI.Application.Analysis;

public enum ScopedFlagProvenance { Unavailable, Configured, Inferred, Verified, Conflicting }

public sealed record ScopedFlagDeclaration(Guid ScopeId, Guid DeclarationEvidenceId,
    bool? ConfiguredValue = null, Guid? SubstitutionToken = null);

public sealed record ScopedFlagBinding(Guid ScopeId, Guid Token, Guid EvidenceId, bool? Value);
public sealed record ScopedFlagVerification(Guid ScopeId, Guid DeclarationEvidenceId, Guid EvidenceId, bool Value);
public readonly record struct ScopedFlagResult(ScopedFlagProvenance Provenance, bool? Value);

/// <summary>Resolves a single typed synthetic flag from explicitly supplied evidence, never actual settings or strings.</summary>
public static class ScopedConfigurationFlagResolution
{
    public const int MaxBindings = 32;

    public static ScopedFlagResult Resolve(ScopedFlagDeclaration declaration,
        IEnumerable<ScopedFlagBinding> approvedBindings, ScopedFlagVerification? verification = null)
    {
        ArgumentNullException.ThrowIfNull(declaration);
        ArgumentNullException.ThrowIfNull(approvedBindings);
        if (declaration.ScopeId == Guid.Empty || declaration.DeclarationEvidenceId == Guid.Empty ||
            declaration.SubstitutionToken == Guid.Empty ||
            (declaration.ConfiguredValue.HasValue && declaration.SubstitutionToken.HasValue))
            throw new ArgumentException("Expected one scoped flag source.", nameof(declaration));

        var matched = new List<ScopedFlagBinding>();
        int seen = 0;
        foreach (var binding in approvedBindings)
        {
            if (++seen > MaxBindings || binding is null || binding.ScopeId != declaration.ScopeId ||
                binding.Token == Guid.Empty || binding.EvidenceId == Guid.Empty)
                throw new ArgumentException("Expected bounded, scoped approved bindings.", nameof(approvedBindings));
            if (binding.Token == declaration.SubstitutionToken)
                matched.Add(binding);
        }

        if (verification is not null &&
            (verification.ScopeId != declaration.ScopeId ||
             verification.DeclarationEvidenceId != declaration.DeclarationEvidenceId ||
             verification.EvidenceId == Guid.Empty || verification.EvidenceId == declaration.DeclarationEvidenceId ||
             matched.Any(item => item.EvidenceId == verification.EvidenceId)))
            throw new ArgumentException("Verification requires separate matching evidence in the same scope.", nameof(verification));

        ScopedFlagResult result;
        if (declaration.ConfiguredValue is { } literal)
            result = new(ScopedFlagProvenance.Configured, literal);
        else if (matched.Count == 0 || matched.Any(item => item.Value is null))
            return new(ScopedFlagProvenance.Unavailable, null);
        else if (matched.Any(item => item.Value != matched[0].Value))
            return new(ScopedFlagProvenance.Conflicting, null);
        else
            result = new(ScopedFlagProvenance.Inferred, matched[0].Value);

        return verification is null ? result :
            verification.Value == result.Value ? new(ScopedFlagProvenance.Verified, result.Value) :
                new(ScopedFlagProvenance.Conflicting, null);
    }

    /// <summary>Exports resolution quality only; even a successfully resolved value is not serialized.</summary>
    public static Collection Project(ScopedFlagDeclaration declaration, IEnumerable<ScopedFlagBinding> approvedBindings,
        ScopedFlagVerification? verification, DateTimeOffset evidenceAt)
    {
        if (evidenceAt == default)
            throw new ArgumentOutOfRangeException(nameof(evidenceAt));
        var result = Resolve(declaration, approvedBindings, verification);
        const string entity = "configuration.flag";
        const string source = "Scoped typed flag resolution";
        const string coverage = "Configured, inferred and verified describe evidence, not exposure of the resolved value.";
        var at = evidenceAt.ToUniversalTime();
        bool resolved = result.Value.HasValue;
        return new(resolved ? RunStatus.Success : RunStatus.Partial, coverage,
            [
                new(entity, "resolutionProvenance", result.Provenance.ToString(), source, at,
                    EvidenceType: "Inferred", Classification: DataClassification.Restricted),
                new(entity, "hasResolvedValue", resolved, source, at,
                    EvidenceType: "Inferred", Classification: DataClassification.Restricted)
            ]);
    }

}
