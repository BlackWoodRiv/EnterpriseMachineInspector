using EMI.Abstractions;
using EMI.Domain;

namespace EMI.Application.Analysis;

public enum DriverSignatureSourceCoverage { Observed, AccessDenied, Unsupported, NotCollected }
public enum SuppliedSignatureBinding { MatchesPackage, DoesNotMatchPackage, NoSignatureFound }
public enum SuppliedSignerBinding { MatchesSuppliedSignature, DoesNotMatchSuppliedSignature, NoSignerReported }

public sealed record ApprovedDriverSignatureScope(Guid Scope, Guid Snapshot, Guid Driver, DateTimeOffset StartsAt,
    DateTimeOffset ExpiresAt, bool IncludeProvenance = false);
public sealed record SuppliedDriverSignatureFact<T>(Guid Scope, Guid Snapshot, Guid Driver, DateTimeOffset CapturedAt,
    DriverSignatureSourceCoverage Coverage, T? Value = null) where T : struct;
public readonly record struct SuppliedDriverSignatureInputs(
    SuppliedDriverSignatureFact<bool>? DeclaredSignature = null,
    SuppliedDriverSignatureFact<SuppliedSignatureBinding>? BindingEvidence = null,
    IReadOnlyList<SuppliedDriverProvenance>? Provenance = null)
{
    public SuppliedDriverSignatureFact<SuppliedSignerBinding>? SignerBindingEvidence { get; init; }
    public SuppliedDriverProvenanceSources? ProvenanceSources { get; init; }
}

/// <summary>Reports one scoped driver signature declaration and a supplied binding assessment independently.
/// Does not inspect packages or perform certificate, signature, chain, revocation or trust verification.</summary>
public sealed class ScopedDriverSignatureCollector(ApprovedDriverSignatureScope? approval,
    Func<ApprovedDriverSignatureScope, CancellationToken, ValueTask<SuppliedDriverSignatureInputs>> provider,
    TimeProvider clock) : ICollector
{
    private static readonly TimeSpan MaximumComparisonSkew = TimeSpan.FromMinutes(10);
    private readonly Func<ApprovedDriverSignatureScope, CancellationToken, ValueTask<SuppliedDriverSignatureInputs>> read =
        provider ?? throw new ArgumentNullException(nameof(provider));
    private readonly TimeProvider time = clock ?? throw new ArgumentNullException(nameof(clock));
    private const string Entity = "driver.approvedSignature";
    private const string NoTrustClaim = "Supplied package-signature declaration and binding assessment only. No driver trust or signer identity is established.";

    public CollectorDescriptor Descriptor { get; } = new("26", "Drivers");

    public async Task<Collection> CollectAsync(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var started = time.GetUtcNow();
        if (approval is not { } allowed || allowed.Scope == Guid.Empty || allowed.Snapshot == Guid.Empty ||
            allowed.Driver == Guid.Empty || allowed.StartsAt == default ||
            started < allowed.StartsAt || started >= allowed.ExpiresAt)
            return new(RunStatus.Skipped, NoTrustClaim, [], "DriverSignatureScopeNotApproved");

        var supplied = await read(allowed, cancellationToken).ConfigureAwait(false);
        cancellationToken.ThrowIfCancellationRequested();
        var now = time.GetUtcNow();
        if (now < started || now >= allowed.ExpiresAt)
            return new(RunStatus.Partial, NoTrustClaim, [], "DriverSignatureWindowClosed");

        var declared = supplied.DeclaredSignature;
        var binding = supplied.BindingEvidence;
        var signer = supplied.SignerBindingEvidence;
        string declarationStatus = Status(declared, _ => true);
        string bindingStatus = Status(binding, Enum.IsDefined);
        string signerStatus = Status(signer, Enum.IsDefined);
        bool hasBoth = declarationStatus == "Present" && bindingStatus == "Present";
        string relation = !hasBoth ? "NotComparable" :
            (declared!.CapturedAt - binding!.CapturedAt).Duration() > MaximumComparisonSkew ? "OutsideComparisonWindow" :
            (declared.Value, binding.Value) switch
            {
                (true, SuppliedSignatureBinding.MatchesPackage) => "DeclaredAndBindingMatches",
                (true, SuppliedSignatureBinding.DoesNotMatchPackage) => "DeclaredButBindingDoesNotMatch",
                (true, SuppliedSignatureBinding.NoSignatureFound) => "DeclaredButNoSignatureFound",
                (false, SuppliedSignatureBinding.MatchesPackage or SuppliedSignatureBinding.DoesNotMatchPackage) =>
                    "NotDeclaredButSignatureFound",
                (false, SuppliedSignatureBinding.NoSignatureFound) => "NotDeclaredAndNoSignatureFound",
                _ => "NotComparable"
            };

        var observations = new List<Observation> {
            Value("signatureDeclared", "Supplied package declaration", declarationStatus,
                declared?.Value, declared?.CapturedAt, "Configured"),
            Value("suppliedBindingAssessment", "Independent supplied signature binding assessment", bindingStatus,
                binding?.Value?.ToString(), binding?.CapturedAt, "Observed"),
            Value("suppliedSignerBindingAssessment", "Independent supplied signer-to-signature association assessment", signerStatus,
                signer?.Value?.ToString(), signer?.CapturedAt, "Observed"),
            Coverage("signatureDeclarationCoverage", declarationStatus),
            Coverage("packageBindingCoverage", bindingStatus),
            Coverage("signerBindingCoverage", signerStatus),
            Value("declarationBindingComparison", "Comparison of supplied driver signature sources", "Present",
                relation, now, "Inferred")
        };
        if (allowed.IncludeProvenance)
        {
            var report = supplied.ProvenanceSources is { } sources
                ? ApprovedDriverProvenanceReport.ProjectSources(allowed.Scope, allowed.Snapshot, allowed.StartsAt, now,
                    [allowed.Driver], sources)
                : ApprovedDriverProvenanceReport.Project(allowed.Scope, allowed.Snapshot, allowed.StartsAt, now,
                    [allowed.Driver], supplied.Provenance ?? []);
            observations.Add(Value("metadataComparisonCoverage", "Supplied driver metadata comparison", "Present",
                report.ErrorCode ?? report.Status.ToString(), now, "Inferred"));
            observations.AddRange(report.Observations);
        }

        string coverage = allowed.IncludeProvenance
            ? NoTrustClaim + " Supplied installed and declared metadata have independent comparison coverage."
            : NoTrustClaim;
        cancellationToken.ThrowIfCancellationRequested();
        DateTimeOffset completed = time.GetUtcNow();
        return completed < now || completed >= allowed.ExpiresAt
            ? new(RunStatus.Partial, NoTrustClaim, [], "DriverSignatureWindowClosed")
            : new(RunStatus.Partial, coverage, observations.AsReadOnly());

        Observation Coverage(string field, string status) =>
            Value(field, "Classification of separate supplied signature sources", "Present", status, now, "Inferred");

        string Status<T>(SuppliedDriverSignatureFact<T>? fact, Func<T, bool> valid) where T : struct => fact switch
        {
            null => "NotCollected",
            _ when fact.Scope != allowed.Scope || fact.Snapshot != allowed.Snapshot || fact.Driver != allowed.Driver => "ScopeMismatch",
            _ when fact.CapturedAt < allowed.StartsAt || fact.CapturedAt > now => "OutsideCaptureWindow",
            { Coverage: DriverSignatureSourceCoverage.Observed, Value: { } value } when valid(value) => "Present",
            { Coverage: DriverSignatureSourceCoverage.AccessDenied, Value: null } => "NotAccessible",
            { Coverage: DriverSignatureSourceCoverage.Unsupported, Value: null } => "NotSupported",
            { Coverage: DriverSignatureSourceCoverage.NotCollected, Value: null } => "NotCollected",
            _ => "InvalidEvidence"
        };

        Observation Value(string field, string source, string status, object? value, DateTimeOffset? captured, string type) =>
            new(Entity, field, status == "Present" ? value : null, source,
                (status == "Present" ? captured ?? now : now).ToUniversalTime(), ValueStatus: status,
                EvidenceType: status == "Present" ? type : "NotChecked", Classification: DataClassification.Restricted);
    }
}
