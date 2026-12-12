using EMI.Abstractions;
using EMI.Domain;

namespace EMI.Application.Analysis;

public enum SuppliedFileMetadataCoverage { Observed, AccessDenied, Unsupported, NotCollected }
public enum SuppliedFileAclShape { ExplicitEntriesOnly, IncludesInheritedEntries }
public readonly record struct SuppliedFileIdentity(Guid Volume, Guid Object);
public readonly record struct SuppliedFileParserSample(ConfigurationArtifactFormat Format, ReadOnlyMemory<byte> Bytes);
public sealed record SuppliedFileMetadataFact<T>(Guid Scope, Guid Snapshot, Guid Root, Guid Entry,
    DateTimeOffset CapturedAt, SuppliedFileMetadataCoverage Coverage, T? Value = null) where T : struct;
public sealed record ApprovedFileIdentityScope(Guid Scope, Guid Snapshot, Guid Root, Guid FirstEntry, Guid SecondEntry,
    DateTimeOffset StartsAt, DateTimeOffset ExpiresAt)
{
    /// <summary>Separate opt-in and per-entry bound for supplied hash evidence; null keeps it disabled.</summary>
    public long? SuppliedHashByteLimit { get; init; }
    public int? SuppliedParserByteLimit { get; init; }
}
public readonly record struct SuppliedFileIdentityInputs(
    SuppliedFileMetadataFact<SuppliedFileIdentity>? FirstIdentity = null,
    SuppliedFileMetadataFact<SuppliedFileIdentity>? SecondIdentity = null,
    SuppliedFileMetadataFact<SuppliedFileAclShape>? FirstAcl = null,
    SuppliedFileMetadataFact<SuppliedFileAclShape>? SecondAcl = null)
{
    public SuppliedFileMetadataFact<SuppliedFileHashSample>? FirstHash { get; init; }
    public SuppliedFileMetadataFact<SuppliedFileHashSample>? SecondHash { get; init; }
    public SuppliedFileMetadataFact<SuppliedFileParserSample>? FirstParser { get; init; }
    public SuppliedFileMetadataFact<SuppliedFileParserSample>? SecondParser { get; init; }
}

/// <summary>Compares opaque supplied identity facts, and reports supplied ACL shapes independently.
/// No path, file, ACL, principal, reparse point, or effective right is queried or resolved.</summary>
public sealed class ScopedFileIdentityCollector(ApprovedFileIdentityScope? approval,
    Func<ApprovedFileIdentityScope, CancellationToken, ValueTask<SuppliedFileIdentityInputs>> provider,
    TimeProvider clock) : ICollector
{
    private static readonly TimeSpan MaximumComparisonSkew = TimeSpan.FromMinutes(10);
    private const string Summary = "Approved supplied file identity, ACL shape, and optional hash and parser assessments. The collector does not open files or report paths, supplied bytes, ACL entries, or effective rights.";
    private readonly Func<ApprovedFileIdentityScope, CancellationToken, ValueTask<SuppliedFileIdentityInputs>> read =
        provider ?? throw new ArgumentNullException(nameof(provider));
    private readonly TimeProvider time = clock ?? throw new ArgumentNullException(nameof(clock));

    public CollectorDescriptor Descriptor { get; } = new("19", "File system");

    public async Task<Collection> CollectAsync(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var started = time.GetUtcNow();
        if (approval is not { } allowed || allowed.Scope == Guid.Empty || allowed.Snapshot == Guid.Empty ||
            allowed.Root == Guid.Empty || allowed.FirstEntry == Guid.Empty || allowed.SecondEntry == Guid.Empty ||
            allowed.FirstEntry == allowed.SecondEntry || allowed.StartsAt == default ||
            started < allowed.StartsAt || started >= allowed.ExpiresAt)
            return new(RunStatus.Skipped, Summary, [], "FileIdentityScopeNotApproved");

        bool validHashLimit = allowed.SuppliedHashByteLimit is > 0 and <= SuppliedFileHashAssessment.MaximumSupportedBytes;
        bool validParserLimit = allowed.SuppliedParserByteLimit is > 0 and <= ScopedConfigurationParsing.MaximumSourceBytes;
        var providerScope = allowed with
        {
            SuppliedHashByteLimit = validHashLimit ? allowed.SuppliedHashByteLimit : null,
            SuppliedParserByteLimit = validParserLimit ? allowed.SuppliedParserByteLimit : null
        };
        var supplied = await read(providerScope, cancellationToken).ConfigureAwait(false);
        cancellationToken.ThrowIfCancellationRequested();
        var now = time.GetUtcNow();
        if (now < started || now >= allowed.ExpiresAt)
            return new(RunStatus.Partial, Summary, [], "FileIdentityScopeExpired");

        string first = GetCoverage(supplied.FirstIdentity, allowed.FirstEntry, ValidIdentity);
        string second = GetCoverage(supplied.SecondIdentity, allowed.SecondEntry, ValidIdentity);
        string firstAcl = GetCoverage(supplied.FirstAcl, allowed.FirstEntry, Enum.IsDefined);
        string secondAcl = GetCoverage(supplied.SecondAcl, allowed.SecondEntry, Enum.IsDefined);
        bool hasBoth = first == "Present" && second == "Present";
        string comparison = !hasBoth ? "NotComparable" :
            (supplied.FirstIdentity!.CapturedAt - supplied.SecondIdentity!.CapturedAt).Duration() > MaximumComparisonSkew
                ? "OutsideComparisonWindow" : supplied.FirstIdentity.Value == supplied.SecondIdentity.Value
                    ? "SameSuppliedIdentity" : "DifferentSuppliedIdentity";

        List<Observation> observations = [
            Field("filesystem.approvedEntry.1", "identityCoverage", first, "Supplied file identity", now),
            Field("filesystem.approvedEntry.2", "identityCoverage", second, "Supplied file identity", now),
            Acl("filesystem.approvedEntry.1", supplied.FirstAcl, firstAcl),
            Acl("filesystem.approvedEntry.2", supplied.SecondAcl, secondAcl),
            Field("filesystem.approvedIdentity", "identityComparison", comparison, "Bounded supplied identity comparison", now)
        ];
        if (allowed.SuppliedHashByteLimit is long limit)
        {
            if (!validHashLimit)
            {
                observations.Add(Field("filesystem.approvedHash", "hashComparison", "InvalidHashApproval",
                    "Supplied hash assessment only", now));
            }
            else
            {
                string firstHash = SuppliedFileHashAssessment.Coverage(supplied.FirstHash, allowed.FirstEntry, allowed, now, limit);
                string secondHash = SuppliedFileHashAssessment.Coverage(supplied.SecondHash, allowed.SecondEntry, allowed, now, limit);
                string hashComparison = firstHash != "StableSuppliedDigest" || secondHash != "StableSuppliedDigest"
                    ? "NotComparable"
                    : (supplied.FirstHash!.CapturedAt - supplied.SecondHash!.CapturedAt).Duration() > MaximumComparisonSkew ||
                      (supplied.FirstHash.Value!.Value.After.ObservedAt -
                       supplied.SecondHash.Value!.Value.After.ObservedAt).Duration() > MaximumComparisonSkew
                        ? "OutsideComparisonWindow"
                        : string.Equals(supplied.FirstHash.Value!.Value.Sha256, supplied.SecondHash.Value!.Value.Sha256,
                            StringComparison.OrdinalIgnoreCase) ? "MatchingSuppliedDigests" : "DifferentSuppliedDigests";

                observations.Add(Field("filesystem.approvedEntry.1", "hashCoverage", firstHash, "Supplied hash assessment only", now));
                observations.Add(Field("filesystem.approvedEntry.2", "hashCoverage", secondHash, "Supplied hash assessment only", now));
                observations.Add(Field("filesystem.approvedHash", "hashComparison", hashComparison, "Supplied hash assessment only", now));
            }
        }
        if (allowed.SuppliedParserByteLimit is int parserLimit)
        {
            if (validParserLimit)
            {
                observations.Add(Parser("filesystem.approvedEntry.1", supplied.FirstParser, allowed.FirstEntry, parserLimit));
                observations.Add(Parser("filesystem.approvedEntry.2", supplied.SecondParser, allowed.SecondEntry, parserLimit));
            }
            else
                observations.Add(Field("filesystem.approvedParser", "parserOutcome", null,
                    "Supplied parser assessment only", now, "InvalidParserApproval"));
        }
        return new(RunStatus.Partial, Summary, observations);

        Observation Parser(string entity, SuppliedFileMetadataFact<SuppliedFileParserSample>? fact, Guid entry, int limit)
        {
            string coverage = GetCoverage(fact, entry, sample => Enum.IsDefined(sample.Format));
            if (coverage != "Present" || fact is not { Value: { } sample })
                return Field(entity, "parserOutcome", null, "Supplied parser assessment only", now, coverage);

            var outcome = sample.Bytes.Length > limit ? ConfigurationArtifactStatus.LimitExceeded :
                ScopedConfigurationParsing.InspectSuppliedBytes(sample.Format, sample.Bytes);
            return Field(entity, "parserOutcome", outcome.ToString(), "Supplied parser assessment only", fact.CapturedAt);
        }

        string GetCoverage<T>(SuppliedFileMetadataFact<T>? fact, Guid entry, Func<T, bool> valid) where T : struct => fact switch
        {
            null => "NotCollected",
            _ when fact.Scope != allowed.Scope || fact.Snapshot != allowed.Snapshot ||
                fact.Root != allowed.Root || fact.Entry != entry => "ScopeMismatch",
            _ when fact.CapturedAt < allowed.StartsAt || fact.CapturedAt > now => "OutsideCaptureWindow",
            { Coverage: SuppliedFileMetadataCoverage.Observed, Value: { } value } when valid(value) => "Present",
            { Coverage: SuppliedFileMetadataCoverage.AccessDenied, Value: null } => "NotAccessible",
            { Coverage: SuppliedFileMetadataCoverage.Unsupported, Value: null } => "NotSupported",
            { Coverage: SuppliedFileMetadataCoverage.NotCollected, Value: null } => "NotCollected",
            _ => "InvalidEvidence"
        };

        Observation Acl(string entity, SuppliedFileMetadataFact<SuppliedFileAclShape>? fact, string coverage) =>
            Field(entity, "aclShape", coverage == "Present" ? fact!.Value?.ToString() : null,
                "Supplied ACL shape", coverage == "Present" ? fact!.CapturedAt : now, coverage);

        static Observation Field(string entity, string field, object? value, string source, DateTimeOffset at, string status = "Present") =>
            new(entity, field, value, source, at.ToUniversalTime(), ValueStatus: status,
                EvidenceType: "Inferred", Classification: DataClassification.Restricted);

        static bool ValidIdentity(SuppliedFileIdentity identity) => identity.Volume != Guid.Empty && identity.Object != Guid.Empty;
    }
}
