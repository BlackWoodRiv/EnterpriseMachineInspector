using EMI.Domain;

namespace EMI.Infrastructure.Windows.Collectors;

public sealed partial class WindowsDriverCollector
{
    internal const int MaximumSignedDriverRows = 256;
    private const string SignedEvidenceSource = "Supplied normalized signed-driver record";

    internal sealed record SignedDriverObservation(string ServiceName, SignedDriverMetadata Metadata);
    internal sealed record SignedDriverMetadata(DriverPackageCoverage Coverage, Version? Version = null,
        string? Provider = null, DateOnly? DeclaredDate = null, bool? ReportedSigned = null, string? Signer = null);
    private sealed record SignedDriverMatch(SignedDriverMetadata Metadata, bool Conflicting = false);

    private static Dictionary<string, SignedDriverMatch>? IndexSignedDrivers(
        IReadOnlyList<SignedDriverObservation> evidence, List<Observation> output, DateTimeOffset observedAt,
        CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        int declaredCount = evidence.Count;
        if (declaredCount < 0)
            return Reject("InvalidEvidence");
        if (declaredCount > MaximumSignedDriverRows)
            return Reject("LimitExceeded");
        var index = new Dictionary<string, SignedDriverMatch>(StringComparer.OrdinalIgnoreCase);
        int examined = 0;
        foreach (var row in evidence)
        {
            token.ThrowIfCancellationRequested();
            if (++examined > MaximumSignedDriverRows)
                return Reject("LimitExceeded");
            if (row is not { ServiceName: { Length: > 0 and <= 256 } service, Metadata: not null } ||
                service != service.Trim() || service.Any(char.IsControl) || service.IndexOfAny(['/', '\\']) >= 0)
                return Reject("InvalidEvidence");

            if (!index.TryGetValue(service, out var prior))
                index.Add(service, new(row.Metadata));
            else if (prior.Metadata != row.Metadata)
                index[service] = prior with { Conflicting = true };
        }

        if (examined != declaredCount)
            return Reject("InvalidEvidence");

        AddCoverage(index.Values.Any(match => match.Conflicting) ? "Conflicting" : "Supplied");
        return index;

        Dictionary<string, SignedDriverMatch>? Reject(string status)
        {
            AddCoverage(status);
            return null;
        }

        void AddCoverage(string status) =>
            output.Add(new("localDrivers:coverage", "signedDriverSampleStatus", status, SignedEvidenceSource, observedAt,
                EvidenceType: "Inferred", Classification: DataClassification.Restricted));
    }

    private static void AddSignedDriverEvidence(List<Observation> output, string entity,
        SignedDriverMatch? match, DateTimeOffset observedAt)
    {
        var metadata = match?.Metadata;
        string matchState = match switch
        {
            null => "Unmatched",
            { Conflicting: true } => "Conflicting",
            _ => "Matched"
        };
        Add("signedDriverMatch", matchState, "Present", "Inferred");

        if (match is not { Conflicting: false, Metadata.Coverage: DriverPackageCoverage.Observed })
        {
            string status = matchState == "Unmatched" ? "NotCollected" : "Unresolved";
            if (match is { Conflicting: false, Metadata: { Version: null, Provider: null, DeclaredDate: null,
                ReportedSigned: null, Signer: null } })
                status = metadata!.Coverage switch
                {
                    DriverPackageCoverage.AccessDenied => "NotAccessible",
                    DriverPackageCoverage.NotCollected => "NotCollected",
                    _ => "Unresolved"
                };
            foreach (string field in new[] { "signedDriverProvider", "signedDriverVersion", "signedDriverDeclaredDate",
                "driverReportedSigned", "driverReportedSigner" })
                Add(field, null, status, "NotChecked");
            return;
        }

        bool validProvider = IsValidPublisherLabel(metadata!.Provider);
        bool validDate = metadata.DeclaredDate is { } date && date > DateOnly.MinValue;
        bool signatureConflict = metadata.ReportedSigned == false && metadata.Signer is not null;
        bool validSigner = !signatureConflict && IsValidPublisherLabel(metadata.Signer);
        Add("signedDriverProvider", validProvider ? metadata.Provider : null,
            validProvider ? "Present" : MissingOrUnresolved(metadata.Provider));
        Add("signedDriverVersion", metadata.Version?.ToString(), metadata.Version is null ? "Missing" : "Present");
        Add("signedDriverDeclaredDate", validDate ? metadata.DeclaredDate : null,
            validDate ? "Present" : MissingOrUnresolved(metadata.DeclaredDate));
        Add("driverReportedSigned", signatureConflict ? null : metadata.ReportedSigned,
            signatureConflict ? "Unresolved" : metadata.ReportedSigned.HasValue ? "Present" : "Missing");
        Add("driverReportedSigner", validSigner ? metadata.Signer : null,
            validSigner ? "Present" : MissingOrUnresolved(metadata.Signer));

        void Add(string field, object? value, string status, string evidenceType = "Configured") =>
            output.Add(new(entity, field, value, SignedEvidenceSource, observedAt, ValueStatus: status,
                EvidenceType: value is null ? "NotChecked" : evidenceType, Classification: DataClassification.Restricted));
    }

    private static string MissingOrUnresolved(object? value) => value is null ? "Missing" : "Unresolved";
}
