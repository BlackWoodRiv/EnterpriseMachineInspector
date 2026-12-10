using EMI.Domain;

namespace EMI.Application.Analysis;

public enum SuppliedTpmReadStatus { Observed, AccessDenied, Unsupported, NotCollected }
public enum SuppliedTpmSpecificationFamily { Tpm12, Tpm20 }

public readonly record struct SuppliedTpmSample<T>(Guid Scope, Guid Snapshot, DateTimeOffset CapturedAt,
    SuppliedTpmReadStatus Status, T? Value = null) where T : struct;

public readonly record struct SuppliedTpmCapabilities(SuppliedTpmSample<bool>? Readiness = null,
    SuppliedTpmSample<SuppliedTpmSpecificationFamily>? SpecificationFamily = null);

/// <summary>Projects already supplied readiness and specification family, never presence or TPM key material.</summary>
internal static class HardwareTpmEvidenceReport
{
    internal static Collection Project(Guid scope, Guid snapshot, DateTimeOffset start, DateTimeOffset acceptedAt,
        SuppliedTpmCapabilities? input)
    {
        const string guidance = "Supplied TPM capabilities only. No TPM access, presence check, or attestation.";
        const string source = "Supplied scoped TPM capability";
        var rows = new List<Observation>(2);
        Add("reportedReady", input?.Readiness, value => value);
        Add("reportedSpecificationFamily", input?.SpecificationFamily, value => value switch
        {
            SuppliedTpmSpecificationFamily.Tpm12 => "1.2",
            SuppliedTpmSpecificationFamily.Tpm20 => "2.0",
            _ => null
        });
        return new(rows.All(row => row.ValueStatus is "Present" or "NotSupported") ? RunStatus.Success : RunStatus.Partial,
            guidance, rows.AsReadOnly());

        void Add<T>(string field, SuppliedTpmSample<T>? sample, Func<T, object?> normalize) where T : struct
        {
            string status = "NotCollected";
            object? value = null;
            if (sample is { } row)
            {
                if (row.Scope != scope || row.Snapshot != snapshot ||
                    row.CapturedAt < start || row.CapturedAt > acceptedAt)
                    status = "Unresolved";
                else if (row.Status == SuppliedTpmReadStatus.Observed && row.Value is { } observed)
                {
                    value = normalize(observed);
                    status = value is null ? "Unresolved" : "Present";
                }
                else
                    status = row.Value is not null ? "Unresolved" : row.Status switch
                    {
                        SuppliedTpmReadStatus.AccessDenied => "NotAccessible",
                        SuppliedTpmReadStatus.Unsupported => "NotSupported",
                        SuppliedTpmReadStatus.NotCollected => "NotCollected",
                        _ => "Unresolved"
                    };
            }

            rows.Add(new("hardware.approvedTpm", field, value, source,
                (status == "Present" ? sample!.Value.CapturedAt : acceptedAt).ToUniversalTime(),
                ValueStatus: status, EvidenceType: status == "Present" ? "Observed" : "NotChecked",
                Classification: DataClassification.Restricted));
        }
    }
}
