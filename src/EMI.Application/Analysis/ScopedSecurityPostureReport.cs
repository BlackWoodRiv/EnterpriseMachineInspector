using System.Globalization;
using EMI.Domain;

namespace EMI.Application.Analysis;

internal static class ScopedSecurityPostureReport
{
    internal const string Guidance =
        "Approved supplied security posture metadata only. No live provider checks or policy changes were performed.";

    internal static Collection Project(ApprovedScopedSecurityPosture approval, ScopedSecurityInputs? input,
        DateTimeOffset acceptedAt)
    {
        var rows = new List<Observation>();
        bool complete = true;

        Add(ScopedSecurityChannels.ProviderState, "security.provider.state", "observedState", input?.ProviderState,
            (value, _) => value is ScopedSecurityProviderState.Active or ScopedSecurityProviderState.Inactive or
                ScopedSecurityProviderState.Degraded ? value.ToString() : null);
        Add(ScopedSecurityChannels.EngineVersion, "security.provider.version", "observedEngineVersion", input?.EngineVersion,
            (value, _) => string.Create(CultureInfo.InvariantCulture, $"{value.Major}.{value.Minor}.{value.Build}.{value.Revision}"));
        Add(ScopedSecurityChannels.SignatureTiming, "security.provider.signatures", "signatureAgeMinutesAtCapture", input?.SignatureUpdatedAt,
            (value, capturedAt) => value == default || value > capturedAt ? null :
                (capturedAt - value).Ticks / TimeSpan.TicksPerMinute);
        Add(ScopedSecurityChannels.Tpm, "security.posture.tpm", "tpmPresent", input?.TpmPresent, (value, _) => value);
        Add(ScopedSecurityChannels.BitLocker, "security.posture.bitLocker", "bitLockerProtectionEnabled",
            input?.BitLockerProtection, (value, _) => value);
        Add(ScopedSecurityChannels.Vbs, "security.posture.vbs", "vbsRunning", input?.VbsRunning, (value, _) => value);
        Add(ScopedSecurityChannels.LocalPolicy, "security.policy", "declaredRealtimeProtectionRequired",
            input?.PolicyRequiresRealtimeProtection, (value, _) => value);

        return new(complete ? RunStatus.Success : RunStatus.Partial, Guidance, rows.AsReadOnly());

        void Add<T>(ScopedSecurityChannels channel, string entity, string field, ScopedSecuritySample<T>? sample,
            Func<T, DateTimeOffset, object?> normalize) where T : struct
        {
            if ((approval.Channels & channel) == 0)
                return;

            var coverage = Coverage.Missing;
            object? value = null;
            if (sample is not null)
            {
                var expectedProvider = (channel & ScopedSecurityChannels.Provider) != 0 ? approval.Provider : null;
                if (sample.Scope != approval.Scope || sample.Snapshot != approval.Snapshot || sample.Channel != channel ||
                    sample.Provider != expectedProvider || sample.CapturedAt < approval.StartsAt || sample.CapturedAt > acceptedAt)
                    coverage = Coverage.ScopeMismatch;
                else if (sample is { Status: ScopedSecurityReadStatus.Observed, Value: { } observed })
                {
                    value = normalize(observed, sample.CapturedAt);
                    coverage = value is null ? Coverage.Invalid : Coverage.Available;
                }
                else if (sample.Value is not null)
                    coverage = Coverage.Invalid;
                else
                    coverage = sample.Status switch
                    {
                        ScopedSecurityReadStatus.AccessDenied => Coverage.AccessDenied,
                        ScopedSecurityReadStatus.Unsupported => Coverage.Unsupported,
                        ScopedSecurityReadStatus.Unknown => Coverage.Unknown,
                        _ => Coverage.Invalid
                    };
            }

            Field(entity, "coverage", coverage.ToString(), acceptedAt);
            if (coverage == Coverage.Available)
                Field(entity, field, value!, sample!.CapturedAt, channel switch
                {
                    ScopedSecurityChannels.LocalPolicy => "Configured",
                    ScopedSecurityChannels.SignatureTiming => "Inferred",
                    _ => "Observed"
                }, channel == ScopedSecurityChannels.SignatureTiming ? "minutes" : null);
            else
                complete = false;
        }

        void Field(string entity, string name, object value, DateTimeOffset at, string evidenceType = "Inferred",
            string? unit = null) =>
            rows.Add(new(entity, name, value, "Scoped supplied security evidence", at.ToUniversalTime(),
                Unit: unit, EvidenceType: evidenceType, Classification: DataClassification.Restricted));
    }

    private enum Coverage { Missing, ScopeMismatch, Invalid, AccessDenied, Unsupported, Unknown, Available }
}
