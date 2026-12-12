using EMI.Abstractions;
using EMI.Domain;

namespace EMI.Application.Analysis;

/// <summary>Composes explicitly approved, bounded local posture sources. Recovery values are operator
/// supplied, not a native WinRE query or a recovery-readiness assertion.</summary>
public sealed class ApprovedOsPostureCollector(
    ICollector baseline, ICollector security, ICollector updates, ICollector virtualization,
    DateTimeOffset approvedAt, DateTimeOffset expiresAt, bool? recoveryConfigured,
    RecoveryAvailability? recoveryAvailability, TimeProvider clock) : ICollector
{
    public CollectorDescriptor Descriptor => baseline.Descriptor;

    public async Task<Collection> CollectAsync(CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        var os = await baseline.CollectAsync(token).ConfigureAwait(false);
        if (os.Status is not (RunStatus.Success or RunStatus.Partial))
            return os;

        var rows = new List<Observation>(os.Observations);
        const string coverageEntity = "os.postureCoverage";
        const string coverageSource = "Explicit OS posture scope";
        var started = clock.GetUtcNow();
        if (!Active(started))
            return os with { ErrorCode = os.ErrorCode ?? "OsPostureScopeNotApproved" };

        await Read(security, "security", 16).ConfigureAwait(false);
        await Read(updates, "updates", 4100).ConfigureAwait(false);
        await Read(virtualization, "virtualization", 16).ConfigureAwait(false);
        token.ThrowIfCancellationRequested();
        var at = clock.GetUtcNow();
        if (Active(at))
        {
            // Declarations deliberately have no observed native-state interpretation.
            AddRecovery("declaredRecoveryConfiguration", recoveryConfigured, at);
            AddRecovery("declaredRecoveryAvailability",
                recoveryAvailability is { } value && Enum.IsDefined(value) ? value.ToString() : null, at);
        }
        else
            Coverage("recovery", "OutsideApprovalWindow", at);

        return new(RunStatus.Partial, os.Coverage +
            " Approved local UAC/Secure Boot indicators, bounded CBS inventory and stored WUA history, and process-visible virtualization features. " +
            "Recovery values are operator-declared, not native verification. No remediation, update search, guest inventory or recovery action.",
            rows.AsReadOnly(), os.ErrorCode);

        bool Active(DateTimeOffset now) => approvedAt != default && expiresAt > approvedAt &&
            now >= approvedAt && now < expiresAt && now >= started;

        void Coverage(string field, string value, DateTimeOffset time) =>
            rows.Add(new(coverageEntity, field, value, coverageSource, time.ToUniversalTime(),
                EvidenceType: "Inferred", Classification: DataClassification.Restricted));

        void AddRecovery(string field, object? value, DateTimeOffset time) =>
            rows.Add(new("os.recoveryDeclaration", field, value, "Operator-supplied recovery declaration; not verified",
                time.ToUniversalTime(), ValueStatus: value is null ? "NotCollected" : "Present",
                EvidenceType: value is null ? "NotChecked" : "Configured", Classification: DataClassification.Restricted));

        async Task Read(ICollector provider, string group, int maximum)
        {
            token.ThrowIfCancellationRequested();
            var before = clock.GetUtcNow();
            if (!Active(before))
            {
                Coverage(group, "OutsideApprovalWindow", before);
                return;
            }

            Collection result;
            try { result = await provider.CollectAsync(token).ConfigureAwait(false); }
            catch (UnauthorizedAccessException) { result = new(RunStatus.AccessDenied, "Read denied.", []); }
            catch (Exception ex) when (ex is IOException or NotSupportedException or System.Security.SecurityException)
            { result = new(ex is System.Security.SecurityException ? RunStatus.AccessDenied : RunStatus.Failed, "Provider unavailable.", []); }
            token.ThrowIfCancellationRequested();
            var after = clock.GetUtcNow();
            if (after < before || !Active(after))
            {
                Coverage(group, "OutsideApprovalWindow", after);
                return;
            }
            if (result.Status is not (RunStatus.Success or RunStatus.Partial))
            {
                Coverage(group, result.Status.ToString(), after);
                return;
            }
            if (result.Observations.Count > maximum)
            {
                Coverage(group, "LimitExceeded", after);
                return;
            }
            var bounded = result.Observations.Take(maximum + 1).ToArray();
            if (bounded.Length > maximum || bounded.Length != result.Observations.Count)
            {
                Coverage(group, "LimitExceeded", after);
                return;
            }
            if (bounded.Any(row => row is null || row.ObservedAtUtc < before || row.ObservedAtUtc > after ||
                    !Permitted(group, row)) ||
                bounded.GroupBy(row => (row.Entity, row.Field)).Any(items => items.Count() > 1))
            {
                Coverage(group, "InvalidEvidence", after);
                return;
            }
            Coverage(group, result.Status.ToString(), after);
            rows.AddRange(bounded.Select(row => row with
            { Entity = "os." + row.Entity, Classification = DataClassification.Restricted }));
        }
    }

    private static bool Permitted(string group, Observation row)
    {
        bool flag = row.Value is null or bool;
        bool count = row.Value is null or int and >= 0;
        return group switch
        {
            "security" => row.Entity switch
            {
                "uac" => row.Field switch
                {
                    "configuredEnableLua" or "configuredPromptOnSecureDesktop" => flag,
                    "administratorPromptBehaviorCode" => row.Value is null or uint,
                    _ => false
                },
                "secureBoot" => row.Field == "registryReportedEnabled" && flag,
                _ => false
            },
            "virtualization" => row.Entity switch
            {
                "virtualization" => (row.Field is "secondLevelAddressTranslationReported" or
                    "firmwareVirtualizationReported" or "hypervisorPresentReported") && flag,
                "virtualization:coverage" => row.Field == "hypervisorProbeCoverage" &&
                    row.Value is "ObservedBitSet" or "ObservedBitClear" or "NotSupported",
                _ => false
            },
            "updates" when row.Entity == "windowsUpdate.coverage" => row.Field switch
            {
                "installedCoverage" or "historyCoverage" => row.Value is "CompleteSourceSample" or
                    "PartialSourceSample" or "AccessDenied" or "Unavailable",
                "installedUnmappedRows" or "historyUnmappedRows" => count,
                _ => false
            },
            "updates" when row.Entity.StartsWith("windowsUpdate.kb:", StringComparison.Ordinal) =>
                row.Entity.Length <= 27 && uint.TryParse(row.Entity.AsSpan("windowsUpdate.kb:".Length),
                    System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out uint kb) &&
                kb > 0 && (row.Field switch
                {
                    "presentInInstalledInventory" => row.Value is true,
                    "observedHistoryEvents" or "observedSuccessfulInstalls" or "observedSuccessfulRemovals" => count,
                    _ => false
                }),
            _ => false
        };
    }
}
