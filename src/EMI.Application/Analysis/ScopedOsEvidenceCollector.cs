using System.Text.Json;
using EMI.Abstractions;
using EMI.Domain;

namespace EMI.Application.Analysis;

public sealed record ApprovedSuppliedOsScope(Guid Scope, Guid Snapshot, DateTimeOffset StartsAt, DateTimeOffset ExpiresAt,
    IReadOnlyList<SupplementalOsSource> SupplementalSources, bool IncludeRecovery, bool IncludeDeviceJoin = false,
    bool IncludeServicing = false, bool IncludeUpdateEvidence = false,
    bool IncludeSecureBoot = false, bool IncludeHypervisor = false, bool IncludeActivation = false);
public sealed record SuppliedOsSupplementalSnapshot(Guid Snapshot, IReadOnlyList<SuppliedSupplementalOsInventory> Samples);
public sealed record SuppliedOsServicingSnapshot(Guid Snapshot, SuppliedWindowsServicingEvidence Evidence);
public sealed record SuppliedOsUpdateSnapshot(Guid Snapshot, WindowsUpdatePolicyClaim? Policy,
    WindowsUpdateOutcomeWindow? Outcomes);
public sealed record SuppliedOsActivationSnapshot(Guid Scope, Guid Snapshot, DateTimeOffset CapturedAt, Collection Licensing);
public enum OsPostureSource { SecureBootRegistry, HypervisorPresentBit }
public enum OsPostureCoverage { NotCollected, AccessDenied, Unsupported, Observed }
public sealed record SuppliedOsPostureFlag(Guid Scope, Guid Snapshot, OsPostureSource Source,
    DateTimeOffset CapturedAt, OsPostureCoverage Coverage, bool? Reported);
public readonly record struct SuppliedOsScanInputs(
    SuppliedOsSupplementalSnapshot? Supplemental = null,
    SuppliedRecoveryObservation<bool>? RecoveryConfiguration = null,
    SuppliedRecoveryObservation<RecoveryAvailability>? RecoveryAvailability = null,
    SuppliedDeviceJoinFlag? DomainJoin = null,
    SuppliedDeviceJoinFlag? CloudDeviceJoin = null,
    SuppliedOsServicingSnapshot? Servicing = null,
    SuppliedOsUpdateSnapshot? Updates = null,
    SuppliedOsPostureFlag? SecureBoot = null,
    SuppliedOsPostureFlag? Hypervisor = null,
    SuppliedOsActivationSnapshot? Activation = null);

/// <summary>Uses already supplied operating-system evidence in a scan. Has no default provider and never invokes recovery.</summary>
public sealed class ScopedOsEvidenceCollector(ApprovedSuppliedOsScope? approval,
    Func<ApprovedSuppliedOsScope, CancellationToken, ValueTask<SuppliedOsScanInputs>> provider,
    TimeProvider clock) : ICollector
{
    private const int MaximumServicingRows = 128;
    private static readonly int SourceCount = Enum.GetValues<SupplementalOsSource>().Length;
    private readonly ApprovedSuppliedOsScope? scope = Freeze(approval);
    private readonly Func<ApprovedSuppliedOsScope, CancellationToken, ValueTask<SuppliedOsScanInputs>> read =
        provider ?? throw new ArgumentNullException(nameof(provider));
    private readonly TimeProvider time = clock ?? throw new ArgumentNullException(nameof(clock));

    public CollectorDescriptor Descriptor { get; } = new("02", "Operating system");

    public async Task<Collection> CollectAsync(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var started = time.GetUtcNow();
        if (scope is not { } approved || started < approved.StartsAt || started >= approved.ExpiresAt)
            return new(RunStatus.Skipped, "An active explicit scope is required for supplied operating-system evidence.",
                [], "OsEvidenceScopeNotApproved");

        var supplied = await read(approved, cancellationToken).ConfigureAwait(false);
        cancellationToken.ThrowIfCancellationRequested();
        var asOf = time.GetUtcNow();
        if (asOf < started || asOf >= approved.ExpiresAt)
            return new(RunStatus.Partial, "The approved operating-system evidence window closed before acceptance.",
                [], "OsEvidenceWindowClosed");

        var rows = new List<Observation>();
        if (approved.SupplementalSources.Count != 0)
        {
            var supplemental = supplied.Supplemental;
            if (supplemental is null)
                Add("supplemental", ApprovedOsSupplementalInventory.Project(approved.Scope, approved.SupplementalSources, [], asOf));
            else if (supplemental.Snapshot != approved.Snapshot)
                Add("supplemental", new(RunStatus.Partial, "The supplemental snapshot did not match the approval.", [],
                    "OsSupplementalSnapshotMismatch"));
            else if (supplemental.Samples is null)
                Add("supplemental", new(RunStatus.Partial, "The supplemental snapshot did not supply a valid source collection.", [],
                    "OsSupplementalInvalid"));
            else if (supplemental.Samples.Count > SourceCount * 2)
                Add("supplemental", new(RunStatus.Partial, "Too many supplemental sources.", [], "OsSupplementalLimit"));
            else
            {
                var bounded = supplemental.Samples.Take(SourceCount * 2 + 1).ToArray();
                if (bounded.Length > SourceCount * 2)
                    Add("supplemental", new(RunStatus.Partial, "Too many supplemental sources.", [], "OsSupplementalLimit"));
                else
                {
                    var permitted = bounded.Where(sample => sample is not null && sample.Scope == approved.Scope &&
                        sample.ObservedAt >= approved.StartsAt && sample.ObservedAt <= asOf &&
                        approved.SupplementalSources.Contains(sample.Source)).ToArray();
                    var report = ApprovedOsSupplementalInventory.Project(approved.Scope, approved.SupplementalSources, permitted, asOf);
                    int rejected = bounded.Length - permitted.Length;
                    if (rejected > 0)
                    {
                        rows.Add(new("os.approvedCoverage", "rejectedSupplementalSampleCount", rejected,
                            "Supplied operating-system source coverage", asOf, Unit: "count", EvidenceType: "Inferred",
                            Classification: DataClassification.Restricted));
                        report = report with { Status = RunStatus.Partial };
                    }
                    Add("supplemental", report);
                }
            }
        }

        if (approved.IncludeRecovery)
            Add("recovery", ApprovedOsRecoveryReport.Project(approved.Scope, approved.Snapshot, approved.StartsAt, asOf,
                supplied.RecoveryConfiguration, supplied.RecoveryAvailability));

        if (approved.IncludeDeviceJoin)
            Add("deviceJoin", ApprovedDeviceJoinReport.Project(approved.Scope, approved.Snapshot, approved.StartsAt, asOf,
                supplied.DomainJoin, supplied.CloudDeviceJoin));

        if (approved.IncludeServicing)
            Add("servicing", ProjectServicing(approved, supplied.Servicing, asOf));
        if (approved.IncludeActivation)
            Add("activation", ProjectActivation(approved, supplied.Activation, asOf));

        if (approved.IncludeUpdateEvidence)
        {
            var updates = supplied.Updates;
            var report = updates is not null && updates.Snapshot != approved.Snapshot
                ? new Collection(RunStatus.Partial, "The supplied update evidence does not match the approved snapshot.",
                    [], "OsUpdateSnapshotMismatch")
                : ApprovedWindowsUpdateSourceReport.Project(approved.Scope, updates?.Policy, updates?.Outcomes,
                    asOf, approved.StartsAt);
            Add("updates", report);
        }

        if (approved.IncludeSecureBoot)
            Add("securityPosture", ProjectPosture(approved, OsPostureSource.SecureBootRegistry, supplied.SecureBoot, asOf));
        if (approved.IncludeHypervisor)
            Add("virtualization", ProjectPosture(approved, OsPostureSource.HypervisorPresentBit, supplied.Hypervisor, asOf));

        return new(RunStatus.Partial, "Approved supplied operating-system evidence only. No live operating-system or recovery query.",
            rows.AsReadOnly());

        void Add(string group, Collection report)
        {
            rows.Add(new("os.approvedCoverage", group, report.Status.ToString(),
                "Supplied operating-system source coverage", asOf, EvidenceType: "Inferred",
                Classification: DataClassification.Restricted));
            if (report.ErrorCode is { } reason)
                rows.Add(new("os.approvedCoverage", group + "Reason", reason,
                    "Supplied operating-system source coverage", asOf, EvidenceType: "Inferred",
                    Classification: DataClassification.Restricted));
            rows.AddRange(report.Observations);
        }
    }

    private static Collection ProjectActivation(ApprovedSuppliedOsScope scope, SuppliedOsActivationSnapshot? supplied,
        DateTimeOffset asOf)
    {
        const int maximumRows = 64;
        var rows = new List<Observation>();
        if (supplied is null)
            return Both("NotCollected", "NotCollected");
        if (supplied.Scope != scope.Scope || supplied.Snapshot != scope.Snapshot)
            return Both("ScopeMismatch", "Unresolved");
        if (supplied.CapturedAt < scope.StartsAt || supplied.CapturedAt > asOf)
            return Both("OutsideCaptureWindow", "Unresolved");
        if (supplied.Licensing?.Observations is not { } input)
            return Both("InvalidEvidence", "Unresolved");
        if (input.Count > maximumRows)
            return Both("LimitExceeded", "Unresolved");
        var bounded = input.Take(maximumRows + 1).ToArray();
        if (bounded.Length > maximumRows)
            return Both("LimitExceeded", "Unresolved");
        if (bounded.Length != input.Count || bounded.Any(row => row is null))
            return Both("InvalidEvidence", "Unresolved");

        if (supplied.Licensing.Status is not (RunStatus.Success or RunStatus.Partial))
        {
            if (bounded.Any(row => row is
                { Entity: "windowsLicense.activation", Field: "activationState" } or
                { Entity: "windowsLicense.licensing", Field: "licenseChannel" }))
                return Both("InvalidEvidence", "Unresolved");
            return supplied.Licensing.Status switch
            {
                RunStatus.AccessDenied => Both("AccessDenied", "NotAccessible"),
                RunStatus.NotSupported => Both("Unsupported", "NotSupported"),
                _ => Both("InvalidEvidence", "Unresolved")
            };
        }

        bool activationObserved = ProjectField("windowsLicense.activation", "activationState",
            "activationCoverage", "reportedActivationState",
            value => value is "Activated" or "NotActivated" or "GracePeriod" or "Notification" or
                "InitialGracePeriod" or "OutOfToleranceGrace" or "NonGenuineGrace" or "ExtendedGrace");
        bool channelObserved = ProjectField("windowsLicense.licensing", "licenseChannel",
            "licenseChannelCoverage", "reportedLicenseChannel",
            value => value is "Retail" or "Oem" or "Volume");
        return Finish(activationObserved && channelObserved);

        bool ProjectField(string sourceEntity, string sourceField, string coverageField,
            string valueField, Func<string?, bool> allowed)
        {
            var matches = bounded.Where(row => row.Entity == sourceEntity && row.Field == sourceField)
                .Take(2).ToArray();
            if (matches.Length != 1)
                return Add(coverageField, valueField, matches.Length == 0 ? "NotCollected" : "Ambiguous",
                    matches.Length == 0 ? "NotCollected" : "Unresolved");

            var match = matches[0];
            if (match.ObservedAtUtc < scope.StartsAt || match.ObservedAtUtc > supplied.CapturedAt)
                return Add(coverageField, valueField, "OutsideCaptureWindow", "Unresolved");
            if (match.Value is null)
            {
                var (coverage, status) = match.ValueStatus switch
                {
                    "NotAccessible" => ("AccessDenied", "NotAccessible"),
                    "NotSupported" => ("Unsupported", "NotSupported"),
                    "NotCollected" => ("NotCollected", "NotCollected"),
                    "Unresolved" => ("Unavailable", "Unresolved"),
                    _ => ("InvalidEvidence", "Unresolved")
                };
                return Add(coverageField, valueField, coverage, status, capturedAt: match.ObservedAtUtc);
            }
            string? value;
            try
            {
                value = match.Value switch
                {
                    string text => text,
                    JsonElement { ValueKind: JsonValueKind.String } element => element.GetString(),
                    _ => null
                };
            }
            catch (InvalidOperationException)
            {
                return Add(coverageField, valueField, "InvalidEvidence", "Unresolved");
            }

            return match.ValueStatus == "Present" && allowed(value)
                ? Add(coverageField, valueField, "Observed", "Present", value, match.ObservedAtUtc)
                : Add(coverageField, valueField, "InvalidEvidence", "Unresolved");
        }

        bool Add(string coverageField, string valueField, string coverage, string status,
            string? value = null, DateTimeOffset? capturedAt = null)
        {
            const string entity = "os.approvedActivation";
            const string provenance = "Supplied normalized Windows licensing metadata";
            rows.Add(new(entity, coverageField, coverage, provenance, asOf.ToUniversalTime(),
                EvidenceType: "Inferred", Classification: DataClassification.Restricted));
            rows.Add(new(entity, valueField, value, provenance,
                (capturedAt ?? asOf).ToUniversalTime(), ValueStatus: status,
                EvidenceType: value is null ? "NotChecked" : "Observed",
                Classification: DataClassification.Restricted));
            return status == "Present";
        }

        Collection Both(string coverage, string status)
        {
            Add("activationCoverage", "reportedActivationState", coverage, status);
            Add("licenseChannelCoverage", "reportedLicenseChannel", coverage, status);
            return Finish(false);
        }

        Collection Finish(bool complete) => new(complete ? RunStatus.Success : RunStatus.Partial,
            "Supplied scoped product activation and normalized licensing channel only. No entitlement or compliance determination.",
            rows.AsReadOnly());
    }

    private static Collection ProjectPosture(ApprovedSuppliedOsScope scope, OsPostureSource source,
        SuppliedOsPostureFlag? supplied, DateTimeOffset asOf)
    {
        var (entity, field, provenance) = source == OsPostureSource.SecureBootRegistry
            ? ("os.approvedSecurity", "registryReportedSecureBootEnabled", "Supplied Secure Boot registry indicator")
            : ("os.approvedVirtualization", "hypervisorPresentReported", "Supplied hypervisor-present bit");
        string coverage = supplied switch
        {
            null => "NotCollected",
            _ when supplied.Scope != scope.Scope || supplied.Snapshot != scope.Snapshot || supplied.Source != source =>
                "ScopeMismatch",
            _ when supplied.CapturedAt < scope.StartsAt || supplied.CapturedAt > asOf => "OutsideCaptureWindow",
            _ when !Enum.IsDefined(supplied.Coverage) ||
                (supplied.Coverage == OsPostureCoverage.Observed) != supplied.Reported.HasValue => "InvalidEvidence",
            _ => supplied.Coverage.ToString()
        };
        bool observed = coverage == "Observed";
        string valueStatus = coverage switch
        {
            "Observed" => "Present",
            "NotCollected" => "NotCollected",
            "AccessDenied" => "NotAccessible",
            "Unsupported" => "NotSupported",
            _ => "Unresolved"
        };
        return new(observed ? RunStatus.Success : RunStatus.Partial, "Supplied scoped OS posture flag.", [
            new(entity, "sourceCoverage", coverage, provenance,
                coverage is "Observed" or "AccessDenied" or "Unsupported"
                    ? supplied!.CapturedAt.ToUniversalTime() : asOf,
                EvidenceType: "Inferred", Classification: DataClassification.Restricted),
            new(entity, field, observed ? supplied!.Reported : null, provenance,
                observed ? supplied!.CapturedAt.ToUniversalTime() : asOf, ValueStatus: valueStatus,
                Classification: DataClassification.Restricted)
        ]);
    }

    private static Collection ProjectServicing(ApprovedSuppliedOsScope scope, SuppliedOsServicingSnapshot? supplied,
        DateTimeOffset asOf)
    {
        if (supplied is null)
            return Missing("OsServicingNotCollected");
        if (supplied.Snapshot != scope.Snapshot || supplied.Evidence is not { } evidence || evidence.Scope != scope.Scope ||
            evidence.OperatingSystem?.Observations is not { } source)
            return Missing("OsServicingScopeMismatch");
        if (evidence.ChannelObservedAt < scope.StartsAt || evidence.ChannelObservedAt > asOf)
            return Missing("OsServicingOutsideCaptureWindow");
        if (source.Count > MaximumServicingRows)
            return Missing("OsServicingEvidenceLimit");
        var rows = source.Take(MaximumServicingRows + 1).ToArray();
        if (rows.Length > MaximumServicingRows)
            return Missing("OsServicingEvidenceLimit");
        // Only these identity fields enter servicing assessment. Unrelated rows never reach the projector.
        var identityRows = rows.Where(row => row is { Entity: "os", Field: "version" or "registryBuildNumber" or
            "registryDeclaredInstallationFamily" or "DisplayVersion" or "EditionID" }).ToArray();
        if (identityRows.Any(row => row.ObservedAtUtc < scope.StartsAt || row.ObservedAtUtc > asOf))
            return Missing("OsServicingOutsideCaptureWindow");

        var frozen = evidence with { OperatingSystem = evidence.OperatingSystem with { Observations = Array.AsReadOnly(identityRows) } };
        return ApprovedWindowsServicingReport.Project(scope.Scope, frozen, DateOnly.FromDateTime(asOf.UtcDateTime));

        static Collection Missing(string code) =>
            new(RunStatus.Partial, "Supplied servicing evidence is unavailable in the approved snapshot.", [], code);
    }

    private static ApprovedSuppliedOsScope? Freeze(ApprovedSuppliedOsScope? scope)
    {
        if (scope is null || scope.Scope == Guid.Empty || scope.Snapshot == Guid.Empty || scope.StartsAt == default ||
            scope.ExpiresAt <= scope.StartsAt || scope.SupplementalSources is null ||
            scope.SupplementalSources.Count > SourceCount || scope.SupplementalSources.Any(source => !Enum.IsDefined(source)) ||
            scope.SupplementalSources.Distinct().Count() != scope.SupplementalSources.Count ||
            !scope.IncludeRecovery && !scope.IncludeDeviceJoin && !scope.IncludeServicing &&
            !scope.IncludeUpdateEvidence && !scope.IncludeSecureBoot && !scope.IncludeHypervisor && !scope.IncludeActivation &&
            scope.SupplementalSources.Count == 0)
            return null;

        return scope with { SupplementalSources = Array.AsReadOnly(scope.SupplementalSources.ToArray()) };
    }
}
