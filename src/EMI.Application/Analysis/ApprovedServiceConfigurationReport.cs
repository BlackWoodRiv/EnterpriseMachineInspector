using System.Globalization;
using EMI.Domain;

namespace EMI.Application.Analysis;

public enum DeclaredServiceStart { Automatic, DelayedAutomatic, Manual, Disabled }
public enum DeclaredServiceArchitecture { X86, X64, Arm64 }
public sealed record SuppliedServiceConfiguration(Guid Scope, Guid Service, DateTimeOffset ObservedAt,
    ServiceConfigSlice<ServiceDependencyReference> Dependencies,
    ServiceConfigSlice<ServiceTriggerDeclaration> Triggers,
    ServiceConfigSlice<ServiceRecoveryStep> Recovery,
    DeclaredServiceStart? Start = null, DeclaredServiceArchitecture? ImageArchitecture = null,
    string? DeclaredImageVersion = null, uint? FailureCountResetSeconds = null, bool? CountNonCrashFailures = null);

/// <summary>Reports selected already supplied service declarations without executing configured actions or querying SCM.</summary>
public static class ApprovedServiceConfigurationReport
{
    private const string CoverageText = "Approved supplied service declarations only. No live SCM, binary path, account, command, or service action was accessed.";
    private const string Entity = "service.approvedConfiguration";

    public static Collection Project(Guid scope, Guid service, DateTimeOffset asOf, SuppliedServiceConfiguration? supplied)
    {
        if (scope == Guid.Empty || service == Guid.Empty || asOf == default ||
            (supplied is not null && (supplied.Scope != scope || supplied.Service != service ||
               supplied.ObservedAt == default || supplied.ObservedAt > asOf)))
            return new(RunStatus.Partial, CoverageText, [], "ServiceConfigurationScopeNotApproved");
        if (supplied is null)
            return new(RunStatus.Partial, CoverageText, [], "ServiceConfigurationNotCollected");
        if (supplied.Dependencies is null || supplied.Triggers is null || supplied.Recovery is null)
            return new(RunStatus.Partial, CoverageText, [], "ServiceConfigurationInvalidSource");

        var summary = ServiceConfigurationEvidence.Summarize(supplied.Dependencies, supplied.Triggers,
            supplied.Recovery, supplied.FailureCountResetSeconds, supplied.CountNonCrashFailures);
        var at = supplied.ObservedAt.ToUniversalTime();
        const string dependencySource = "Approved supplied service relationships";
        const string triggerSource = "Approved supplied trigger declarations";
        const string recoverySource = "Approved supplied recovery declarations";
        const string configSource = "Approved supplied service configuration and binary metadata";
        var rows = new List<Observation>();
        Add(Entity, "relationshipCoverage", summary.DependsOn.Coverage.ToString(), dependencySource);
        Add(Entity, "dependsOnServiceCount", summary.DependsOn.Services, dependencySource);
        Add(Entity, "dependsOnLoadOrderGroupCount", summary.DependsOn.Groups, dependencySource);
        Add(Entity, "triggerCoverage", summary.Triggers.Coverage.ToString(), triggerSource);
        Add(Entity, "triggerCount", Count(summary.Triggers.Coverage, summary.Triggers.Observations.Count), triggerSource);
        for (int i = 0; i < summary.Triggers.Observations.Count; i++)
        {
            var row = summary.Triggers.Observations[i];
            string id = Entity + ".trigger:" + (i + 1).ToString(CultureInfo.InvariantCulture);
            Add(id, "triggerDirection", row.Direction.ToString(), triggerSource);
            Add(id, "triggerKind", row.Kind.ToString(), triggerSource);
        }
        Add(Entity, "recoveryCoverage", summary.Recovery.Coverage.ToString(), recoverySource);
        Add(Entity, "recoveryStepCount", Count(summary.Recovery.Coverage, summary.Recovery.Steps.Count), recoverySource);
        Add(Entity, "failureCountReset", summary.Recovery.FailureCountResetSeconds, recoverySource, "seconds");
        Add(Entity, "countNonCrashFailures", summary.Recovery.CountNonCrashFailures, recoverySource);
        for (int i = 0; i < summary.Recovery.Steps.Count; i++)
        {
            var row = summary.Recovery.Steps[i];
            string id = Entity + ".recovery:" + (i + 1).ToString(CultureInfo.InvariantCulture);
            Add(id, "recoveryActionCategory", row.Action.ToString(), recoverySource);
            Add(id, "recoveryDelay", row.DelayMilliseconds, recoverySource, "milliseconds");
        }

        string? start = supplied.Start is { } mode && Enum.IsDefined(mode) ? mode.ToString() : null;
        string? architecture = supplied.ImageArchitecture is { } arch && Enum.IsDefined(arch) ? arch.ToString() : null;
        string? version = ValidVersion(supplied.DeclaredImageVersion) ? supplied.DeclaredImageVersion : null;
        Add(Entity, "declaredStartMode", start, configSource, status: Status(supplied.Start.HasValue, start));
        Add(Entity, "declaredImageArchitecture", architecture, configSource, status: Status(supplied.ImageArchitecture.HasValue, architecture));
        Add(Entity, "declaredImageVersion", version, configSource, status: Status(supplied.DeclaredImageVersion is not null, version));
        bool complete = summary.DependsOn.Coverage == ServiceConfigCoverage.Complete &&
            summary.Triggers.Coverage == ServiceConfigCoverage.Complete && summary.Recovery.Coverage == ServiceConfigCoverage.Complete &&
            start is not null && architecture is not null && version is not null;
        return new(complete ? RunStatus.Success : RunStatus.Partial, CoverageText, rows.AsReadOnly());

        void Add(string group, string field, object? value, string source, string? unit = null, string? status = null) =>
            rows.Add(new(group, field, value, source, at, unit, ValueStatus: status ??
                (value is null ? "NotCollected" : "Present"), EvidenceType: "Configured", Classification: DataClassification.Restricted));
        static string Status(bool suppliedValue, string? valid) => valid is not null ? "Present" :
            suppliedValue ? "InvalidEvidence" : "NotCollected";
        static int? Count(ServiceConfigCoverage coverage, int count) =>
            coverage == ServiceConfigCoverage.Complete || (coverage == ServiceConfigCoverage.Partial && count > 0) ? count : null;
    }

    private static bool ValidVersion(string? value) => value is { Length: > 0 and <= 24 } &&
        value.Count(c => c == '.') is 2 or 3 && value.All(c => char.IsAsciiDigit(c) || c == '.') &&
        Version.TryParse(value, out _);
}
