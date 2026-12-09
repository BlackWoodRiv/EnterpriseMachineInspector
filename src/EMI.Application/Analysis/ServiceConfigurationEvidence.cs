namespace EMI.Application.Analysis;

public enum ServiceConfigCoverage { NotCollected, AccessDenied, Unavailable, Partial, Complete, Invalid, LimitExceeded }
public enum ServiceDependencyKind { Service, LoadOrderGroup }
public enum ServiceTriggerDirection { Start, Stop }
public enum ServiceTriggerKind { Network, Device, Domain, Custom, Other }
public enum ServiceRecoveryAction { None, RestartService, RebootHost, RunCommand, Other }

public readonly record struct ServiceDependencyReference(Guid Key, ServiceDependencyKind Kind);
public readonly record struct ServiceTriggerDeclaration(ServiceTriggerDirection Direction, ServiceTriggerKind Kind);
public readonly record struct ServiceRecoveryStep(ServiceRecoveryAction Action, uint DelayMilliseconds);
public sealed record ServiceConfigSlice<T>(ServiceConfigCoverage Coverage, IReadOnlyList<T> Values);

public readonly record struct ServiceDependencySummary(ServiceConfigCoverage Coverage, int? Services = null, int? Groups = null);
public sealed record ServiceTriggerSummary(ServiceConfigCoverage Coverage, IReadOnlyList<ServiceTriggerDeclaration> Observations);
public sealed record ServiceRecoverySummary(ServiceConfigCoverage Coverage, IReadOnlyList<ServiceRecoveryStep> Steps,
    uint? FailureCountResetSeconds, bool? CountNonCrashFailures);
public sealed record ServiceConfigurationSummary(ServiceDependencySummary DependsOn, ServiceTriggerSummary Triggers,
    ServiceRecoverySummary Recovery);

/// <summary>Projects declarations only. Descriptions, commands, account identities and live service state are outside this model.</summary>
public static class ServiceConfigurationEvidence
{
    public const int MaximumDependencies = 128;
    public const int MaximumTriggers = 64;
    public const int MaximumRecoverySteps = 32;

    public static ServiceConfigurationSummary Summarize(
        ServiceConfigSlice<ServiceDependencyReference> dependencies,
        ServiceConfigSlice<ServiceTriggerDeclaration> triggers,
        ServiceConfigSlice<ServiceRecoveryStep> recovery,
        uint? failureCountResetSeconds = null, bool? countNonCrashFailures = null)
    {
        ArgumentNullException.ThrowIfNull(dependencies);
        ArgumentNullException.ThrowIfNull(triggers);
        ArgumentNullException.ThrowIfNull(recovery);
        return new(Dependencies(dependencies), Triggers(triggers), Recovery(recovery, failureCountResetSeconds, countNonCrashFailures));
    }

    private static ServiceDependencySummary Dependencies(ServiceConfigSlice<ServiceDependencyReference> slice)
    {
        var coverage = Validate(slice, MaximumDependencies);
        if (!IsObserved(coverage))
            return new(coverage);
        if (slice.Values.Any(row => row.Key == Guid.Empty || !Enum.IsDefined(row.Kind)))
            return new(ServiceConfigCoverage.Invalid);

        // A service key and a load-order group key are different namespaces.
        var distinct = slice.Values.ToHashSet();
        int services = distinct.Count(row => row.Kind == ServiceDependencyKind.Service);
        int groups = distinct.Count - services;
        return new(coverage, KnownCount(coverage, services), KnownCount(coverage, groups));
    }

    private static ServiceTriggerSummary Triggers(ServiceConfigSlice<ServiceTriggerDeclaration> slice)
    {
        var coverage = Validate(slice, MaximumTriggers);
        if (!IsObserved(coverage))
            return new(coverage, []);
        if (slice.Values.Any(row => !Enum.IsDefined(row.Direction) || !Enum.IsDefined(row.Kind)))
            return new(ServiceConfigCoverage.Invalid, []);
        // Repeated kinds can represent separate trigger declarations.
        return new(coverage, Array.AsReadOnly(slice.Values.ToArray()));
    }

    private static ServiceRecoverySummary Recovery(ServiceConfigSlice<ServiceRecoveryStep> slice,
        uint? resetSeconds, bool? countNonCrash)
    {
        var coverage = Validate(slice, MaximumRecoverySteps);
        if (!IsObserved(coverage))
        {
            if (resetSeconds is not null || countNonCrash is not null)
                coverage = ServiceConfigCoverage.Invalid;
            return new(coverage, [], null, null);
        }

        if (slice.Values.Any(row => !Enum.IsDefined(row.Action)))
            return new(ServiceConfigCoverage.Invalid, [], null, null);
        return new(coverage, Array.AsReadOnly(slice.Values.ToArray()), resetSeconds, countNonCrash);
    }

    private static ServiceConfigCoverage Validate<T>(ServiceConfigSlice<T> slice, int limit)
    {
        if (slice.Values is null || slice.Coverage is not (ServiceConfigCoverage.NotCollected or
                ServiceConfigCoverage.AccessDenied or ServiceConfigCoverage.Unavailable or
                ServiceConfigCoverage.Partial or ServiceConfigCoverage.Complete) ||
            (!IsObserved(slice.Coverage) && slice.Values.Count != 0))
            return ServiceConfigCoverage.Invalid;
        return slice.Values.Count > limit ? ServiceConfigCoverage.LimitExceeded : slice.Coverage;
    }

    private static bool IsObserved(ServiceConfigCoverage coverage) =>
        coverage is ServiceConfigCoverage.Partial or ServiceConfigCoverage.Complete;

    private static int? KnownCount(ServiceConfigCoverage coverage, int count) =>
        count > 0 || coverage == ServiceConfigCoverage.Complete ? count : null;
}
