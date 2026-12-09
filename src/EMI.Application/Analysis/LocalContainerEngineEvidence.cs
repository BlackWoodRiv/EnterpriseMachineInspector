namespace EMI.Application.Analysis;

public enum LocalContainerEngine { Docker, Podman, Containerd }
public enum EngineVersionCoverage { NotCollected, Unavailable, AccessDenied, Observed }
public enum EngineDaemonAccess { NotAttempted, Unsupported, AccessDenied, ObservedAccessible }

public sealed record LocalContainerEvidenceScope(Guid AuthorizationScopeId, LocalContainerEngine Engine);
public sealed record EngineVersionEvidence(Guid AuthorizationScopeId, LocalContainerEngine Engine,
    EngineVersionCoverage Coverage, Version? Version = null);
public sealed record EngineDaemonEvidence(Guid AuthorizationScopeId, LocalContainerEngine Engine, EngineDaemonAccess Access);
public sealed record EngineEvidenceSummary(LocalContainerEngine Engine, EngineVersionCoverage VersionCoverage,
    Version? ObservedVersion, EngineDaemonAccess DaemonAccess);

/// <summary>Compares already supplied local evidence, without invoking or discovering an engine.</summary>
public static class LocalContainerEngineEvidence
{
    /// <summary>
    /// Scope identity joins evidence from one explicitly selected fixture. This method does not
    /// authorize an operation. Engine version and daemon access are independent observations.
    /// </summary>
    public static EngineEvidenceSummary Summarize(LocalContainerEvidenceScope scope,
        EngineVersionEvidence? version = null, EngineDaemonEvidence? daemon = null)
    {
        ArgumentNullException.ThrowIfNull(scope);
        if (scope.AuthorizationScopeId == Guid.Empty || !Enum.IsDefined(scope.Engine))
            throw new ArgumentException("Expected a recognized approved local engine scope.", nameof(scope));

        if (version is not null &&
            (version.AuthorizationScopeId != scope.AuthorizationScopeId || version.Engine != scope.Engine ||
             !Enum.IsDefined(version.Coverage) ||
             (version.Coverage == EngineVersionCoverage.Observed) != (version.Version is not null)))
            throw new ArgumentException("Version evidence conflicts with the approved scope or coverage.", nameof(version));

        if (daemon is not null &&
            (daemon.AuthorizationScopeId != scope.AuthorizationScopeId || daemon.Engine != scope.Engine ||
             !Enum.IsDefined(daemon.Access)))
            throw new ArgumentException("Daemon access evidence conflicts with the approved scope.", nameof(daemon));

        return new(scope.Engine, version?.Coverage ?? EngineVersionCoverage.NotCollected, version?.Version,
            daemon?.Access ?? EngineDaemonAccess.NotAttempted);
    }
}
