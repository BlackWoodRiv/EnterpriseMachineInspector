namespace EMI.Application.Analysis;

public enum ApplicationLogSourceKind { Configured, Framework, Rolled }
public enum ApplicationLogSourceState { Declared, AccessDenied, Unsupported, NotCollected }

public readonly record struct LogSourceDeclaration(Guid Scope, Guid Source, ApplicationLogSourceKind Kind,
    ApplicationLogSourceState State, DateTimeOffset CapturedAt);
public readonly record struct LogSourceApproval(Guid Scope, Guid Source, ApplicationLogSourceKind Kind,
    DateTimeOffset GrantedAt, DateTimeOffset ExpiresAt);

public readonly record struct LogSourceManifestCounts(int Configured, int Framework, int Rolled,
    int Denied, int Unsupported, int Unobserved, int Ambiguous, int Rejected,
    bool InvalidScope = false, bool LimitExceeded = false);

/// <summary>Classifies explicitly supplied, opaque log-source declarations. No file discovery or content access.</summary>
public static class ApplicationLogSourceManifest
{
    public const int MaximumSources = 256;
    public const int MaximumDeclarations = 512;

    public static LogSourceManifestCounts Summarize(Guid scope, DateTimeOffset asOf,
        IReadOnlyList<LogSourceApproval> approvals, IReadOnlyList<LogSourceDeclaration> declarations)
    {
        ArgumentNullException.ThrowIfNull(approvals);
        ArgumentNullException.ThrowIfNull(declarations);
        if (scope == Guid.Empty || asOf == default)
            return new(0, 0, 0, 0, 0, 0, 0, 0, InvalidScope: true);
        int approvalCount = approvals.Count, declarationCount = declarations.Count;
        if (approvalCount < 0 || declarationCount < 0)
            return new(0, 0, 0, 0, 0, 0, 0, 0, InvalidScope: true);
        if (approvalCount > MaximumSources || declarationCount > MaximumDeclarations)
            return new(0, 0, 0, 0, 0, 0, 0, 0, LimitExceeded: true);
        var allowed = new Dictionary<Guid, LogSourceApproval>();
        foreach (var approval in approvals)
        {
            if (allowed.Count >= approvalCount || approval.Scope != scope || approval.Source == Guid.Empty ||
                !Enum.IsDefined(approval.Kind) || approval.GrantedAt == default ||
                approval.GrantedAt > asOf || approval.ExpiresAt <= asOf ||
                approval.ExpiresAt <= approval.GrantedAt ||
                !allowed.TryAdd(approval.Source, approval))
                return new(0, 0, 0, 0, 0, 0, 0, 0, InvalidScope: true);
        }
        if (allowed.Count != approvalCount)
            return new(0, 0, 0, 0, 0, 0, 0, 0, InvalidScope: true);

        var observations = new Dictionary<Guid, HashSet<ApplicationLogSourceState>>();
        int seen = 0, rejected = 0;
        foreach (var declaration in declarations)
        {
            if (++seen > declarationCount)
                return new(0, 0, 0, 0, 0, 0, 0, 0, InvalidScope: true);
            if (declaration.Scope != scope || !allowed.TryGetValue(declaration.Source, out var approval) ||
                declaration.Kind != approval.Kind || !Enum.IsDefined(declaration.State) ||
                declaration.CapturedAt < approval.GrantedAt || declaration.CapturedAt > asOf)
            {
                rejected++;
                continue;
            }
            if (!observations.TryGetValue(declaration.Source, out var states))
                observations.Add(declaration.Source, states = []);
            states.Add(declaration.State);
        }
        if (seen != declarationCount)
            return new(0, 0, 0, 0, 0, 0, 0, 0, InvalidScope: true);

        int configured = 0, framework = 0, rolled = 0, denied = 0, unsupported = 0,
            unobserved = 0, ambiguous = 0;
        foreach (var (source, approval) in allowed)
        {
            if (!observations.TryGetValue(source, out var states)) { unobserved++; continue; }
            if (states.Count != 1) { ambiguous++; continue; }
            switch (states.Single())
            {
                case ApplicationLogSourceState.AccessDenied: denied++; break;
                case ApplicationLogSourceState.Unsupported: unsupported++; break;
                case ApplicationLogSourceState.NotCollected: unobserved++; break;
                case ApplicationLogSourceState.Declared:
                    switch (approval.Kind)
                    {
                        case ApplicationLogSourceKind.Configured: configured++; break;
                        case ApplicationLogSourceKind.Framework: framework++; break;
                        case ApplicationLogSourceKind.Rolled: rolled++; break;
                    }
                    break;
            }
        }
        return new(configured, framework, rolled, denied, unsupported, unobserved, ambiguous, rejected);
    }
}
