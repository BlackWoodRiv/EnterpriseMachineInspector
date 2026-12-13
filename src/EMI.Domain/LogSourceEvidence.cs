namespace EMI.Domain;

public enum ApplicationLogSourceKind { Configured, Framework, Rolled }
public enum ApplicationLogSourceState { Declared, AccessDenied, Unsupported, NotCollected, MetadataUnavailable }

public readonly record struct LogSourceDeclaration(Guid Scope, Guid Source, ApplicationLogSourceKind Kind,
    ApplicationLogSourceState State, DateTimeOffset CapturedAt);
public readonly record struct LogSourceApproval(Guid Scope, Guid Source, ApplicationLogSourceKind Kind,
    DateTimeOffset GrantedAt, DateTimeOffset ExpiresAt);
