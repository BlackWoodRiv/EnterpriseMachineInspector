namespace EMI.Application.Analysis;

public enum BackupRegistrationState { Unknown, Registered, ExplicitlyNotRegistered, Conflicting }

public enum BackupServiceState { Unknown, Running, Stopped, Pending, Conflicting }

public sealed record BackupRegistrationObservation(Guid ProductId, bool Registered);
public sealed record BackupServiceObservation(Guid ProductId, Guid ServiceId, BackupServiceState State);
public sealed record BackupServiceAssessment(Guid ServiceId, BackupServiceState State);
public sealed record BackupProductAssessment(Guid ProductId, BackupRegistrationState Registration,
    IReadOnlyList<BackupServiceAssessment> ObservedServices);

/// <summary>Correlates supplied backup evidence for explicitly approved opaque product identities.</summary>
public static class BackupSoftwareServiceEvidence
{
    public const int MaxProducts = 64;
    public const int MaxRowsPerSource = 512;

    /// <summary>
    /// Registration and service state are independent. An empty service list is not proof of
    /// absence. A running service does not establish a successful backup or restore readiness.
    /// </summary>
    public static IReadOnlyList<BackupProductAssessment> Assess(
        IEnumerable<Guid> approvedProducts, IEnumerable<BackupRegistrationObservation> registrations,
        IEnumerable<BackupServiceObservation> services)
    {
        ArgumentNullException.ThrowIfNull(approvedProducts);
        ArgumentNullException.ThrowIfNull(registrations);
        ArgumentNullException.ThrowIfNull(services);

        var productIds = new HashSet<Guid>();
        foreach (var id in approvedProducts)
            if (id == Guid.Empty || productIds.Count >= MaxProducts || !productIds.Add(id))
                throw new ArgumentException("Expected unique bounded approved product IDs.", nameof(approvedProducts));

        var productClaims = new Dictionary<Guid, HashSet<bool>>();
        int rows = 0;
        foreach (var row in registrations)
        {
            if (++rows > MaxRowsPerSource || row is null || !productIds.Contains(row.ProductId))
                throw new ArgumentException("Registration evidence exceeds its approved scope.", nameof(registrations));
            if (!productClaims.TryGetValue(row.ProductId, out var claims))
                productClaims.Add(row.ProductId, claims = []);
            claims.Add(row.Registered);
        }

        var serviceClaims = new Dictionary<Guid, Dictionary<Guid, HashSet<BackupServiceState>>>();
        rows = 0;
        foreach (var row in services)
        {
            if (++rows > MaxRowsPerSource || row is null || !productIds.Contains(row.ProductId) ||
                row.ServiceId == Guid.Empty || !Enum.IsDefined(row.State) || row.State == BackupServiceState.Conflicting)
                throw new ArgumentException("Service evidence exceeds its approved scope or uses an invalid claim.", nameof(services));
            if (!serviceClaims.TryGetValue(row.ProductId, out var productServices))
                serviceClaims.Add(row.ProductId, productServices = []);
            if (!productServices.TryGetValue(row.ServiceId, out var claims))
                productServices.Add(row.ServiceId, claims = []);
            if (row.State != BackupServiceState.Unknown)
                claims.Add(row.State);
        }

        return Array.AsReadOnly(productIds.Order().Select(id =>
        {
            var registrationClaims = productClaims.GetValueOrDefault(id);
            BackupRegistrationState registrationState = registrationClaims?.Count switch
            {
                1 => registrationClaims.Contains(true) ? BackupRegistrationState.Registered : BackupRegistrationState.ExplicitlyNotRegistered,
                > 1 => BackupRegistrationState.Conflicting,
                _ => BackupRegistrationState.Unknown
            };
            var matched = serviceClaims.GetValueOrDefault(id);
            var results = matched is null ? [] : matched.OrderBy(item => item.Key).Select(item =>
                new BackupServiceAssessment(item.Key, item.Value.Count switch
                {
                    0 => BackupServiceState.Unknown,
                    1 => item.Value.Single(),
                    _ => BackupServiceState.Conflicting
                })).ToArray();
            return new BackupProductAssessment(id, registrationState, Array.AsReadOnly(results));
        }).ToArray());
    }
}
