using System.Globalization;
using EMI.Domain;

namespace EMI.Application.Analysis;

public enum BackupInventoryCoverage { NotSampled, AccessDenied, Unavailable, Partial, Complete, Invalid }
public sealed record ApprovedBackupProduct(Guid Key, string Label);
public sealed record BackupInventorySource<T>(BackupInventoryCoverage Coverage, IReadOnlyList<T> Rows);

/// <summary>Inventories explicitly approved products from supplied registration and service evidence.</summary>
public static class ApprovedBackupInventoryReport
{
    public static Collection Project(IReadOnlyList<ApprovedBackupProduct> approved,
        BackupInventorySource<BackupRegistrationObservation> registrations,
        BackupInventorySource<BackupServiceObservation> services, DateTimeOffset projectedAt)
    {
        ValidateApproved(approved);
        ArgumentNullException.ThrowIfNull(registrations);
        ArgumentNullException.ThrowIfNull(services);

        var keys = approved.Select(row => row.Key).ToArray();
        var registrationState = Analyze(registrations, rows => BackupSoftwareServiceEvidence.Assess(keys, rows, []));
        var serviceState = Analyze(services, rows => BackupSoftwareServiceEvidence.Assess(keys, [], rows));
        var registrationByKey = registrationState.Results.ToDictionary(row => row.ProductId);
        var servicesByKey = serviceState.Results.ToDictionary(row => row.ProductId);
        const string main = "backup.inventory";
        var at = projectedAt.ToUniversalTime();
        Observation Field(string entity, string field, object? value, string? unit = null) =>
            new(entity, field, value, "Supplied approved backup inventory evidence", at, unit,
                value is null ? "Unresolved" : "Present", "Inferred", Classification: DataClassification.Restricted);

        var observations = new List<Observation>
        {
            Field(main, "approvedProductCount", approved.Count, "count"),
            Field(main, "registrationCoverage", registrationState.Coverage.ToString()),
            Field(main, "serviceCoverage", serviceState.Coverage.ToString())
        };

        bool unknown = false;
        int ordinal = 0;
        foreach (var product in approved.OrderBy(row => row.Label, StringComparer.OrdinalIgnoreCase))
        {
            string entity = main + "." + (++ordinal).ToString("D2", CultureInfo.InvariantCulture);
            var registration = registrationByKey.GetValueOrDefault(product.Key)?.Registration;
            var observedServices = servicesByKey.GetValueOrDefault(product.Key)?.ObservedServices;
            int? total = observedServices is { Count: > 0 } ? observedServices.Count :
                serviceState.Coverage == BackupInventoryCoverage.Complete ? 0 : null;
            unknown |= registration is null or BackupRegistrationState.Unknown or BackupRegistrationState.Conflicting ||
                observedServices is null || observedServices.Any(row => row.State is BackupServiceState.Conflicting or BackupServiceState.Unknown);
            observations.Add(Field(entity, "approvedProductLabel", product.Label));
            observations.Add(Field(entity, "registrationEvidence", registration?.ToString()));
            observations.Add(Field(entity, "observedServiceCount", total, "count"));
            foreach (var state in Enum.GetValues<BackupServiceState>())
            {
                int? count = total.HasValue ? observedServices!.Count(row => row.State == state) : null;
                observations.Add(Field(entity, "observed" + state + "ServiceCount", count, "count"));
            }
        }

        bool complete = registrationState.Coverage == BackupInventoryCoverage.Complete &&
            serviceState.Coverage == BackupInventoryCoverage.Complete && !unknown;
        return new(complete ? RunStatus.Success : RunStatus.Partial,
            "Approved backup software and service evidence only; service state is not a successful backup or restore test.",
            observations.AsReadOnly());
    }

    private static (BackupInventoryCoverage Coverage, IReadOnlyList<BackupProductAssessment> Results) Analyze<T>(
        BackupInventorySource<T> source, Func<IReadOnlyList<T>, IReadOnlyList<BackupProductAssessment>> evaluate)
    {
        bool observed = source.Coverage is BackupInventoryCoverage.Partial or BackupInventoryCoverage.Complete;
        if (source.Rows is null || source.Rows.Count > BackupSoftwareServiceEvidence.MaxRowsPerSource ||
            !Enum.IsDefined(source.Coverage) || (!observed && source.Rows.Count > 0))
            return (BackupInventoryCoverage.Invalid, []);
        if (!observed)
            return (source.Coverage, []);
        try { return (source.Coverage, evaluate(source.Rows)); }
        catch (ArgumentException) { return (BackupInventoryCoverage.Invalid, []); }
    }

    internal static void ValidateApproved(IReadOnlyList<ApprovedBackupProduct> approved)
    {
        ArgumentNullException.ThrowIfNull(approved);
        if (approved.Count is < 1 or > BackupSoftwareServiceEvidence.MaxProducts ||
            approved.Any(row => row is null || row.Key == Guid.Empty || !ValidLabel(row.Label)) ||
            approved.Select(row => row.Key).Distinct().Count() != approved.Count ||
            approved.Select(row => row.Label).Distinct(StringComparer.OrdinalIgnoreCase).Count() != approved.Count)
            throw new ArgumentException("Expected a bounded, unique approved product inventory.", nameof(approved));
    }

    private static bool ValidLabel(string? label) => label is { Length: > 0 and <= 80 } &&
        char.IsAsciiLetterOrDigit(label[0]) &&
        label.All(character => char.IsAsciiLetterOrDigit(character) || character is ' ' or '-' or '_' or '.');
}
