namespace EMI.Application;

public sealed record ModuleDeliveryCriterion(string Title, string? EvidenceTask = null);

public sealed record ModuleDeliveryDefinition(
    string Id, ModulePlatformValidation Validation, params ModuleDeliveryCriterion[] Criteria);

public enum ModulePlatformValidation { NotVerified, PortableFixtures, WindowsPartial, WindowsComplete }
public enum ModuleDeliveryState { NotStarted, Partial, Complete }

public sealed record ModuleDeliverySummary(
    string Id, int DeliveredCriteria, int TotalCriteria, int Percent, ModuleDeliveryState State,
    ModulePlatformValidation Validation);

public static class ModuleDeliveryProgress
{
    /// <summary>
    /// Calculates delivery solely from explicit criterion evidence labels. Percent is rounded
    /// down to an integer, and the independently declared platform validation is passed through.
    /// </summary>
    /// <exception cref="ArgumentException">The definition contains an unknown module, invalid platform status,
    /// missing or duplicate criteria, or a malformed evidence label.</exception>
    public static ModuleDeliverySummary Calculate(ModuleDeliveryDefinition definition)
    {
        ArgumentNullException.ThrowIfNull(definition);
        if (!Catalog.All.Any(module => string.Equals(module.Id, definition.Id, StringComparison.Ordinal)))
            throw new ArgumentException("Expected an exact catalog module ID.", nameof(definition));
        if (!Enum.IsDefined(definition.Validation))
            throw new ArgumentException("Expected a recognized module validation level.", nameof(definition));
        if (definition.Criteria is not { Length: > 0 } criteria)
            throw new ArgumentException("At least one delivery criterion is required.", nameof(definition));

        var titles = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        int delivered = 0;
        foreach (var criterion in criteria)
        {
            if (criterion is null || string.IsNullOrWhiteSpace(criterion.Title) || !titles.Add(criterion.Title.Trim()))
                throw new ArgumentException("Delivery criteria must have unique nonblank titles.", nameof(definition));
            if (criterion.EvidenceTask is not { } task)
                continue;
            if (!IsEvidenceLabel(task))
                throw new ArgumentException("Expected an uppercase alphanumeric evidence label with optional hyphens.",
                    nameof(definition));
            delivered++;
        }

        int percent = (int)(100L * delivered / criteria.Length);
        var state = delivered == 0 ? ModuleDeliveryState.NotStarted
            : delivered == criteria.Length ? ModuleDeliveryState.Complete : ModuleDeliveryState.Partial;
        return new(definition.Id, delivered, criteria.Length, percent, state, definition.Validation);
    }

    private static bool IsEvidenceLabel(string task)
    {
        // A label contains one or more uppercase alphanumeric segments separated by single hyphens.
        bool needsAlphanumeric = true;
        foreach (char character in task)
        {
            if (character is (>= 'A' and <= 'Z') or (>= '0' and <= '9'))
                needsAlphanumeric = false;
            else if (character == '-' && !needsAlphanumeric)
                needsAlphanumeric = true;
            else
                return false;
        }
        return !needsAlphanumeric;
    }
}
