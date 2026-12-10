namespace EMI.Application.Analysis;

/// <summary>A supplied lexical marker, not a path, file handle, or assertion that an application uses it.</summary>
public readonly record struct SuppliedConfigurationSourceMarker(
    ConfigurationSourceClaim Source, string? LeafName, DateTimeOffset CapturedAt);

internal static class ConfigurationSourceMarkerEvidence
{
    internal static ConfigurationSourceFamily? Identify(string? leaf) => leaf switch
    {
        not { Length: > 0 and <= 64 } => null,
        _ when leaf.Equals("appsettings.json", StringComparison.OrdinalIgnoreCase) ||
            leaf.Equals("appsettings.Development.json", StringComparison.OrdinalIgnoreCase) ||
            leaf.Equals("appsettings.Staging.json", StringComparison.OrdinalIgnoreCase) ||
            leaf.Equals("appsettings.Production.json", StringComparison.OrdinalIgnoreCase) ||
            leaf.Equals("appsettings.Testing.json", StringComparison.OrdinalIgnoreCase) =>
            ConfigurationSourceFamily.DotNet,
        _ when leaf.Equals("application.properties", StringComparison.OrdinalIgnoreCase) => ConfigurationSourceFamily.Java,
        _ when leaf.Equals("web.config", StringComparison.OrdinalIgnoreCase) => ConfigurationSourceFamily.Hosting,
        _ when leaf.Equals("php.ini", StringComparison.OrdinalIgnoreCase) => ConfigurationSourceFamily.Php,
        _ => null
    };
}
