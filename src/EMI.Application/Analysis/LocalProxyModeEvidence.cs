namespace EMI.Application.Analysis;

public enum LocalProxyScope { Machine, CurrentUser, Policy }
public enum LocalProxyCoverage { NotCollected, Unavailable, AccessDenied, Observed }
public enum LocalProxyMode { Unknown, DirectConfigured, ManualConfigured, AutoConfigurationConfigured, AutoDetectConfigured, MultipleConfigured }

public sealed record LocalProxyFlags(bool? Manual, bool? AutoConfiguration, bool? AutoDetect);

public sealed record LocalProxyModeResult(
    LocalProxyScope Scope, LocalProxyCoverage Coverage, LocalProxyMode Mode, LocalProxyFlags? Flags);

/// <summary>Classifies one supplied local configuration scope; this is never an effective route check.</summary>
public static class LocalProxyModeEvidence
{
    public static LocalProxyModeResult Evaluate(
        LocalProxyScope scope, LocalProxyCoverage coverage, LocalProxyFlags? flags = null)
    {
        if (!Enum.IsDefined(scope) || !Enum.IsDefined(coverage) ||
            (coverage == LocalProxyCoverage.Observed) != (flags is not null))
            throw new ArgumentException("Proxy scope, evidence availability and supplied flags must agree.");

        if (flags is not { Manual: bool manual, AutoConfiguration: bool autoConfig, AutoDetect: bool autoDetect })
            return new(scope, coverage, LocalProxyMode.Unknown, flags);

        var mode = ((manual ? 1 : 0) + (autoConfig ? 1 : 0) + (autoDetect ? 1 : 0)) switch
        {
            0 => LocalProxyMode.DirectConfigured,
            > 1 => LocalProxyMode.MultipleConfigured,
            _ when manual => LocalProxyMode.ManualConfigured,
            _ when autoConfig => LocalProxyMode.AutoConfigurationConfigured,
            _ => LocalProxyMode.AutoDetectConfigured
        };
        return new(scope, coverage, mode, flags);
    }
}
