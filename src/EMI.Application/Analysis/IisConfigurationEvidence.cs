namespace EMI.Application.Analysis;

public enum IisInstallationEvidence { Unknown, NotInstalled, Installed, AccessDenied }
public enum IisConfigurationSource { Unknown, Local, Shared }
public enum IisConfigurationRead { Unobserved, Readable, AccessDenied }
public enum IisConfigurationOutcome
{
    Unobserved, NotInstalled, AccessDenied, DeclaredOnly, EffectiveLocal,
    EffectiveShared, Conflicting, InvalidEvidence
}

public enum IisBindingProtocol { Unknown, Http, Https }
public enum IisSniOutcome { Unobserved, NotApplicable, Disabled, Configured, MissingHost, InvalidEvidence }

/// <summary>Normalized installation and configuration claims; no configuration content or provider paths.</summary>
public readonly record struct IisConfigurationClaim(
    IisInstallationEvidence Installation,
    IisConfigurationSource Declared,
    IisConfigurationRead EffectiveRead,
    IisConfigurationSource Effective);

public static class IisConfigurationEvidence
{
    public static IisConfigurationOutcome Classify(IisConfigurationClaim claim)
    {
        if (!Enum.IsDefined(claim.Installation) || !Enum.IsDefined(claim.Declared) ||
            !Enum.IsDefined(claim.EffectiveRead) || !Enum.IsDefined(claim.Effective) ||
            (claim.EffectiveRead != IisConfigurationRead.Readable &&
             claim.Effective != IisConfigurationSource.Unknown))
            return IisConfigurationOutcome.InvalidEvidence;

        if (claim.Installation == IisInstallationEvidence.NotInstalled)
            return claim.Declared != IisConfigurationSource.Unknown || claim.EffectiveRead == IisConfigurationRead.Readable
                ? IisConfigurationOutcome.Conflicting : IisConfigurationOutcome.NotInstalled;

        if (claim.EffectiveRead == IisConfigurationRead.AccessDenied ||
            (claim.Installation == IisInstallationEvidence.AccessDenied && claim.EffectiveRead != IisConfigurationRead.Readable))
            return IisConfigurationOutcome.AccessDenied;

        if (claim.Effective == IisConfigurationSource.Unknown)
            return claim.Declared == IisConfigurationSource.Unknown
                ? IisConfigurationOutcome.Unobserved : IisConfigurationOutcome.DeclaredOnly;

        if (claim.Declared != IisConfigurationSource.Unknown && claim.Declared != claim.Effective)
            return IisConfigurationOutcome.Conflicting;

        return claim.Effective == IisConfigurationSource.Shared
            ? IisConfigurationOutcome.EffectiveShared : IisConfigurationOutcome.EffectiveLocal;
    }

    /// <summary>Classifies only the supplied binding flags, not endpoint health, TLS or certificate validity.</summary>
    public static IisSniOutcome ClassifySni(IisBindingProtocol protocol, bool? sniEnabled, bool? hasHost)
    {
        if (!Enum.IsDefined(protocol))
            return IisSniOutcome.InvalidEvidence;

        return (protocol, sniEnabled, hasHost) switch
        {
            (IisBindingProtocol.Http, true, _) => IisSniOutcome.InvalidEvidence,
            (IisBindingProtocol.Http, _, _) => IisSniOutcome.NotApplicable,
            (IisBindingProtocol.Https, false, _) => IisSniOutcome.Disabled,
            (IisBindingProtocol.Https, true, false) => IisSniOutcome.MissingHost,
            (IisBindingProtocol.Https, true, true) => IisSniOutcome.Configured,
            _ => IisSniOutcome.Unobserved
        };
    }
}
