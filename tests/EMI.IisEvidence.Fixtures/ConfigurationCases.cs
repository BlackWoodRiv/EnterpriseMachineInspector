using EMI.Application.Analysis;

internal static class ConfigurationCases
{
    public static int Run(Action<bool, string> check)
    {
        const IisInstallationEvidence installed = IisInstallationEvidence.Installed;
        const IisConfigurationSource unknown = IisConfigurationSource.Unknown;
        const IisConfigurationSource shared = IisConfigurationSource.Shared;
        const IisConfigurationSource local = IisConfigurationSource.Local;
        const IisConfigurationRead readable = IisConfigurationRead.Readable;
        const IisConfigurationRead unobserved = IisConfigurationRead.Unobserved;
        (IisConfigurationClaim Claim, IisConfigurationOutcome Expected)[] settings =
        [
            (default, IisConfigurationOutcome.Unobserved),
            (new(IisInstallationEvidence.NotInstalled, unknown, unobserved, unknown), IisConfigurationOutcome.NotInstalled),
            (new(IisInstallationEvidence.AccessDenied, unknown, unobserved, unknown), IisConfigurationOutcome.AccessDenied),
            (new(installed, shared, IisConfigurationRead.AccessDenied, unknown), IisConfigurationOutcome.AccessDenied),
            (new(installed, shared, unobserved, unknown), IisConfigurationOutcome.DeclaredOnly),
            (new(installed, unknown, readable, local), IisConfigurationOutcome.EffectiveLocal),
            (new(installed, shared, readable, shared), IisConfigurationOutcome.EffectiveShared),
            (new(installed, shared, readable, local), IisConfigurationOutcome.Conflicting),
            (new(IisInstallationEvidence.NotInstalled, unknown, readable, local), IisConfigurationOutcome.Conflicting),
            (new(installed, unknown, unobserved, shared), IisConfigurationOutcome.InvalidEvidence)
        ];
        foreach (var (claim, expected) in settings)
            check(IisConfigurationEvidence.Classify(claim) == expected, $"Unexpected IIS configuration outcome: {expected}.");

        const IisBindingProtocol https = IisBindingProtocol.Https;
        (IisBindingProtocol Protocol, bool? Sni, bool? Host, IisSniOutcome Expected)[] bindings =
        [
            (https, true, true, IisSniOutcome.Configured),
            (https, true, false, IisSniOutcome.MissingHost),
            (https, true, null, IisSniOutcome.Unobserved),
            (https, false, null, IisSniOutcome.Disabled),
            (https, null, true, IisSniOutcome.Unobserved),
            (IisBindingProtocol.Http, null, null, IisSniOutcome.NotApplicable),
            (IisBindingProtocol.Http, true, true, IisSniOutcome.InvalidEvidence),
            (IisBindingProtocol.Unknown, true, true, IisSniOutcome.Unobserved)
        ];
        foreach (var (protocol, sni, host, expected) in bindings)
            check(IisConfigurationEvidence.ClassifySni(protocol, sni, host) == expected, $"Unexpected IIS SNI outcome: {expected}.");

        return settings.Length + bindings.Length;
    }
}
