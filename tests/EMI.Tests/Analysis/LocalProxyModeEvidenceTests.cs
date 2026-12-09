using EMI.Application.Analysis;

internal static class LocalProxyModeEvidenceTests
{
    internal static void Run(Action<bool, string> check)
    {
        const LocalProxyCoverage observed = LocalProxyCoverage.Observed;
        const LocalProxyScope user = LocalProxyScope.CurrentUser;
        check(LocalProxyModeEvidence.Evaluate(user, observed, new(false, false, false)).Mode ==
                LocalProxyMode.DirectConfigured &&
            LocalProxyModeEvidence.Evaluate(user, observed, new(false, null, false)).Mode ==
                LocalProxyMode.Unknown, "Direct mode requires three explicit false flags");
        check(LocalProxyModeEvidence.Evaluate(user, observed, new(true, false, false)).Mode ==
                LocalProxyMode.ManualConfigured &&
            LocalProxyModeEvidence.Evaluate(user, observed, new(false, true, false)).Mode ==
                LocalProxyMode.AutoConfigurationConfigured &&
            LocalProxyModeEvidence.Evaluate(user, observed, new(false, false, true)).Mode ==
                LocalProxyMode.AutoDetectConfigured, "Different declared proxy mechanisms remain distinct");
        var machine = LocalProxyModeEvidence.Evaluate(LocalProxyScope.Machine, observed, new(true, false, true));
        var policy = LocalProxyModeEvidence.Evaluate(LocalProxyScope.Policy, observed, new(true, null, false));
        check(machine is { Scope: LocalProxyScope.Machine, Mode: LocalProxyMode.MultipleConfigured } &&
            policy is { Scope: LocalProxyScope.Policy, Mode: LocalProxyMode.Unknown, Flags.Manual: true },
            "Mixed and incomplete configurations retain flags and scope without resolving precedence");
        check(LocalProxyModeEvidence.Evaluate(user, LocalProxyCoverage.AccessDenied) is
                { Mode: LocalProxyMode.Unknown, Flags: null, Coverage: LocalProxyCoverage.AccessDenied } &&
            Reject(() => LocalProxyModeEvidence.Evaluate(user, LocalProxyCoverage.Unavailable, new(false, false, false))) &&
            Reject(() => LocalProxyModeEvidence.Evaluate((LocalProxyScope)99, observed, new(false, false, false))),
            "Denied or inconsistent evidence cannot fabricate direct mode");
    }

    private static bool Reject(Action operation)
    {
        try { operation(); }
        catch (ArgumentException) { return true; }
        return false;
    }
}
