using System.Text.Json;
using EMI.Application.Analysis;

internal static class ApplicationRuntimeComponentHealthTests
{
    internal static void Run(Action<bool, string> check)
    {
        Guid site = new(101, 0, 0, new byte[8]), pool = new(102, 0, 0, new byte[8]),
             service = new(103, 0, 0, new byte[8]), process = new(104, 0, 0, new byte[8]);

        var required = new RequiredRuntimeComponent[]
        {
            new(site, ApplicationRuntimeKind.Site), new(pool, ApplicationRuntimeKind.Pool),
            new(service, ApplicationRuntimeKind.Service), new(process, ApplicationRuntimeKind.Process)
        };
        var evidence = new ApplicationRuntimeObservation[]
        {
            new(site, ApplicationRuntimeKind.Site, ApplicationRuntimeState.ObservedRunning),
            new(pool, ApplicationRuntimeKind.Pool, ApplicationRuntimeState.Transitional),
            new(service, ApplicationRuntimeKind.Service, ApplicationRuntimeState.ObservedStopped),
            new(process, ApplicationRuntimeKind.Process, ApplicationRuntimeState.Unavailable)
        };
        var result = ApplicationRuntimeComponentHealth.Evaluate(required, evidence);
        check(result.Readiness is { State: ApplicationReadinessState.Failed, Passed: 1, Failed: 1,
                Unknown: 1, Incomplete: 1 } && result.ByKind.Select(row => row.Kind).SequenceEqual(
                new[] { ApplicationRuntimeKind.Site, ApplicationRuntimeKind.Pool,
                    ApplicationRuntimeKind.Service, ApplicationRuntimeKind.Process }),
            "The four runtime kinds retain independent readiness and a known required failure is decisive");
        check(result.ByKind.Single(item => item.Kind == ApplicationRuntimeKind.Pool).Readiness is { Incomplete: 1 } &&
            result.ByKind.Single(item => item.Kind == ApplicationRuntimeKind.Process).Readiness is
                { State: ApplicationReadinessState.Indeterminate, Unknown: 1 },
            "Transition and denied/unknown observation cannot certify availability");
        var wrongKind = ApplicationRuntimeComponentHealth.Evaluate(required,
            [new(site, ApplicationRuntimeKind.Process, ApplicationRuntimeState.ObservedRunning)]);
        check(wrongKind.WrongKindRows == 1 && wrongKind.Readiness is { Missing: 4, Passed: 0 },
            "Evidence from the wrong component kind must not satisfy the required component");
        var conflict = ApplicationRuntimeComponentHealth.Evaluate(required,
            [evidence[0], evidence[0] with { State = ApplicationRuntimeState.ObservedStopped }]);
        check(conflict.Readiness is { Conflicting: 1, State: ApplicationReadinessState.Indeterminate },
            "Conflicting observations do not produce a false pass or definitive failure");
        var valid = ApplicationRuntimeComponentHealth.Evaluate(required,
            evidence.Select(row => row with { State = ApplicationRuntimeState.ObservedRunning }).ToArray());
        check(valid.Readiness.State == ApplicationReadinessState.RequirementsMet &&
            !JsonSerializer.Serialize(valid).Contains(service.ToString(), StringComparison.Ordinal),
            "Only supplied readiness outcomes and counts are returned, not opaque component identities");
        check(ApplicationRuntimeComponentHealth.Evaluate([.. required, required[0]], evidence).Readiness.State
            == ApplicationReadinessState.InvalidScope, "Duplicate required keys fail closed");
    }
}
