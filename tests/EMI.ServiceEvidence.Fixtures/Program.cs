using System.Text.Json;
using EMI.Application.Analysis;

int checks = 0;
void Check(bool pass, string message)
{
    if (!pass) throw new InvalidOperationException(message);
    checks++;
}

const ServiceConfigCoverage complete = ServiceConfigCoverage.Complete;
const ServiceConfigCoverage partial = ServiceConfigCoverage.Partial;
const ServiceConfigCoverage denied = ServiceConfigCoverage.AccessDenied;
Guid opaque = Guid.NewGuid(), second = Guid.NewGuid();
var service = new ServiceDependencyReference(opaque, ServiceDependencyKind.Service);
var group = new ServiceDependencyReference(opaque, ServiceDependencyKind.LoadOrderGroup);
var start = new ServiceTriggerDeclaration(ServiceTriggerDirection.Start, ServiceTriggerKind.Device);
var stop = new ServiceTriggerDeclaration(ServiceTriggerDirection.Stop, ServiceTriggerKind.Network);
var restart = new ServiceRecoveryStep(ServiceRecoveryAction.RestartService, 1500);
var command = new ServiceRecoveryStep(ServiceRecoveryAction.RunCommand, 4000);
var ignore = new ServiceRecoveryStep(ServiceRecoveryAction.None, 0);
var result = ServiceConfigurationEvidence.Summarize(new(complete, [group, service, service, service with { Key = second }]),
    new(complete, [start, stop, start]), new(complete, [restart, command, ignore]), 60, false);
Check(result.DependsOn == new ServiceDependencySummary(complete, 2, 1),
    "Duplicate service references do not inflate totals, and load-order groups have independent identity.");
Check(result.Triggers.Observations.SequenceEqual([start, stop, start]),
    "Trigger direction, order and repeated declarations survive without trigger arguments.");
Check(result.Recovery.Steps.SequenceEqual([restart, command, ignore]) &&
    result.Recovery.FailureCountResetSeconds == 60 && result.Recovery.CountNonCrashFailures == false,
    "Recovery action order and delay milliseconds are distinct from reset seconds.");
Check(!JsonSerializer.Serialize(result).Contains(opaque.ToString(), StringComparison.Ordinal),
    "Opaque dependency identities are not exported.");
var missing = ServiceConfigurationEvidence.Summarize(new(partial, [group]), new(denied, []),
    new(ServiceConfigCoverage.NotCollected, []));
Check(missing.DependsOn is { Coverage: partial, Services: null, Groups: 1 } &&
    missing.Triggers.Coverage == denied && missing.Recovery.Coverage == ServiceConfigCoverage.NotCollected,
    "A partial zero is unknown and native read states remain independently visible.");
Check(ServiceConfigurationEvidence.Summarize(new(complete, []), new(complete, []), new(complete, [])).DependsOn is
    { Services: 0, Groups: 0 }, "A complete empty list explicitly establishes zero declared dependencies.");
var contradiction = ServiceConfigurationEvidence.Summarize(new(denied, [service]), new(complete, [start]), new(denied, []), 5);
Check(contradiction.DependsOn.Coverage == ServiceConfigCoverage.Invalid &&
    contradiction.Triggers.Observations.SequenceEqual([start]) && contradiction.Recovery.Coverage == ServiceConfigCoverage.Invalid,
    "Contradictory claims on two axes do not discard valid trigger evidence.");
var invalid = ServiceConfigurationEvidence.Summarize(new(complete, [service]), new(complete, [start with { Kind = (ServiceTriggerKind)99 }]),
    new(complete, [restart with { Action = (ServiceRecoveryAction)99 }]));
Check(invalid.DependsOn.Services == 1 && invalid.Triggers.Coverage == ServiceConfigCoverage.Invalid &&
    invalid.Recovery.Coverage == ServiceConfigCoverage.Invalid,
    "Unknown declaration enums are rejected without affecting independent observations.");
Check(ServiceConfigurationEvidence.Summarize(new(complete, []), new(complete, []),
    new(complete, Enumerable.Repeat(restart, ServiceConfigurationEvidence.MaximumRecoverySteps + 1).ToArray())).Recovery is
    { Coverage: ServiceConfigCoverage.LimitExceeded, Steps.Count: 0 }, "Resource limits do not silently truncate ordered recovery steps.");
Console.WriteLine($"Service configuration fixture: {checks} checks passed.");
