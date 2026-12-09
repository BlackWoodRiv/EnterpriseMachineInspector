using EMI.Application.Analysis;

internal static class BackupSoftwareServiceEvidenceTests
{
    internal static void Run(Action<bool, string> check)
    {
        var a = Guid.Parse("247a0feb-42f3-4848-bccf-92397390d34b");
        var b = Guid.Parse("956e3194-b535-4029-a724-d5d37b049f6c");
        var service1 = Guid.Parse("5a700256-0a47-4a2d-85c1-a00bd023401a");
        var service2 = Guid.Parse("0a700256-0a47-4a2d-85c1-a00bd023401a");
        BackupRegistrationObservation[] registrations = [new(a, true), new(a, true)];
        BackupServiceObservation[] services = [
            new(a, service1, BackupServiceState.Running), new(a, service2, BackupServiceState.Stopped),
            new(a, service1, BackupServiceState.Unknown), new(b, service1, BackupServiceState.Running)
        ];
        var result = BackupSoftwareServiceEvidence.Assess([b, a], registrations, services);
        check(result[0] is { Registration: BackupRegistrationState.Registered, ObservedServices.Count: 2 } &&
            result[0].ObservedServices.Select(item => item.State)
                .SequenceEqual([BackupServiceState.Stopped, BackupServiceState.Running]) &&
            result[1] is { Registration: BackupRegistrationState.Unknown, ObservedServices.Count: 1 },
            "Different observed services remain distinct; their states do not prove registered software");
        var conflict = BackupSoftwareServiceEvidence.Assess([a, b], [
            new(a, true), new(a, false), new(b, false)
        ], [new(a, service1, BackupServiceState.Running), new(a, service1, BackupServiceState.Stopped)]);
        check(conflict[0].Registration == BackupRegistrationState.Conflicting &&
            conflict[0].ObservedServices.Single().State == BackupServiceState.Conflicting &&
            conflict[1] is { Registration: BackupRegistrationState.ExplicitlyNotRegistered, ObservedServices.Count: 0 },
            "Conflicting claims about one service and explicit registration absence remain separate");
        var missing = BackupSoftwareServiceEvidence.Assess([a], [], []);
        check(missing.Single() is { Registration: BackupRegistrationState.Unknown, ObservedServices.Count: 0 } &&
            BackupSoftwareServiceEvidence.Assess([a], [], [new(a, service1, BackupServiceState.Unknown)])
                .Single().ObservedServices.Single().State == BackupServiceState.Unknown,
            "Missing evidence is not fabricated into an explicit absence or active backup");
        check(Reject(() => BackupSoftwareServiceEvidence.Assess([a], [new(b, true)], [])) &&
            Reject(() => BackupSoftwareServiceEvidence.Assess([a], [], [new(a, Guid.Empty, BackupServiceState.Running)])) &&
            Reject(() => BackupSoftwareServiceEvidence.Assess([a], [],
                Enumerable.Repeat(services[0], BackupSoftwareServiceEvidence.MaxRowsPerSource + 1))),
            "Unapproved identities, malformed services and excessive input fail closed");
    }

    private static bool Reject(Action operation)
    {
        try { operation(); }
        catch (ArgumentException) { return true; }
        return false;
    }
}
