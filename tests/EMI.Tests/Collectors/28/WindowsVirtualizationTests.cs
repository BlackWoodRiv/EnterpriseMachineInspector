using EMI.Domain;
using EMI.Infrastructure.Windows;
using EMI.Infrastructure.Windows.Collectors;

internal static class WindowsVirtualizationTests
{
    private static async Task CheckApprovedWslRegistrationAsync(Action<bool, string> check)
    {
        var now = DateTimeOffset.UtcNow;
        const string group = "virtualization:wsl:registrations";
        IReadOnlyList<Observation> Project(string status, params WindowsWslRegistrationInventory.Registration[] records) =>
            WindowsWslRegistrationInventory.Project(new(status, records), now, default);
        Observation Find(IReadOnlyList<Observation> rows, string entity, string field) =>
            rows.Single(row => row.Entity == entity && row.Field == field);

        var valid = Project("Observed", new(1, "Present"), new(2, "Present"));
        check(Find(valid, group, "registeredDistributionCount").Value is 2 &&
            Find(valid, group, "sampledWsl1Count").Value is 1 &&
            Find(valid, group, "sampledWsl2Count").Value is 1 &&
            Find(valid, group + ":2", "distributionGeneration").Value is 2,
            "Approved registration metadata distinguishes WSL generations");
        check(valid.Where(row => row.Field == "distributionState").All(row =>
            row.Value is null && row.ValueStatus == "NotCollected") &&
            valid.All(row => row.Classification == DataClassification.Restricted),
            "Registry registration never implies guest runtime state");
        var partial = Project("Observed", new(1, "Present"), new(null, "NotAccessible"), new(3, "Present"));
        check(Find(partial, group, "registrationCoverage").Value is "Partial" &&
            Find(partial, group, "registeredDistributionCount").Value is null &&
            Find(partial, group, "sampledUnknownGenerationCount").Value is 2 &&
            Find(partial, group + ":2", "distributionGeneration").ValueStatus == "NotAccessible",
            "Missing and invalid generation metadata do not become known or a complete count");
        check(Find(Project("Observed"), group, "registeredDistributionCount").Value is 0 &&
            Find(Project("RegistrationStoreNotFound"), group, "registeredDistributionCount").Value is null &&
            Find(Project("AccessDenied"), group, "registeredDistributionCount").ValueStatus == "NotAccessible",
            "Empty registration store, absent store and access denial remain distinct");
        var bounded = Project("Observed", Enumerable.Repeat(
            new WindowsWslRegistrationInventory.Registration(2, "Present"),
            WindowsWslRegistrationInventory.MaximumRegistrations + 1).ToArray());
        check(Find(bounded, group, "registrationCoverage").Value is "Partial" &&
            Find(bounded, group, "sampledRegistrationCount").Value is WindowsWslRegistrationInventory.MaximumRegistrations,
            "Oversized provider rows cannot claim an exact registration count");
        check(WindowsWslRegistrationInventory.NormalizeGeneration(1) == 1 &&
            WindowsWslRegistrationInventory.NormalizeGeneration(2) == 2 &&
            WindowsWslRegistrationInventory.NormalizeGeneration("2") is null &&
            WindowsWslRegistrationInventory.NormalizeGeneration(0) is null,
            "Only explicit supported DWORD generations are accepted");
        using var cancel = new CancellationTokenSource();
        cancel.Cancel();
        bool cancelled = false;
        try { WindowsWslRegistrationInventory.Project(new("Observed", []), now, cancel.Token); }
        catch (OperationCanceledException) { cancelled = true; }
        check(cancelled, "Registration projection observes cancellation");
        int reads = 0;
        var approved = new WindowsVirtualizationCollector(() => true, _ => false, () => 0,
            _ => { reads++; return valid; });
        var result = await approved.CollectAsync(default);
        check(reads == 1 && result.Observations.Any(row => row.Field == "registeredDistributionCount") &&
            result.Observations.Any(row => row.Field == "hypervisorPresentReported"),
            "The explicitly scoped collector combines registration and baseline CPU evidence");
        var ordinary = await new WindowsVirtualizationCollector(() => true, _ => false, () => 0).CollectAsync(default);
        check(!ordinary.Observations.Any(row => row.Entity.StartsWith(group, StringComparison.Ordinal)),
            "Ordinary module 28 never expands into WSL registration collection");
    }

    internal static async Task RunAsync(Action<bool, string> check)
    {
        await CheckApprovedWslRegistrationAsync(check);
        var requests = new List<uint>();
        var collector = new WindowsVirtualizationCollector(() => true, feature =>
        {
            requests.Add(feature);
            return feature == WindowsVirtualizationCollector.FirmwareVirtualization;
        }, () => unchecked((int)0x80000005));

        var result = await collector.CollectAsync(default);
        check(result.Status == RunStatus.Partial && requests.SequenceEqual(new uint[] { 20, 21 }),
            "The collector queries only the documented processor capabilities");
        var fields = result.Observations.ToDictionary(item => item.Field);
        check(fields["firmwareVirtualizationReported"] is { Value: true, EvidenceType: "Observed" } &&
            fields["secondLevelAddressTranslationReported"] is { Value: false, ValueStatus: "Present" },
            "Reported feature absence remains an observed false, without inferring VM identity");

        check(fields["hypervisorPresentReported"] is
            { Value: true, Source: "CPUID.01H:ECX[31]", ValueStatus: "Present" },
            "The set CPUID hypervisor bit is reported with exact provenance");

        async Task<Observation> HypervisorObservation(int? cpuid)
        {
            var fixture = new WindowsVirtualizationCollector(() => true, _ => false, () => cpuid);
            return (await fixture.CollectAsync(default)).Observations.Single(item => item.Field == "hypervisorPresentReported");
        }

        check(await HypervisorObservation(0x7FFFFFFF) is { Value: false, ValueStatus: "Present" },
            "Other CPUID bits do not imply hypervisor presence");
        check(await HypervisorObservation(null) is { Value: null, ValueStatus: "NotSupported" },
            "Unavailable CPUID support remains distinct from an observed clear bit");

        foreach (var (fixtureBits, expected) in new (int?, string)[]
        {
            (int.MinValue, "ObservedBitSet"), (0, "ObservedBitClear"), (null, "NotSupported")
        })
        {
            int cpuidReads = 0;
            var fixture = new WindowsVirtualizationCollector(() => true, _ => true, () =>
            {
                cpuidReads++;
                return fixtureBits;
            });
            var coverage = await fixture.CollectAsync(default);
            var row = coverage.Observations.Single(item => item.Field == "hypervisorProbeCoverage");
            check(cpuidReads == 1 && row is
                { Entity: "virtualization:coverage", Source: "CPUID.01H:ECX[31]", EvidenceType: "Inferred" } &&
                Equals(row.Value, expected),
                "Coverage distinguishes a clear bit from an unsupported observation and uses the existing sample only");
        }

        var unsupported = new WindowsVirtualizationCollector(() => false,
            _ => throw new InvalidOperationException(), () => throw new InvalidOperationException());
        check((await unsupported.CollectAsync(default)).Status == RunStatus.NotSupported &&
            WindowsInventory.CreateCollectors().Single(module => module.Descriptor.Id == "28") is WindowsVirtualizationCollector,
            "Module 28 is independently registered and platform-guarded");
    }
}
