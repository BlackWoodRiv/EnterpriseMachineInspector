using EMI.Domain;
using EMI.Infrastructure.Windows;
using EMI.Infrastructure.Windows.Collectors;

internal static class WindowsVirtualizationTests
{
    internal static async Task RunAsync(Action<bool, string> check)
    {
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
