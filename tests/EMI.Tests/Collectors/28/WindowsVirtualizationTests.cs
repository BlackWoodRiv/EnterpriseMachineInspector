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

    private static async Task CheckApprovedHyperVAsync(Action<bool, string> check)
    {
        var now = DateTimeOffset.UtcNow;
        var id = Guid.NewGuid();
        const string setting = "Msvm_VirtualSystemSettingData.InstanceID=\"fixture-setting\"";
        const string cpu = "Msvm_ProcessorSettingData.InstanceID=\"fixture-cpu\"";
        const string disk = "Msvm_StorageAllocationSettingData.InstanceID=\"fixture-vhd\"";
        const string cd = "Msvm_StorageAllocationSettingData.InstanceID=\"fixture-cd\"";
        const string net = "Msvm_SyntheticEthernetPortSettingData.InstanceID=\"fixture-nic\"";
        const string allocation = "Msvm_EthernetPortAllocationSettingData.InstanceID=\"fixture-allocation\"";
        var vms = new WindowsCpuDimmInventory.Sample<WindowsHyperVInventory.Vm>("Observed", [new(id, 2)]);
        var settings = new WindowsCpuDimmInventory.Sample<WindowsHyperVInventory.Setting>("Observed", [new(id, setting)]);
        var links = new WindowsCpuDimmInventory.Sample<WindowsHyperVInventory.Link>("Observed",
            [new(setting, cpu), new(setting, disk), new(setting, cd), new(setting, net), new(setting, allocation)]);
        var cpus = new WindowsCpuDimmInventory.Sample<WindowsHyperVInventory.Cpu>("Observed", [new(cpu, 4)]);
        var memory = new WindowsCpuDimmInventory.Sample<WindowsHyperVInventory.Memory>("Observed", [new(id, 1048576, 2048)]);
        var storage = new WindowsCpuDimmInventory.Sample<WindowsHyperVInventory.Storage>("Observed", [new(disk, true), new(cd, false)]);
        IReadOnlyList<Observation> Project(WindowsCpuDimmInventory.Sample<WindowsHyperVInventory.Vm> v,
            WindowsCpuDimmInventory.Sample<WindowsHyperVInventory.Setting> s,
            WindowsCpuDimmInventory.Sample<WindowsHyperVInventory.Link> a,
            WindowsCpuDimmInventory.Sample<WindowsHyperVInventory.Cpu> c,
            WindowsCpuDimmInventory.Sample<WindowsHyperVInventory.Memory> m,
            WindowsCpuDimmInventory.Sample<WindowsHyperVInventory.Storage> d) =>
            WindowsHyperVInventory.Project(v, s, a, c, m, d, now, now, default);
        const string entity = "virtualization:hyperv:vm:1";
        Observation Find(IReadOnlyList<Observation> rows, string field) =>
            rows.Single(row => row.Entity == entity && row.Field == field);

        var good = Project(vms, settings, links, cpus, memory, storage);
        check(Find(good, "vmState").Value is "Running" &&
            Find(good, "virtualProcessorCount").Value is 4UL &&
            Find(good, "assignedMemoryBytes").Value is 2147483648UL &&
            Find(good, "virtualDiskAssociationCount").Value is 1 &&
            Find(good, "virtualNetworkAdapterAssociationCount").Value is 1 &&
            Find(good, "virtualNetworkAllocationAssociationCount").Value is 1,
            "Approved VM state and resources use independently observed association evidence");
        check(good.All(row => row.Classification == DataClassification.Restricted &&
            !Convert.ToString(row.Value)!.Contains("fixture-", StringComparison.Ordinal) &&
            !Convert.ToString(row.Value)!.Contains(id.ToString(), StringComparison.OrdinalIgnoreCase)),
            "No correlation keys or raw VM identifiers enter the observations");
        var denied = Project(vms, settings, links, cpus, new("AccessDenied", []), storage);
        check(Find(denied, "assignedMemoryBytes").ValueStatus == "NotAccessible" &&
            Find(denied, "virtualProcessorCount").Value is 4UL, "Memory denial preserves other evidence");
        var partial = Project(vms, settings, new("Partial", links.Rows), cpus, memory, storage);
        check(Find(partial, "virtualDiskAssociationCount").Value is null &&
            Find(partial, "virtualNetworkAdapterAssociationCount").ValueStatus == "PartialSource",
            "A truncated association source cannot manufacture complete counts");
        var duplicate = Project(vms, settings, new("Observed", [..links.Rows, links.Rows[0]]), cpus, memory, storage);
        check(Find(duplicate, "resourceAssociationCoverage").Value is "DuplicateAssociation" &&
            Find(duplicate, "virtualProcessorCount").Value is null, "Duplicate associations remain ambiguous");
        var missing = Project(vms, settings, links, cpus, memory, new("Observed", [new(cd, false)]));
        check(Find(missing, "virtualDiskAssociationCount").ValueStatus == "Unresolved" &&
            Find(missing, "virtualNetworkAdapterAssociationCount").Value is 1,
            "Missing storage evidence does not erase network adapter counts");
        var empty = Project(vms, settings, new("Observed", [new(setting, cpu)]), cpus, memory, new("Observed", []));
        check(Find(empty, "virtualDiskAssociationCount").Value is 0 &&
            Find(empty, "virtualNetworkAdapterAssociationCount").Value is 0,
            "Zero associations require a complete provider sample");
        var stale = WindowsHyperVInventory.Project(vms, settings, links, cpus, memory, storage,
            now, now.AddMinutes(3), default);
        check(Find(stale, "resourceAssociationCoverage").Value is "OutsideComparisonWindow" &&
            Find(stale, "assignedMemoryBytes").Value is null, "Stale multi-source captures do not establish joins");
        check(WindowsHyperVInventory.Key(@"\\HOST\root\virtualization\v2:" + cpu, "Msvm_ProcessorSettingData", "HOST") == cpu &&
            WindowsHyperVInventory.Key(@"\\OTHER\root\virtualization\v2:" + cpu, "Msvm_ProcessorSettingData", "HOST") is null &&
            WindowsHyperVInventory.MemoryBytes(ulong.MaxValue, 2) is null &&
            WindowsHyperVInventory.MemoryBytes(1048576, 0) == 0 &&
            WindowsHyperVInventory.State(32768) == "Paused" && WindowsHyperVInventory.State(0) is null,
            "Local reference scope, memory overflow and unknown VM states are explicit");
        using var cancel = new CancellationTokenSource();
        cancel.Cancel();
        bool cancelled = false;
        try { WindowsHyperVInventory.Project(vms, settings, links, cpus, memory, storage, now, now, cancel.Token); }
        catch (OperationCanceledException) { cancelled = true; }
        check(cancelled, "Hyper-V projection observes cancellation");
        int reads = 0;
        var approved = await new WindowsVirtualizationCollector(() => true, _ => false, () => 0,
            readHyperV: _ => { reads++; return good; }).CollectAsync(default);
        var ordinary = await new WindowsVirtualizationCollector(() => true, _ => false, () => 0).CollectAsync(default);
        check(reads == 1 && approved.Observations.Any(row => row.Field == "assignedMemoryBytes") &&
            ordinary.Observations.All(row => !row.Entity.StartsWith("virtualization:hyperv", StringComparison.Ordinal)),
            "Hyper-V is separately approved and never enabled by ordinary profiles");
    }

    internal static async Task RunAsync(Action<bool, string> check)
    {
        await CheckApprovedHyperVAsync(check);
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
