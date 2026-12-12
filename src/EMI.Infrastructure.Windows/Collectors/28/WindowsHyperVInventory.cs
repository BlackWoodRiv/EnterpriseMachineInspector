using EMI.Domain;

namespace EMI.Infrastructure.Windows.Collectors;

/// <summary>Explicitly approved, local Hyper-V provider metadata. Correlation keys remain
/// in memory; no guest names, disk paths, network addresses, guest reads or VM operations.</summary>
internal static class WindowsHyperVInventory
{
    private const string Namespace = @"root\virtualization\v2";
    private const int Limit = WindowsCpuDimmInventory.MaximumRows;
    private const string SettingsClass = "Msvm_VirtualSystemSettingData";
    private const string ProcessorClass = "Msvm_ProcessorSettingData";
    private const string StorageClass = "Msvm_StorageAllocationSettingData";
    private const string SyntheticClass = "Msvm_SyntheticEthernetPortSettingData";
    private const string EmulatedClass = "Msvm_EmulatedEthernetPortSettingData";
    private const string NetworkClass = "Msvm_EthernetPortAllocationSettingData";
    private const string Source = "Local Hyper-V WMI V2 (explicitly approved)";
    private static readonly StringComparer Keys = StringComparer.OrdinalIgnoreCase;
    internal sealed record Vm(Guid? Id, uint? State);
    internal sealed record Setting(Guid? VmId, string? Key);
    internal sealed record Link(string? SettingKey, string? ResourceKey);
    internal sealed record Cpu(string? Key, ulong? Count);
    internal sealed record Memory(Guid? VmId, ulong? BlockSize, ulong? Blocks);
    internal sealed record Storage(string? Key, bool? IsVirtualDisk);

    internal static IReadOnlyList<Observation> Read(CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        if (!OperatingSystem.IsWindows()) return [];
        var started = DateTimeOffset.UtcNow;
        var vms = WindowsCpuDimmInventory.Query<Vm>(
            "SELECT Name, EnabledState FROM Msvm_ComputerSystem WHERE Caption = 'Virtual Machine'",
            r => new Vm(Id((object?)r.Name), WindowsDiskInventory.Code((object?)r.EnabledState)), token, Namespace);
        if (!Usable(vms) || vms.Rows.Count == 0)
            return Project(vms, new("NotCollected", []), new("NotCollected", []), new("NotCollected", []),
                new("NotCollected", []), new("NotCollected", []), started, DateTimeOffset.UtcNow, token);
        var settings = WindowsCpuDimmInventory.Query<Setting>(
            "SELECT InstanceID, VirtualSystemIdentifier FROM Msvm_VirtualSystemSettingData WHERE VirtualSystemType = 'Microsoft:Hyper-V:System:Realized'",
            r => new Setting(Id((object?)r.VirtualSystemIdentifier), Key((object?)r.Path_.RelPath, SettingsClass)), token, Namespace);
        var links = WindowsCpuDimmInventory.Query<Link>(
            "SELECT GroupComponent, PartComponent FROM Msvm_VirtualSystemSettingDataComponent",
            r => new Link(Key((object?)r.GroupComponent, SettingsClass), Key((object?)r.PartComponent)), token, Namespace);
        var cpus = WindowsCpuDimmInventory.Query<Cpu>("SELECT InstanceID, VirtualQuantity FROM Msvm_ProcessorSettingData",
            r => new Cpu(Key((object?)r.Path_.RelPath, ProcessorClass), WindowsCpuDimmInventory.ToULong((object?)r.VirtualQuantity)), token, Namespace);
        var memory = WindowsCpuDimmInventory.Query<Memory>("SELECT SystemName, BlockSize, NumberOfBlocks FROM Msvm_Memory",
            r => new Memory(Id((object?)r.SystemName), WindowsStorageActivity.Unsigned((object?)r.BlockSize),
                WindowsStorageActivity.Unsigned((object?)r.NumberOfBlocks)), token, Namespace);
        var storage = WindowsCpuDimmInventory.Query<Storage>(
            "SELECT InstanceID, ResourceSubType FROM Msvm_StorageAllocationSettingData",
            r => new Storage(Key((object?)r.Path_.RelPath, StorageClass), DiskSubtype((object?)r.ResourceSubType)), token, Namespace);
        return Project(vms, settings, links, cpus, memory, storage, started, DateTimeOffset.UtcNow, token);
    }

    internal static Guid? Id(object? raw) => raw is string value && value.Length is 36 or 38 &&
        Guid.TryParse(value, out var guid) && guid != Guid.Empty ? guid : null;

    // WMI references are inert comparison strings. Never bind to, dereference, or run a query
    // using a reference returned by the provider. Reject nonlocal absolute references.
    internal static string? Key(object? raw, string? expectedClass = null, string? machine = null)
    {
        if (raw is not string path || path.Length is < 1 or > 2048 || path.Any(char.IsControl)) return null;
        machine ??= Environment.MachineName;
        if (path.StartsWith(@"\\", StringComparison.Ordinal))
        {
            string local = @"\\" + machine + "\\" + Namespace + ":";
            string dot = @"\\.\" + Namespace + ":";
            if (path.StartsWith(local, StringComparison.OrdinalIgnoreCase)) path = path[local.Length..];
            else if (path.StartsWith(dot, StringComparison.OrdinalIgnoreCase)) path = path[dot.Length..];
            else return null;
        }
        else if (path.StartsWith(Namespace + ":", StringComparison.OrdinalIgnoreCase))
            path = path[(Namespace.Length + 1)..];
        int separator = path.IndexOf('.');
        if (separator <= 0 || !path.AsSpan(0, separator).ToString().StartsWith("Msvm_", StringComparison.OrdinalIgnoreCase) ||
            !path[..separator].All(c => char.IsAsciiLetterOrDigit(c) || c == '_') ||
            expectedClass is not null && !Keys.Equals(path[..separator], expectedClass) ||
            !path[(separator + 1)..].StartsWith("InstanceID=\"", StringComparison.OrdinalIgnoreCase) ||
            !path.EndsWith('"') || path.Length <= separator + 13)
            return null;
        return path;
    }

    private static bool IsClass(string key, string kind) => key.StartsWith(kind + ".", StringComparison.OrdinalIgnoreCase);
    internal static bool? DiskSubtype(object? raw) => raw is string { Length: > 0 and <= 128 } s
        ? Keys.Equals(s, "Microsoft:Hyper-V:Virtual Hard Disk") : null;

    internal static string? State(uint? code) => code switch
    {
        2 => "Running", 3 => "Off", 32768 => "Paused", 32769 => "Suspended",
        4 => "ShuttingDown", 10 => "Starting", _ => null
    };

    internal static ulong? MemoryBytes(ulong? blockSize, ulong? blocks) =>
        blockSize is > 0 && blocks.HasValue && blocks.Value <= ulong.MaxValue / blockSize.Value
            ? blocks.Value * blockSize.Value : null;

    internal static IReadOnlyList<Observation> Project(WindowsCpuDimmInventory.Sample<Vm> vms,
        WindowsCpuDimmInventory.Sample<Setting> settings, WindowsCpuDimmInventory.Sample<Link> links,
        WindowsCpuDimmInventory.Sample<Cpu> cpus, WindowsCpuDimmInventory.Sample<Memory> memory,
        WindowsCpuDimmInventory.Sample<Storage> storage, DateTimeOffset started, DateTimeOffset at, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        var rows = new List<Observation>();
        var vv = Bounded(vms);
        var ss = Bounded(settings);
        var ll = Bounded(links);
        var cc = Bounded(cpus);
        var mm = Bounded(memory);
        var dd = Bounded(storage);
        const string group = "virtualization:hyperv";
        bool comparable = started != default && at >= started && at - started <= TimeSpan.FromMinutes(2);
        bool vmComplete = Complete(vms) && vv.All(v => v.Id.HasValue) &&
            vv.Select(v => v.Id).Distinct().Count() == vv.Length;
        bool settingsComplete = Complete(settings) && ss.All(s => s.VmId.HasValue && s.Key is not null);
        bool linksComplete = Complete(links) && ll.All(link => link.SettingKey is not null && link.ResourceKey is not null);
        Add(group, "vmSourceCoverage", Complete(vms) && !vmComplete ? "Partial" : Coverage(vms));
        Add(group, "settingSourceCoverage", Coverage(settings));
        Add(group, "associationSourceCoverage", Coverage(links));
        Add(group, "cpuSourceCoverage", Coverage(cpus));
        Add(group, "memorySourceCoverage", Coverage(memory));
        Add(group, "storageSourceCoverage", Coverage(storage));
        Add(group, "inventoryCount", vmComplete ? vv.Length : null,
            vmComplete ? "Present" : Missing(vms), "count");
        if (Usable(vms)) Add(group, "sampledVmCount", vv.Length, unit: "count");

        for (int i = 0; i < vv.Length; i++)
        {
            token.ThrowIfCancellationRequested();
            var vm = vv[i];
            string entity = FormattableString.Invariant($"{group}:vm:{i + 1}");
            bool uniqueVm = vm.Id.HasValue && vv.Count(v => v.Id == vm.Id) == 1;
            Add(entity, "vmState", uniqueVm ? State(vm.State) : null,
                !uniqueVm ? "AmbiguousVm" : State(vm.State) is null ? "Unresolved" : "Present");
            var matchedMemory = uniqueVm ? mm.Where(m => m.VmId == vm.Id).Take(2).ToArray() : [];
            ulong? bytes = matchedMemory.Length == 1 ? MemoryBytes(matchedMemory[0].BlockSize, matchedMemory[0].Blocks) : null;
            string memoryStatus = !uniqueVm ? "AmbiguousVm" : !comparable ? "OutsideComparisonWindow" :
                !Complete(memory) ? Missing(memory) : matchedMemory.Length == 0 ? "NotObserved" :
                matchedMemory.Length != 1 ? "AmbiguousMemoryRecord" : bytes.HasValue ? "Present" : "Unresolved";
            Add(entity, "assignedMemoryBytes", memoryStatus == "Present" ? bytes : null,
                memoryStatus, "bytes", "Inferred");

            var candidates = uniqueVm ? ss.Where(s => s.VmId == vm.Id).Take(2).ToArray() : [];
            string? setting = candidates.Length == 1 ? candidates[0].Key : null;
            string state = !uniqueVm ? "AmbiguousVm" : !comparable ? "OutsideComparisonWindow" :
                !settingsComplete ? Missing(settings) : !linksComplete ? Missing(links) :
                setting is null || ss.Count(s => Keys.Equals(s.Key, setting)) != 1 ? "SettingNotUniquelyObserved" : "Observed";
            var associated = state == "Observed" ? ll.Where(link => Keys.Equals(link.SettingKey, setting))
                .Select(link => link.ResourceKey!).ToArray() : [];
            if (associated.Distinct(Keys).Count() != associated.Length) state = "DuplicateAssociation";
            Add(entity, "resourceAssociationCoverage", state);

            var cpuKeys = associated.Where(key => IsClass(key, ProcessorClass)).ToArray();
            var cpuRows = cpuKeys.Length == 1 ? cc.Where(c => Keys.Equals(c.Key, cpuKeys[0])).Take(2).ToArray() : [];
            ulong? count = cpuRows.Length == 1 && cpuRows[0].Count is > 0 and <= 8192 ? cpuRows[0].Count : null;
            string cpuStatus = state != "Observed" ? state : !Complete(cpus) ? Missing(cpus) :
                count.HasValue ? "Present" : "Unresolved";
            Add(entity, "virtualProcessorCount", cpuStatus == "Present" ? count : null, cpuStatus, "count");

            var diskKeys = associated.Where(key => IsClass(key, StorageClass)).ToArray();
            int diskCount = 0;
            bool diskKnown = true;
            foreach (var key in diskKeys)
            {
                token.ThrowIfCancellationRequested();
                var matches = dd.Where(d => Keys.Equals(d.Key, key)).Take(2).ToArray();
                if (matches.Length != 1 || !matches[0].IsVirtualDisk.HasValue) diskKnown = false;
                else if (matches[0].IsVirtualDisk == true) diskCount++;
            }
            string diskStatus = state != "Observed" ? state : !Complete(storage) ? Missing(storage) :
                diskKnown ? "Present" : "Unresolved";
            Add(entity, "virtualDiskAssociationCount", diskStatus == "Present" ? diskCount : null, diskStatus, "count");
            Add(entity, "virtualNetworkAdapterAssociationCount", state == "Observed" ? associated.Count(key =>
                IsClass(key, SyntheticClass) || IsClass(key, EmulatedClass)) : null,
                state == "Observed" ? "Present" : state, "count");
            Add(entity, "virtualNetworkAllocationAssociationCount", state == "Observed" ? associated.Count(key =>
                IsClass(key, NetworkClass)) : null, state == "Observed" ? "Present" : state, "count");
        }
        token.ThrowIfCancellationRequested();
        return rows.AsReadOnly();

        void Add(string entity, string field, object? value, string? status = null, string? unit = null,
            string evidence = "Observed") =>
            rows.Add(new(entity, field, value, Source, at.ToUniversalTime(), unit,
                ValueStatus: status ?? (value is null ? "Unresolved" : "Present"),
                EvidenceType: value is null ? "NotChecked" : evidence, Classification: DataClassification.Restricted));
    }

    private static bool Usable<T>(WindowsCpuDimmInventory.Sample<T> sample) => sample.Coverage is "Observed" or "Partial";
    private static T[] Bounded<T>(WindowsCpuDimmInventory.Sample<T> sample) => Usable(sample) ? sample.Rows.Take(Limit).ToArray() : [];
    private static bool Complete<T>(WindowsCpuDimmInventory.Sample<T> sample) => sample.Coverage == "Observed" && sample.Rows.Count <= Limit;
    private static string Coverage<T>(WindowsCpuDimmInventory.Sample<T> sample) =>
        sample.Coverage == "Observed" && sample.Rows.Count > Limit ? "Partial" : sample.Coverage;
    private static string Missing<T>(WindowsCpuDimmInventory.Sample<T> sample) => sample.Coverage switch
    {
        "AccessDenied" => "NotAccessible", "NotCollected" => "NotCollected",
        "Unavailable" => "Unresolved", _ => "PartialSource"
    };
}
