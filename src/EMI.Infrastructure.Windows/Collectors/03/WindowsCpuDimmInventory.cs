using System.Globalization;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using EMI.Domain;

namespace EMI.Infrastructure.Windows.Collectors;

/// <summary>Bounded local firmware-derived WMI metadata. No serials, socket names,
/// device identifiers, or performance measurement claims are retained.</summary>
internal static class WindowsCpuDimmInventory
{
    internal const int MaximumRows = 256;
    internal sealed record Cpu(uint? Cores, uint? Logical, uint? CurrentMhz, uint? MaximumMhz);
    internal sealed record Dimm(ulong? Capacity, uint? ConfiguredMhz);
    internal sealed record Sample<T>(string Coverage, IReadOnlyList<T> Rows);

    internal static IReadOnlyList<Observation> Read(CancellationToken token)
    {
        if (!OperatingSystem.IsWindows()) return [];
        var cpus = Query("SELECT NumberOfCores, NumberOfLogicalProcessors, CurrentClockSpeed, MaxClockSpeed FROM Win32_Processor",
            row => new Cpu(ToUInt(row.NumberOfCores), ToUInt(row.NumberOfLogicalProcessors),
                ToUInt(row.CurrentClockSpeed), ToUInt(row.MaxClockSpeed)), token);
        var cpuAt = DateTimeOffset.UtcNow;
        token.ThrowIfCancellationRequested();
        var dimms = Query("SELECT Capacity, ConfiguredClockSpeed FROM Win32_PhysicalMemory",
            row => new Dimm(ToULong(row.Capacity), ToUInt(row.ConfiguredClockSpeed)), token);
        return Project(cpus, dimms, cpuAt, DateTimeOffset.UtcNow);
    }

    // WMI uint64 may arrive as a decimal string through Automation. Reject signs,
    // floats, overflow and zero; a missing firmware value is not a measurement.
    internal static ulong? ToULong(object? raw) => raw switch
    {
        ulong n when n > 0 => n,
        long n when n > 0 => (ulong)n,
        uint n when n > 0 => n,
        int n when n > 0 => (ulong)n,
        ushort n when n > 0 => n,
        string s when s.Length is > 0 and <= 20 &&
            ulong.TryParse(s, NumberStyles.None, CultureInfo.InvariantCulture, out ulong n) && n > 0 => n,
        _ => null
    };

    internal static uint? ToUInt(object? raw) =>
        ToULong(raw) is ulong n && n <= uint.MaxValue ? (uint)n : null;

    internal static IReadOnlyList<Observation> Project(Sample<Cpu> cpus, Sample<Dimm> dimms,
        DateTimeOffset cpuAt, DateTimeOffset dimmAt)
    {
        const string cpuSource = "Local WMI Win32_Processor (SMBIOS provider)";
        const string dimmSource = "Local WMI Win32_PhysicalMemory (SMBIOS provider)";
        var rows = new List<Observation>();
        var cpuRows = cpus.Rows.Take(MaximumRows).ToArray();
        var dimmRows = dimms.Rows.Take(MaximumRows).ToArray();
        bool cpuKnown = cpus.Coverage is "Observed" or "Partial";
        bool dimmKnown = dimms.Coverage is "Observed" or "Partial";
        if (!cpuKnown) cpuRows = [];
        if (!dimmKnown) dimmRows = [];

        string cpuCoverage = cpus.Coverage == "Observed" &&
            (cpuRows.Length == 0 || cpuRows.Any(c => c.Cores is null or 0 or > 8192 ||
                c.Logical is null or 0 or > 8192 || c.Logical < c.Cores ||
                c.CurrentMhz is null or 0 or > 100_000 || c.MaximumMhz is null or 0 or > 100_000))
            ? "Partial" : cpus.Coverage;
        string dimmCoverage = dimms.Coverage == "Observed" &&
            (dimmRows.Length == 0 || dimmRows.Any(m => m.Capacity is null or 0 ||
                m.ConfiguredMhz is null or 0 or > 100_000))
            ? "Partial" : dimms.Coverage;

        Add("cpu:firmware", "inventoryCoverage", cpuCoverage, cpuSource, cpuAt);
        Add("memory:modules", "inventoryCoverage", dimmCoverage, dimmSource, dimmAt);
        Add("cpu:firmware", "observedProcessorRecordCount", cpuKnown ? cpuRows.Length : null,
            cpuSource, cpuAt, "count");
        Add("memory:modules", "observedModuleCount", dimmKnown ? dimmRows.Length : null,
            dimmSource, dimmAt, "count");

        for (int i = 0; i < cpuRows.Length; i++)
        {
            var c = cpuRows[i];
            string entity = FormattableString.Invariant($"cpu:firmware:{i + 1}");
            uint? cores = c.Cores is >= 1 and <= 8192 ? c.Cores : null;
            uint? logical = c.Logical is >= 1 and <= 8192 && !(cores.HasValue && c.Logical < cores)
                ? c.Logical : null;
            Add(entity, "reportedCoreCount", cores, cpuSource, cpuAt, "count");
            Add(entity, "reportedLogicalProcessorCount", logical, cpuSource, cpuAt, "count");
            Add(entity, "firmwareReportedCurrentClock", c.CurrentMhz is >= 1 and <= 100_000 ? c.CurrentMhz : null,
                cpuSource, cpuAt, "MHz");
            Add(entity, "firmwareReportedMaximumClock", c.MaximumMhz is >= 1 and <= 100_000 ? c.MaximumMhz : null,
                cpuSource, cpuAt, "MHz");
        }

        ulong subtotal = 0;
        int validCapacities = 0;
        bool overflow = false;
        for (int i = 0; i < dimmRows.Length; i++)
        {
            var m = dimmRows[i];
            string entity = FormattableString.Invariant($"memory:module:{i + 1}");
            ulong? capacity = m.Capacity is > 0 ? m.Capacity : null;
            if (capacity is ulong bytes)
            {
                validCapacities++;
                if (ulong.MaxValue - subtotal < bytes) overflow = true;
                else subtotal += bytes;
            }
            Add(entity, "reportedCapacity", capacity, dimmSource, dimmAt, "bytes");
            Add(entity, "providerConfiguredClock", m.ConfiguredMhz is >= 1 and <= 100_000 ? m.ConfiguredMhz : null,
                dimmSource, dimmAt, "MHz");
        }
        Add("memory:modules", "knownCapacitySubtotal", validCapacities > 0 && !overflow ? subtotal : null,
            dimmSource, dimmAt, "bytes");
        Add("memory:modules", "capacityCoverageComplete",
            dimmKnown ? dimms.Coverage == "Observed" && dimmRows.Length > 0 &&
                validCapacities == dimmRows.Length && !overflow : null, dimmSource, dimmAt);
        return rows.AsReadOnly();

        void Add(string entity, string field, object? value, string source, DateTimeOffset at, string? unit = null) =>
            rows.Add(new(entity, field, value, source, at.ToUniversalTime(), unit,
                ValueStatus: value is null ? "Unresolved" : "Present", EvidenceType: "Configured"));
    }

    [SupportedOSPlatform("windows")]
    internal static Sample<T> Query<T>(string query, Func<dynamic, T> convert, CancellationToken token,
        string nameSpace = @"root\cimv2")
    {
        object? locator = null, services = null, results = null;
        var rows = new List<T>();
        bool partial = false;
        try
        {
            token.ThrowIfCancellationRequested();
            var type = Type.GetTypeFromProgID("WbemScripting.SWbemLocator");
            if (type is null) return new("Unavailable", []);
            locator = Activator.CreateInstance(type);
            if (locator is null) return new("Unavailable", []);
            services = ((dynamic)locator).ConnectServer(".", nameSpace);
            token.ThrowIfCancellationRequested();
            results = ((dynamic)services!).ExecQuery(query, "WQL", 48);
            int seen = 0;
            foreach (object item in (System.Collections.IEnumerable)results!)
            {
                try
                {
                    token.ThrowIfCancellationRequested();
                    if (++seen > MaximumRows) { partial = true; break; }
                    rows.Add(convert(item));
                }
                catch (Exception ex) when (ex is COMException or Microsoft.CSharp.RuntimeBinder.RuntimeBinderException)
                { partial = true; }
                finally { Release(item); }
            }
            return new(partial ? "Partial" : "Observed", rows.AsReadOnly());
        }
        catch (UnauthorizedAccessException) { return new("AccessDenied", []); }
        catch (COMException ex)
        {
            return rows.Count > 0 ? new("Partial", rows.AsReadOnly()) :
                new(unchecked((uint)ex.ErrorCode) is 0x80070005 or 0x80041003 ? "AccessDenied" : "Unavailable", []);
        }
        catch (Exception ex) when (ex is IOException or NotSupportedException or Microsoft.CSharp.RuntimeBinder.RuntimeBinderException)
        { return rows.Count > 0 ? new("Partial", rows.AsReadOnly()) : new("Unavailable", []); }
        finally { Release(results); Release(services); Release(locator); }
    }

    [SupportedOSPlatform("windows")]
    private static void Release(object? value)
    {
        if (value is not null && Marshal.IsComObject(value)) Marshal.ReleaseComObject(value);
    }
}
