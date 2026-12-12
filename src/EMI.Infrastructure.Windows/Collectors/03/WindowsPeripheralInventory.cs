using EMI.Domain;

namespace EMI.Infrastructure.Windows.Collectors;

/// <summary>Bounded, independent local hardware-provider metadata. No device IDs,
/// serial numbers, TPM operations or assumptions about unavailable measurements.</summary>
internal static class WindowsPeripheralInventory
{
    internal sealed record Graphics(string? Name, string? Driver, uint? Ram, uint? Width, uint? Height, uint? Refresh);
    internal sealed record Display(string? Name, uint? Width, uint? Height);
    internal sealed record Device(string? Class);
    internal sealed record Battery(uint? Design, uint? Full);
    internal sealed record Thermal(uint? TenthsKelvin);
    internal sealed record Tpm(string? Specification, bool? Enabled, bool? Activated);

    internal static IReadOnlyList<Observation> Read(CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        if (!OperatingSystem.IsWindows()) return [];
        var output = new List<Observation>();
        // Win32_VideoController AdapterRAM is a uint32 provider declaration, not reliable dedicated VRAM.
        Add("hardware:graphics", "Win32_VideoController",
            WindowsCpuDimmInventory.Query<Graphics>(
                "SELECT Name, DriverVersion, AdapterRAM, CurrentHorizontalResolution, CurrentVerticalResolution, CurrentRefreshRate FROM Win32_VideoController",
                r => new Graphics(Label((object?)r.Name), Label((object?)r.DriverVersion), Number((object?)r.AdapterRAM),
                    Number((object?)r.CurrentHorizontalResolution), Number((object?)r.CurrentVerticalResolution),
                    Number((object?)r.CurrentRefreshRate)), token), GraphicsFields);
        Add("hardware:display", "Win32_DesktopMonitor",
            WindowsCpuDimmInventory.Query<Display>("SELECT Name, ScreenWidth, ScreenHeight FROM Win32_DesktopMonitor",
                r => new Display(Label((object?)r.Name), Number((object?)r.ScreenWidth), Number((object?)r.ScreenHeight)), token),
            DisplayFields);
        Add("hardware:device", "Win32_PnPEntity",
            WindowsCpuDimmInventory.Query<Device>("SELECT PNPClass FROM Win32_PnPEntity",
                r => new Device(Label((object?)r.PNPClass)), token), DeviceFields);
        Add("hardware:battery", "Win32_Battery",
            WindowsCpuDimmInventory.Query<Battery>("SELECT DesignCapacity, FullChargeCapacity FROM Win32_Battery",
                r => new Battery(Number((object?)r.DesignCapacity), Number((object?)r.FullChargeCapacity)), token), BatteryFields);
        Add("hardware:thermal", "root\\wmi MSAcpi_ThermalZoneTemperature",
            WindowsCpuDimmInventory.Query<Thermal>("SELECT CurrentTemperature FROM MSAcpi_ThermalZoneTemperature",
                r => new Thermal(Number((object?)r.CurrentTemperature)), token, @"root\wmi"), ThermalFields);
        Add("hardware:tpm", "root\\CIMV2\\Security\\MicrosoftTpm Win32_Tpm",
            WindowsCpuDimmInventory.Query<Tpm>("SELECT SpecVersion, IsEnabled_InitialValue, IsActivated_InitialValue FROM Win32_Tpm",
                r => new Tpm(Label((object?)r.SpecVersion), (object?)r.IsEnabled_InitialValue as bool?,
                    (object?)r.IsActivated_InitialValue as bool?), token, @"root\CIMV2\Security\MicrosoftTpm"), TpmFields);
        return output.AsReadOnly();

        void Add<T>(string entity, string source, WindowsCpuDimmInventory.Sample<T> sample,
            Func<T, IReadOnlyList<Field>> fields) =>
            output.AddRange(Project(entity, source, sample, fields, DateTimeOffset.UtcNow, token));
    }

    internal sealed record Field(string Name, object? Value, string? Unit = null);
    internal static string? Label(object? value) => value is string s && s.Length is > 0 and <= 256 &&
        !string.IsNullOrWhiteSpace(s) && !s.Any(char.IsControl) ? s : null;
    internal static uint? Number(object? value) => WindowsCpuDimmInventory.ToUInt(value);
    private static uint? Dimension(uint? value) => value is > 0 and <= 65_535 ? value : null;

    internal static IReadOnlyList<Field> GraphicsFields(Graphics g) =>
    [
        new("adapterName", g.Name), new("driverVersion", g.Driver),
        new("providerReportedAdapterMemory32Bit", g.Ram, "bytes"),
        new("providerModeWidth", Dimension(g.Width), "pixels"),
        new("providerModeHeight", Dimension(g.Height), "pixels"),
        new("providerRefreshRate", g.Refresh is > 0 and <= 1000 ? g.Refresh : null, "Hz")
    ];

    internal static IReadOnlyList<Field> DisplayFields(Display d) =>
    [
        new("monitorName", d.Name), new("providerScreenWidth", Dimension(d.Width), "pixels"),
        new("providerScreenHeight", Dimension(d.Height), "pixels")
    ];

    internal static IReadOnlyList<Field> DeviceFields(Device d) => [new("pnpClass", d.Class)];
    internal static IReadOnlyList<Field> BatteryFields(Battery b) =>
    [
        new("providerDesignCapacity", b.Design is > 0 ? b.Design : null, "mWh"),
        new("providerFullChargeCapacity", b.Full is > 0 ? b.Full : null, "mWh")
    ];

    // ACPI thermal zones report tenths of kelvin. They are not necessarily CPU or GPU sensors.
    internal static decimal? Celsius(uint? value) => value is >= 1732 and <= 4731
        ? value.Value / 10m - 273.15m : null;
    internal static IReadOnlyList<Field> ThermalFields(Thermal t) => [new("zoneTemperature", Celsius(t.TenthsKelvin), "Celsius")];

    internal static string? TpmFamily(string? spec) => spec?.Split(',')[0].Trim() switch
    {
        "1.2" => "1.2", "2.0" => "2.0", _ => null
    };

    internal static IReadOnlyList<Field> TpmFields(Tpm t) =>
    [
        new("reportedSpecificationFamily", TpmFamily(t.Specification)),
        new("providerInitialEnabled", t.Enabled), new("providerInitialActivated", t.Activated)
    ];

    internal static IReadOnlyList<Observation> Project<T>(string entity, string source,
        WindowsCpuDimmInventory.Sample<T> sample, Func<T, IReadOnlyList<Field>> fields,
        DateTimeOffset at, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        bool available = sample.Coverage is "Observed" or "Partial";
        var entries = available ? sample.Rows.Take(WindowsCpuDimmInventory.MaximumRows).ToArray() : [];
        string coverage = sample.Coverage == "Observed" && sample.Rows.Count > entries.Length
            ? "Partial" : sample.Coverage;
        string countStatus = coverage switch
        {
            "Observed" => "Present", "Partial" => "Partial", "AccessDenied" => "NotAccessible",
            _ => "Unresolved"
        };
        var rows = new List<Observation>();
        Add(entity, "inventoryCoverage", coverage, null, "Present", "Inferred");
        Add(entity, "observedRecordCount", available ? entries.Length : null, "count", countStatus, "Inferred");
        for (int i = 0; i < entries.Length; i++)
        {
            token.ThrowIfCancellationRequested();
            string rowEntity = FormattableString.Invariant($"{entity}:{i + 1}");
            foreach (var f in fields(entries[i]))
                Add(rowEntity, f.Name, f.Value, f.Unit, f.Value is null ? "Unresolved" : "Present",
                    f.Value is null ? "NotChecked" : "Configured");
        }
        token.ThrowIfCancellationRequested();
        return rows.AsReadOnly();

        void Add(string id, string field, object? value, string? unit, string status, string evidence) =>
            rows.Add(new(id, field, value, "Local WMI " + source, at.ToUniversalTime(), unit,
                ValueStatus: status, EvidenceType: evidence, Classification: DataClassification.Restricted));
    }
}
