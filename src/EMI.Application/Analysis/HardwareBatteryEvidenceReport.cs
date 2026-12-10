using EMI.Domain;

namespace EMI.Application.Analysis;

public enum SuppliedBatteryField { DesignCapacity, FullChargeCapacity, RemainingCapacity, PowerState }
public enum SuppliedBatteryCoverage { Observed, AccessDenied, Unsupported, NotCollected }
public enum SuppliedBatteryPowerState { Charging, Discharging, Idle }

public sealed record SuppliedBatterySample(Guid Scope, Guid Snapshot, Guid Battery, DateTimeOffset CapturedAt,
    SuppliedBatteryField Field, SuppliedBatteryCoverage Coverage, ulong? EnergyMilliwattHours = null,
    SuppliedBatteryPowerState? Power = null);

/// <summary>Reports only already supplied, absolute battery energy and power-state evidence. Performs no live queries.</summary>
public static class HardwareBatteryEvidenceReport
{
    private static readonly TimeSpan MaximumChargeComparisonSkew = TimeSpan.FromMinutes(5);

    public static Collection Project(Guid scope, Guid snapshot, DateTimeOffset asOf, IReadOnlyList<Guid> approvedBatteries,
        IReadOnlyList<SuppliedBatterySample> samples, DateTimeOffset? windowStart = null)
    {
        const string coverage = "Supplied battery energy (mWh) and power state only; no device query or health estimate.";
        if (scope == Guid.Empty || snapshot == Guid.Empty || asOf == default || windowStart > asOf ||
            approvedBatteries is not { Count: > 0 and <= 16 } ||
            approvedBatteries.Contains(Guid.Empty) || approvedBatteries.Distinct().Count() != approvedBatteries.Count)
            return new(RunStatus.Skipped, coverage, [], "BatteryScopeInvalid");
        if (samples is null || samples.Count > 128)
            return new(RunStatus.Partial, coverage, [], "BatteryEvidenceLimit");

        var allowed = approvedBatteries.ToHashSet();
        var index = new Dictionary<(Guid, SuppliedBatteryField), (SuppliedBatterySample Row, bool Conflict)>();
        bool complete = true;
        int seen = 0;
        foreach (var row in samples)
        {
            if (++seen > 128)
                return new(RunStatus.Partial, coverage, [], "BatteryEvidenceLimit");
            if (row is null || row.Scope != scope || row.Snapshot != snapshot || !allowed.Contains(row.Battery) ||
                !Enum.IsDefined(row.Field))
            {
                complete = false;
                continue;
            }

            var key = (row.Battery, row.Field);
            if (!index.TryGetValue(key, out var previous))
                index[key] = (row, false);
            else if (previous.Row != row)
                index[key] = (previous.Row, true);
        }

        var rows = new List<Observation>();
        for (int i = 0; i < approvedBatteries.Count; i++)
        {
            string entity = FormattableString.Invariant($"hardware.approvedBattery:{i + 1}");
            var battery = approvedBatteries[i];
            _ = AddSample(SuppliedBatteryField.DesignCapacity, "designCapacity");
            var full = AddSample(SuppliedBatteryField.FullChargeCapacity, "fullChargeCapacity");
            var remaining = AddSample(SuppliedBatteryField.RemainingCapacity, "remainingCapacity");
            _ = AddSample(SuppliedBatteryField.PowerState, "powerState");
            string status;
            decimal? percent = null;
            if (full is null || remaining is null)
                status = "NotComparable";
            else if ((full.CapturedAt - remaining.CapturedAt).Duration() > MaximumChargeComparisonSkew ||
                remaining.EnergyMilliwattHours!.Value > full.EnergyMilliwattHours!.Value)
                status = "Unresolved";
            else
            {
                status = "Present";
                percent = decimal.Round(100m * remaining.EnergyMilliwattHours.Value /
                    full.EnergyMilliwattHours.Value, 2, MidpointRounding.ToEven);
            }

            complete &= status == "Present" || full is null || remaining is null;
            rows.Add(new(entity, "chargePercent", percent, "Supplied full and remaining energy comparison",
                asOf.ToUniversalTime(), "percent", ValueStatus: status,
                EvidenceType: percent.HasValue ? "Inferred" : "NotChecked", Classification: DataClassification.Restricted));

            SuppliedBatterySample? AddSample(SuppliedBatteryField field, string name)
            {
                var sample = index.GetValueOrDefault((battery, field));
                var row = sample.Row;
                bool power = field == SuppliedBatteryField.PowerState;
                bool valid = power ? row is { EnergyMilliwattHours: null, Power: { } state } && Enum.IsDefined(state) :
                    row is { Power: null, EnergyMilliwattHours: { } energy } &&
                    (energy > 0 || field == SuppliedBatteryField.RemainingCapacity);
                string valueStatus = row switch
                {
                    null => "NotCollected",
                    _ when sample.Conflict || row.CapturedAt == default || row.CapturedAt > asOf || row.CapturedAt < windowStart => "Unresolved",
                    { Coverage: SuppliedBatteryCoverage.Observed } when valid => "Present",
                    { Coverage: SuppliedBatteryCoverage.AccessDenied, EnergyMilliwattHours: null, Power: null } => "NotAccessible",
                    { Coverage: SuppliedBatteryCoverage.Unsupported, EnergyMilliwattHours: null, Power: null } => "NotSupported",
                    { Coverage: SuppliedBatteryCoverage.NotCollected, EnergyMilliwattHours: null, Power: null } => "NotCollected",
                    _ => "Unresolved"
                };
                complete &= valueStatus is "Present" or "NotSupported";
                object? value = valueStatus == "Present" ? power ? row!.Power.ToString() : row!.EnergyMilliwattHours : null;
                rows.Add(new(entity, name, value, "Independent supplied battery observation",
                    (valueStatus == "Present" ? row!.CapturedAt : asOf).ToUniversalTime(), power ? null : "mWh",
                    ValueStatus: valueStatus, EvidenceType: valueStatus == "Present" ? "Observed" : "NotChecked",
                    Classification: DataClassification.Restricted));
                return valueStatus == "Present" ? row : null;
            }
        }

        return new(complete ? RunStatus.Success : RunStatus.Partial, coverage, rows.AsReadOnly());
    }
}
