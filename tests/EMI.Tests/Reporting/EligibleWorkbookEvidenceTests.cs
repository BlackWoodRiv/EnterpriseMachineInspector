using System.Text.Json;
using EMI.Domain;
using EMI.Reporting;

internal static class EligibleWorkbookEvidenceTests
{
    internal static void Run(Action<bool, string> check)
    {
        var time = DateTimeOffset.UnixEpoch;
        var installed = new Observation("memory", "installedPhysical", 1200UL,
            "GetPhysicallyInstalledSystemMemory", time, "bytes");
        var usable = new Observation("memory", "usablePhysical", 1000UL, "GlobalMemoryStatusEx", time, "bytes");
        var available = usable with { Field = "availablePhysical", Value = 0UL };

        CollectorRun Run(string id, params Observation[] observations) =>
            new(Guid.Empty, new(id, "RAW_NAME_SENTINEL"), time, time, 0,
                new(RunStatus.Partial, "RAW_COVERAGE_SENTINEL", observations));

        ScanReport Report(params CollectorRun[] runs) =>
            new("0.1.0", "test", Guid.Empty, "RAW_MACHINE_SENTINEL", "RAW_PROFILE_SENTINEL",
                time, time, RunStatus.Partial, runs);

        var projected = EligibleWorkbookEvidence.Project(Report(Run("04", installed),
            Run("03", available, usable, installed, usable with { Entity = "RAW_ENTITY_SENTINEL",
                Field = "RAW_RAWFIELD_SENTINEL", Value = "RAW_VALUE_SENTINEL" })));
        check(projected.State == WorkbookEvidenceState.Eligible && projected.IneligibleObservationCount == 1 &&
            projected.Rows.SequenceEqual([
                new WorkbookEvidenceRow("Installed physical memory", 1200),
                new WorkbookEvidenceRow("OS-usable physical memory", 1000),
                new WorkbookEvidenceRow("Available physical memory", 0)]),
            "Workbook evidence: only static labels and unsigned bytes, in fixed order");
        check(!JsonSerializer.Serialize(projected).Contains("SENTINEL", StringComparison.Ordinal),
            "Workbook evidence: raw identifiers, metadata, sources and text are not returned");
        check(EligibleWorkbookEvidence.Project(Report(Run("04", usable))).State == WorkbookEvidenceState.HardwareNotPresent,
            "Workbook evidence: a memory-looking observation from another module is not eligible");
        check(EligibleWorkbookEvidence.Project(Report(Run("03", usable), Run("03", usable))) is
            { State: WorkbookEvidenceState.DuplicateHardwareRun, Rows.Count: 0 },
            "Workbook evidence: duplicate hardware runs cannot export");
        check(EligibleWorkbookEvidence.Project(Report(Run("03", usable) with
                { Result = new(RunStatus.Failed, "", [usable]) })) is
            { State: WorkbookEvidenceState.UnusableHardwareRun, Rows.Count: 0 } &&
            EligibleWorkbookEvidence.Project(Report(Run("03", usable)) with { Status = RunStatus.Cancelled }).State ==
                WorkbookEvidenceState.InvalidReport,
            "Workbook evidence: unusable runs and cancelled reports fail closed");
        check(EligibleWorkbookEvidence.Project(Report(Run("03", usable, usable with { Unit = "KiB" }, installed))) is
            { DuplicateFieldCount: 1, IneligibleObservationCount: 2, Rows.Count: 1 },
            "Workbook evidence: a valid field does not override ambiguous duplicates");

        foreach (var invalid in new[]
        {
            usable with { Unit = "KiB" }, usable with { Source = "RAW_SOURCE_SENTINEL" },
            usable with { EvidenceType = "Configured" }, usable with { ObservedAtUtc = default },
            usable with { ValueStatus = "Missing" }, usable with { Classification = DataClassification.Restricted },
            usable with { Confidence = "Low" }, usable with { Value = 1000L }, usable with { Value = "1000" },
        })
            check(EligibleWorkbookEvidence.Project(Report(Run("03", invalid))) is
                { State: WorkbookEvidenceState.NoEligibleRows, IneligibleObservationCount: 1, Rows.Count: 0 },
                "Workbook evidence: malformed provenance, non-allowlisted classifications or non-unsigned value excluded");

        var jsonMax = JsonDocument.Parse("18446744073709551615");
        using (jsonMax)
        {
            var max = EligibleWorkbookEvidence.Project(Report(Run("03", usable with { Value = jsonMax.RootElement })));
            check(max.Rows.Count == 1 && max.Rows[0].Bytes == ulong.MaxValue,
                "Workbook evidence: canonical JSON unsigned integer preserves exact full range");
        }
        foreach (string json in new[] { "-0", "1.0", "1e2", "18446744073709551616", "\"1\"", "true", "[]" })
        {
            using var document = JsonDocument.Parse(json);
            check(EligibleWorkbookEvidence.Project(Report(Run("03", usable with { Value = document.RootElement }))).Rows.Count == 0,
                "Workbook evidence: noncanonical or non-integer JSON is not exported");
        }

        check(EligibleWorkbookEvidence.Project(Report(Run("03",
                Enumerable.Repeat(usable, EligibleWorkbookEvidence.MaximumObservations + 1).ToArray()))) is
            { State: WorkbookEvidenceState.LimitExceeded, Rows.Count: 0 },
            "Workbook evidence: input bound fails closed");
    }
}
