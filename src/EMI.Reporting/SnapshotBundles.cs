using EMI.Domain;

namespace EMI.Reporting;

public enum SnapshotInput { Baseline, Current }

public sealed record SnapshotBundleChanges(
    Guid BaselineScanId, Guid CurrentScanId, string Classification, IReadOnlyList<SnapshotFieldDelta> Fields);

public sealed record SnapshotBundleComparison(
    string Code, SnapshotInput? FailedInput = null, SnapshotBundleChanges? Changes = null);

public static class SnapshotBundles
{
    /// <summary>
    /// Compares the stable configuration fields of two operator-controlled report
    /// bundles after checking integrity and requiring confirmation of machine identity.
    /// </summary>
    public static SnapshotBundleComparison Compare(
        DirectoryInfo baseline, DirectoryInfo current, bool sameMachineConfirmed)
    {
        if (!sameMachineConfirmed)
            return new(nameof(SnapshotCompatibilityResult.MachineIdentityUnconfirmed));

        var before = ReportValidator.LoadComparisonSnapshot(baseline);
        if (before.Report is not { } baselineReport)
            return new(before.Validation.Code, SnapshotInput.Baseline);
        var after = ReportValidator.LoadComparisonSnapshot(current);
        if (after.Report is not { } currentReport)
            return new(after.Validation.Code, SnapshotInput.Current);

        var fields = SnapshotFields.CompareStableConfiguration(baselineReport, currentReport, sameMachineConfirmed);
        if (fields.Compatibility != SnapshotCompatibilityResult.Eligible)
            return new(fields.Compatibility.ToString());

        string classification = before.Classification == DataClassification.Internal &&
            after.Classification == DataClassification.Internal ? DataClassification.Internal : DataClassification.Restricted;
        return new(nameof(SnapshotCompatibilityResult.Eligible), Changes: new(
            baselineReport.ScanId, currentReport.ScanId, classification, fields.Fields));
    }
}
