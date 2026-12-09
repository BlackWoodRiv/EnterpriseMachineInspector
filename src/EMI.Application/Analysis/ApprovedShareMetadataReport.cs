using EMI.Domain;

namespace EMI.Application.Analysis;

public sealed record SuppliedShareMetadata(ShareMetadataObservation Presence, DateTimeOffset ObservedAt,
    string? Path, string? Description);

/// <summary>Projects explicitly approved local share fields from caller-supplied evidence without accessing them.</summary>
public static class ApprovedShareMetadataReport
{
    private const int MaximumPathLength = 260;
    private const int MaximumDescriptionLength = 256;

    public static Collection Project(ShareMetadataApproval approval, SuppliedShareMetadata supplied)
    {
        ArgumentNullException.ThrowIfNull(approval);
        ArgumentNullException.ThrowIfNull(supplied);
        ArgumentNullException.ThrowIfNull(supplied.Presence);
        const string coverage = "Approved supplied local share metadata only. No path verification, file access or network query.";
        if (approval.ScopeId == Guid.Empty || approval.ShareId == Guid.Empty ||
            supplied.Presence.ScopeId != approval.ScopeId || supplied.Presence.ShareId != approval.ShareId ||
            supplied.ObservedAt == default || approval.Fields == ApprovedShareFields.None)
            return new(RunStatus.Partial, coverage, [], "ShareMetadataScopeNotApproved");
        ShareMetadataCoverage scope;
        try { scope = ShareMetadataScope.Assess(approval, supplied.Presence); }
        catch (ArgumentException) { return new(RunStatus.Partial, coverage, [], "ShareMetadataEvidenceInvalid"); }

        const string source = "Scoped supplied local share metadata declaration";
        const string entity = "share.approvedMetadata";
        var at = supplied.ObservedAt.ToUniversalTime();
        var rows = new List<Observation>();
        bool incomplete = false;
        if (scope.Path != ShareFieldCoverage.NotApproved)
            Add("sharePath", scope.Path, supplied.Path, IsLocalPath);
        if (scope.Description != ShareFieldCoverage.NotApproved)
            Add("shareDescription", scope.Description, supplied.Description, IsDescription);
        return new(incomplete ? RunStatus.Partial : RunStatus.Success, coverage, rows.AsReadOnly());

        void Add(string field, ShareFieldCoverage state, string? value, Func<string, bool> validate)
        {
            string? verified = state == ShareFieldCoverage.ObservedPresent && value is not null && validate(value)
                ? value : null;
            string outcome = state switch
            {
                ShareFieldCoverage.ObservedPresent => verified is null ? "InvalidOrMissingPayload" : "Present",
                ShareFieldCoverage.ObservedAbsent => value is null ? "Absent" : "ConflictingPayload",
                ShareFieldCoverage.Unavailable => "Unavailable",
                _ => "AccessDenied"
            };
            incomplete |= outcome is not ("Present" or "Absent");
            rows.Add(new(entity, field + "Coverage", outcome, source, at, Classification: DataClassification.Restricted));
            rows.Add(new(entity, field, verified, source, at,
                ValueStatus: verified is not null ? "Present" : outcome == "Absent" ? "Missing" : "NotCollected",
                Classification: DataClassification.Restricted));
        }
    }

    private static bool IsDescription(string value) =>
        value.Length is > 0 and <= MaximumDescriptionLength && !string.IsNullOrWhiteSpace(value) &&
        !value.Any(character => char.IsControl(character) ||
            char.GetUnicodeCategory(character) == System.Globalization.UnicodeCategory.Format);

    // Check an inert, literal DOS drive path. Do not normalize or open a filesystem path.
    private static bool IsLocalPath(string value)
    {
        if (value.Length is < 3 or > MaximumPathLength || !char.IsAsciiLetter(value[0]) ||
            value[1] != ':' || value[2] != '\\')
            return false;
        if (value.Length == 3)
            return true;
        foreach (string segment in value[3..].Split('\\'))
        {
            if (segment.Length == 0 || segment is "." or ".." || segment.EndsWith('.') || segment.EndsWith(' ') ||
                segment.Any(character => char.IsControl(character) || character is '/' or ':' or '<' or '>' or '"' or
                    '|' or '?' or '*' || char.GetUnicodeCategory(character) == System.Globalization.UnicodeCategory.Format))
                return false;
            string stem = segment.Split('.', 2)[0].TrimEnd().ToUpperInvariant();
            if (stem is "CON" or "PRN" or "AUX" or "NUL" or "CONIN$" or "CONOUT$" ||
                (stem.Length == 4 && (stem.StartsWith("COM", StringComparison.Ordinal) ||
                    stem.StartsWith("LPT", StringComparison.Ordinal)) &&
                    (char.IsAsciiDigit(stem[3]) || stem[3] is '¹' or '²' or '³')))
                return false;
        }
        return true;
    }
}
