using EMI.Domain;

namespace EMI.Application.Analysis;

[Flags]
public enum ApprovedShareActivityFields { None = 0, Sessions = 1, OpenFiles = 2 }
public enum ShareActivityCoverage { Complete, Truncated, AccessDenied, Unavailable }
public sealed record ShareActivityApproval(Guid Scope, Guid Share, ApprovedShareActivityFields Fields);
public sealed record ShareSessionEvidence(Guid Scope, Guid Share, DateTimeOffset ObservedAt, ShareActivityCoverage Coverage,
    IReadOnlyList<Guid> OpaqueSessions);
public readonly record struct ShareOpenFileReference(Guid Reference, Guid? Session);
public sealed record ShareOpenFileEvidence(Guid Scope, Guid Share, DateTimeOffset ObservedAt, ShareActivityCoverage Coverage,
    IReadOnlyList<ShareOpenFileReference> OpenFiles);

/// <summary>Summarizes separate supplied local share snapshots without opening files or accessing sessions remotely.</summary>
public static class ApprovedShareActivityEvidence
{
    public const int MaximumRecordsPerSource = 1024;
    private const ApprovedShareActivityFields KnownFields = ApprovedShareActivityFields.Sessions | ApprovedShareActivityFields.OpenFiles;
    private const string CoverageText = "Approved supplied local share activity only. Counts are observational; no session queries, file access or remote scanning.";

    public static Collection Project(ShareActivityApproval approval, ShareSessionEvidence? sessions, ShareOpenFileEvidence? files,
        DateTimeOffset asOf)
    {
        ArgumentNullException.ThrowIfNull(approval);
        if (approval.Scope == Guid.Empty || approval.Share == Guid.Empty || asOf == default ||
            approval.Fields == ApprovedShareActivityFields.None || (approval.Fields & ~KnownFields) != 0)
            return new(RunStatus.Partial, CoverageText, [], "ShareActivityScopeNotApproved");

        const string sessionSource = "Approved supplied local session snapshot";
        const string fileSource = "Approved supplied local open-item snapshot";
        const string joinSource = "Exact same-scope and same-time local snapshot association";
        var at = asOf.ToUniversalTime();
        bool incomplete = false;
        var rows = new List<Observation>();
        bool sessionsApproved = approval.Fields.HasFlag(ApprovedShareActivityFields.Sessions);
        bool filesApproved = approval.Fields.HasFlag(ApprovedShareActivityFields.OpenFiles);
        string? sessionsState = null, filesState = null;
        HashSet<Guid>? sessionKeys = null;
        IGrouping<Guid, ShareOpenFileReference>[]? fileGroups = null;
        if (sessionsApproved)
        {
            var sessionRows = sessions?.OpaqueSessions;
            sessionsState = sessions is null ? "NotCollected" : Validate(sessions.Scope, sessions.Share, sessions.ObservedAt,
                sessions.Coverage, sessionRows?.Count);
            if (sessionsState is "Complete" or "Truncated")
            {
                if (sessionRows is null || sessionRows.Contains(Guid.Empty))
                    sessionsState = "InvalidEvidence";
                else sessionKeys = sessionRows.ToHashSet();
            }
            incomplete |= sessionsState != "Complete";
            Add("sessionCoverage", sessionsState, sessionSource, RelevantTime(sessions?.ObservedAt, sessionsState));
            Add("observedSessionCount", sessionKeys?.Count, sessionSource, RelevantTime(sessions?.ObservedAt, sessionsState));
        }

        if (filesApproved)
        {
            var fileRows = files?.OpenFiles;
            filesState = files is null ? "NotCollected" : Validate(files.Scope, files.Share, files.ObservedAt,
                files.Coverage, fileRows?.Count);
            if (filesState is "Complete" or "Truncated")
            {
                if (fileRows is null || fileRows.Any(file => file.Reference == Guid.Empty || file.Session == Guid.Empty))
                    filesState = "InvalidEvidence";
                else fileGroups = fileRows.GroupBy(file => file.Reference).ToArray();
            }
            incomplete |= filesState != "Complete";
            Add("openItemCoverage", filesState, fileSource, RelevantTime(files?.ObservedAt, filesState));
            Add("observedOpenItemCount", fileGroups?.Length, fileSource, RelevantTime(files?.ObservedAt, filesState));
        }

        if (sessionsApproved && filesApproved)
        {
            bool comparable = sessionsState == "Complete" && filesState == "Complete" &&
                sessions!.ObservedAt == files!.ObservedAt;
            if (comparable)
            {
                int linked = 0, unresolved = 0, ambiguous = 0;
                foreach (var group in fileGroups!)
                {
                    var references = group.Select(item => item.Session).Distinct().Take(2).ToArray();
                    if (references.Length > 1) ambiguous++;
                    else if (references[0] is Guid session && sessionKeys!.Contains(session)) linked++;
                    else unresolved++;
                }
                incomplete |= unresolved != 0 || ambiguous != 0;
                var joinedAt = sessions!.ObservedAt.ToUniversalTime();
                Add("openItemAssociationCoverage", "Comparable", joinSource, joinedAt);
                Add("linkedOpenItemCount", linked, joinSource, joinedAt);
                Add("unresolvedOpenItemCount", unresolved, joinSource, joinedAt);
                Add("ambiguousOpenItemCount", ambiguous, joinSource, joinedAt);
            }
            else
            {
                incomplete = true;
                Add("openItemAssociationCoverage", "NotComparable", joinSource, at);
                Add("linkedOpenItemCount", null, joinSource, at);
            }
        }

        return new(incomplete ? RunStatus.Partial : RunStatus.Success, CoverageText, rows.AsReadOnly());

        string Validate(Guid scope, Guid share, DateTimeOffset observedAt, ShareActivityCoverage coverage, int? count)
        {
            if (scope != approval.Scope || share != approval.Share)
                return "ScopeMismatch";
            if (observedAt == default || observedAt > asOf || count is null || !Enum.IsDefined(coverage))
                return "InvalidEvidence";
            if (count > MaximumRecordsPerSource)
                return "LimitExceeded";
            if (coverage is ShareActivityCoverage.AccessDenied or ShareActivityCoverage.Unavailable && count != 0)
                return "InvalidEvidence";
            return coverage.ToString();
        }

        DateTimeOffset RelevantTime(DateTimeOffset? candidate, string state) =>
            state is "Complete" or "Truncated" or "AccessDenied" or "Unavailable" ? candidate!.Value.ToUniversalTime() : at;
        void Add(string field, object? value, string source, DateTimeOffset timestamp) =>
            rows.Add(new("share.localActivity", field, value, source, timestamp,
                ValueStatus: value is null ? "NotCollected" : "Present", Classification: DataClassification.Restricted));
    }
}
