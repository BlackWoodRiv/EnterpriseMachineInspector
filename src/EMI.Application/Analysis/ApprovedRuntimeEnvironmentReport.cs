using EMI.Domain;

namespace EMI.Application.Analysis;

[Flags]
public enum ApprovedRuntimeEnvironmentScopes { None = 0, Machine = 1, CurrentUser = 2 }
public enum RuntimeEnvironmentKey { DotNetRoot, DotNetCliHome, DotNetRollForward }
public enum RuntimePathKind { DotNetHost, DotNetTools, ApprovedSdkTools }
public enum RuntimeEnvironmentCoverage { Complete, Truncated, AccessDenied, Unavailable }
public readonly record struct RuntimeEnvironmentKeyClaim(RuntimeEnvironmentKey Key, EnvironmentKeyPresence Presence);
public sealed record RuntimePathApproval(ApprovedRuntimeEnvironmentScopes Scope, Guid Reference, RuntimePathKind Kind, string LiteralPath);
public sealed record RuntimeEnvironmentSnapshot(Guid Approval, ApprovedRuntimeEnvironmentScopes Scope, DateTimeOffset ObservedAt,
    RuntimeEnvironmentCoverage Coverage, IReadOnlyList<RuntimeEnvironmentKeyClaim> Keys, IReadOnlyList<string> PathEntries);

/// <summary>Projects already supplied environment coverage and allowlisted PATH entries, never reading process environment or files.</summary>
public static class ApprovedRuntimeEnvironmentReport
{
    private const int MaximumPaths = 128, MaximumSnapshots = 8, MaximumApprovals = 16;
    private const ApprovedRuntimeEnvironmentScopes Known = ApprovedRuntimeEnvironmentScopes.Machine | ApprovedRuntimeEnvironmentScopes.CurrentUser;
    private const string CoverageText = "Supplied approved machine/current-user runtime environment metadata. No raw environment values, PATH strings, filesystem reads, or effective search order.";

    public static Collection Project(Guid approval, ApprovedRuntimeEnvironmentScopes scopes, IReadOnlyList<RuntimePathApproval> paths,
        IReadOnlyList<RuntimeEnvironmentSnapshot> snapshots, DateTimeOffset asOf)
    {
        ArgumentNullException.ThrowIfNull(paths);
        ArgumentNullException.ThrowIfNull(snapshots);
        if (approval == Guid.Empty || scopes == ApprovedRuntimeEnvironmentScopes.None || (scopes & ~Known) != 0 ||
            asOf == default || paths.Count > MaximumApprovals || snapshots.Count > MaximumSnapshots)
            return Reject("RuntimeEnvironmentScopeOrLimit");
        var criteria = new HashSet<(ApprovedRuntimeEnvironmentScopes Scope, Guid Reference)>();
        foreach (var path in paths)
            if (path is null || path.Scope is not (ApprovedRuntimeEnvironmentScopes.Machine or ApprovedRuntimeEnvironmentScopes.CurrentUser) ||
                !scopes.HasFlag(path.Scope) || path.Reference == Guid.Empty || !Enum.IsDefined(path.Kind) ||
                !IsLocalLiteral(path.LiteralPath) || !criteria.Add((path.Scope, path.Reference)))
                return Reject("RuntimeEnvironmentScopeOrLimit");

        var rows = new List<Observation>();
        bool incomplete = false;
        foreach (var scope in new[] { ApprovedRuntimeEnvironmentScopes.Machine, ApprovedRuntimeEnvironmentScopes.CurrentUser })
        {
            if (!scopes.HasFlag(scope)) continue;
            var choices = snapshots.Where(item => item is not null && item.Approval == approval && item.Scope == scope)
                .Distinct().Take(2).ToArray();
            var chosen = choices.Length == 1 ? choices[0] : null;
            var at = asOf.ToUniversalTime();
            string coverage = choices.Length switch { 0 => "NotCollected", 1 => "InvalidEvidence", _ => "Ambiguous" };
            var keys = chosen?.Keys;
            var pathEntries = chosen?.PathEntries;
            if (chosen is not null && keys is not null && pathEntries is not null && chosen.ObservedAt != default &&
                chosen.ObservedAt <= asOf && Enum.IsDefined(chosen.Coverage))
            {
                if (keys.Count > 64 || pathEntries.Count > MaximumPaths)
                    coverage = "LimitExceeded";
                else if (chosen.Coverage is RuntimeEnvironmentCoverage.Complete or RuntimeEnvironmentCoverage.Truncated ||
                    (keys.Count == 0 && pathEntries.Count == 0))
                {
                    coverage = chosen.Coverage.ToString();
                    at = chosen.ObservedAt.ToUniversalTime();
                }
            }

            var entity = "runtime.environment:" + scope;
            string source = scope == ApprovedRuntimeEnvironmentScopes.Machine
                ? "Approved supplied machine environment" : "Approved supplied current-user environment";
            Add(entity, "environmentCoverage", coverage);
            incomplete |= coverage != "Complete";
            if (coverage is not ("Complete" or "Truncated"))
            {
                Add(entity, "observedPathEntryCount", null, "NotCollected");
                continue;
            }

            var collectedPaths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            int unresolved = 0;
            foreach (var literal in pathEntries!)
            {
                if (IsLocalLiteral(literal)) collectedPaths.Add(literal);
                else unresolved++;
            }
            Add(entity, "observedPathEntryCount", pathEntries!.Count);
            Add(entity, "unresolvedPathEntryCount", unresolved);
            incomplete |= unresolved != 0 || keys!.Any(entry => !Enum.IsDefined(entry.Key));
            foreach (var key in Enum.GetValues<RuntimeEnvironmentKey>())
            {
                var values = keys!.Where(entry => entry.Key == key).Select(entry => entry.Presence).Distinct().Take(2).ToArray();
                string status = values.Length switch
                {
                    0 => "NotCollected", 1 when Enum.IsDefined(values[0]) => values[0].ToString(),
                    1 => "InvalidEvidence", _ => "Ambiguous"
                };
                incomplete |= status is not ("Present" or "Absent");
                Add(entity, key + "Presence", status);
            }
            foreach (var expected in paths.Where(item => item.Scope == scope).OrderBy(item => item.Reference))
            {
                string key = entity + ".path:" + expected.Reference.ToString("N");
                Add(key, "approvedPathKind", expected.Kind.ToString());
                Add(key, "approvedPathPresence", collectedPaths.Contains(expected.LiteralPath) ? "Present" :
                    coverage == "Complete" && unresolved == 0 ? "NotInCompleteSample" : "Unresolved");
            }

            void Add(string group, string field, object? value, string state = "Present") =>
                rows.Add(new(group, field, value, source, at, ValueStatus: state,
                    Classification: DataClassification.Restricted));
        }
        return new(incomplete ? RunStatus.Partial : RunStatus.Success, CoverageText, rows.AsReadOnly());
    }

    private static Collection Reject(string code) => new(RunStatus.Partial, CoverageText, [], code);
    private static bool IsLocalLiteral(string? input)
    {
        if (input is not { Length: >= 3 and <= 260 } || !char.IsAsciiLetter(input[0]) || input[1] != ':' || input[2] != '\\')
            return false;
        return input.Length == 3 || input[3..].Split('\\').All(segment =>
            segment.Length > 0 && !segment.EndsWith('.') && !segment.EndsWith(' ') &&
            segment.All(c => !char.IsControl(c) && c is not ('%' or '/' or ':' or '<' or '>' or '"' or '|' or '?' or '*' or ';')));
    }
}
