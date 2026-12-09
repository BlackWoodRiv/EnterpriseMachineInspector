using EMI.Domain;

namespace EMI.Application.Analysis;

public enum LocalAccountFlagEvidence { Unknown, Cleared, Set, AccessDenied }
public enum LocalAccountLogonEvidence { Unknown, Observed, NoValueReported, AccessDenied }
public enum LocalAccountSampleCoverage { Complete, Truncated, Unavailable, AccessDenied }
public readonly record struct LocalAccountClaim(Guid Reference, LocalAccountFlagEvidence Disabled,
    LocalAccountFlagEvidence Locked, LocalAccountLogonEvidence Logon, DateTimeOffset? LastLogonAt = null);
public sealed record LocalAccountSnapshot(Guid Scope, DateTimeOffset ObservedAt, LocalAccountSampleCoverage Coverage,
    IReadOnlyList<LocalAccountClaim> Accounts);

/// <summary>Reports only caller-approved local account observations, with independent flags and no identity lookup.</summary>
public static class ApprovedLocalAccountSummary
{
    public const int MaximumAccounts = 256;
    private const string CoverageText = "Supplied approved opaque local accounts only. Missing last-logon evidence does not establish that an account never signed in.";
    private const string Source = "Scoped supplied local account flags and last-logon evidence";

    public static Collection Project(Guid approvedScope, LocalAccountSnapshot snapshot)
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        if (approvedScope == Guid.Empty || snapshot.Scope != approvedScope || snapshot.ObservedAt == default)
            return new(RunStatus.Partial, CoverageText, [], "LocalAccountScopeNotApproved");
        var at = snapshot.ObservedAt.ToUniversalTime();
        const string inventory = "local.accountInventory";
        var rows = new List<Observation>();
        var supplied = snapshot.Accounts;
        bool observed = snapshot.Coverage is LocalAccountSampleCoverage.Complete or LocalAccountSampleCoverage.Truncated;
        var coverage = supplied is null || !Enum.IsDefined(snapshot.Coverage) || (!observed && supplied.Count != 0)
            ? "InvalidEvidence" : supplied.Count > MaximumAccounts ? "LimitExceeded" : snapshot.Coverage.ToString();
        Add(inventory, "sampleCoverage", coverage);
        if (coverage is not ("Complete" or "Truncated"))
        {
            Add(inventory, "observedAccountCount", null, "NotCollected");
            return new(RunStatus.Partial, CoverageText, rows.AsReadOnly());
        }

        bool incomplete = coverage != "Complete" || supplied!.Any(item => item.Reference == Guid.Empty);
        var groups = supplied!.Where(item => item.Reference != Guid.Empty).GroupBy(item => item.Reference)
            .OrderBy(item => item.Key).ToArray();
        Add(inventory, "observedAccountCount", groups.Length);
        Add(inventory, "invalidReferenceCount", supplied!.Count(item => item.Reference == Guid.Empty));
        foreach (var group in groups)
        {
            string entity = "local.account:" + group.Key.ToString("N");
            Flag(entity, "disabled", group.Select(item => item.Disabled));
            Flag(entity, "locked", group.Select(item => item.Locked));
            var logons = group.Select(item => (item.Logon, item.LastLogonAt)).Distinct().Take(2).ToArray();
            string state;
            string? utc = null;
            if (logons.Length != 1)
                state = "ConflictingEvidence";
            else
            {
                var claim = logons[0];
                if (!Enum.IsDefined(claim.Logon) ||
                    (claim.Logon == LocalAccountLogonEvidence.Observed &&
                     (claim.LastLogonAt is null || claim.LastLogonAt == default(DateTimeOffset) || claim.LastLogonAt > at)) ||
                    (claim.Logon != LocalAccountLogonEvidence.Observed && claim.LastLogonAt is not null))
                    state = "InvalidEvidence";
                else
                {
                    state = claim.Logon.ToString();
                    utc = claim.LastLogonAt?.ToUniversalTime().ToString("O", System.Globalization.CultureInfo.InvariantCulture);
                }
            }
            incomplete |= state is not ("Observed" or "NoValueReported");
            Add(entity, "lastLogonEvidence", state);
            Add(entity, "lastLogonUtc", utc, utc is null ? "NotCollected" : "Present");
        }
        return new(incomplete ? RunStatus.Partial : RunStatus.Success, CoverageText, rows.AsReadOnly());

        void Flag(string entity, string field, IEnumerable<LocalAccountFlagEvidence> suppliedFlags)
        {
            var values = suppliedFlags.Distinct().Take(2).ToArray();
            var state = values.Length != 1 ? "ConflictingEvidence" :
                Enum.IsDefined(values[0]) ? values[0].ToString() : "InvalidEvidence";
            bool? boolean = state switch { "Set" => true, "Cleared" => false, _ => null };
            incomplete |= boolean is null;
            Add(entity, field + "Evidence", state);
            Add(entity, field, boolean, boolean is null ? "Unresolved" : "Present");
        }

        void Add(string entity, string field, object? value, string state = "Present") =>
            rows.Add(new(entity, field, value, Source, at, ValueStatus: state,
                Classification: DataClassification.Restricted));
    }
}
