using System.Globalization;
using EMI.Domain;

namespace EMI.Application.Analysis;

[Flags]
public enum ApprovedDesktopChannels { None = 0, LocalConsole = 1, RemoteDesktop = 2 }
public enum DesktopSessionCoverage { Complete, Truncated, Denied, Unavailable }
public enum DesktopSessionState { Unknown, Active, Connected, Idle, Disconnected }
public readonly record struct DesktopSessionClaim(Guid Reference, DesktopSessionState State, DateTimeOffset? LogonAt,
    DateTimeOffset? ConnectAt, DateTimeOffset? DisconnectAt);
public sealed record DesktopSessionSample(Guid Scope, ApprovedDesktopChannels Channel, DateTimeOffset ObservedAt,
    DesktopSessionCoverage Coverage, IReadOnlyList<DesktopSessionClaim> Sessions);

/// <summary>Reports approved supplied console/RDP session evidence without accessing Windows or any connection.</summary>
public static class ApprovedDesktopSessionReport
{
    private const ApprovedDesktopChannels KnownChannels = ApprovedDesktopChannels.LocalConsole | ApprovedDesktopChannels.RemoteDesktop;
    public const int MaximumSessionsPerChannel = 256;
    private const int MaximumSamples = 8;
    private const string ScopeText = "Supplied approved desktop session evidence only. Session state is not proof of endpoint reachability or an active connection now.";

    public static Collection Project(Guid approvedScope, ApprovedDesktopChannels approvedChannels,
        IReadOnlyList<DesktopSessionSample> samples, DateTimeOffset asOf)
    {
        ArgumentNullException.ThrowIfNull(samples);
        if (approvedScope == Guid.Empty || approvedChannels == ApprovedDesktopChannels.None ||
            (approvedChannels & ~KnownChannels) != 0 || samples.Count > MaximumSamples || asOf == default)
            return new(RunStatus.Partial, ScopeText, [], "DesktopSessionScopeOrLimit");
        var rows = new List<Observation>();
        bool incomplete = false;
        foreach (var channel in new[] { ApprovedDesktopChannels.LocalConsole, ApprovedDesktopChannels.RemoteDesktop })
        {
            if (!approvedChannels.HasFlag(channel))
                continue;
            var allowed = samples.Where(sample => sample is not null && sample.Scope == approvedScope && sample.Channel == channel)
                .Distinct().Take(2).ToArray();
            var observedAt = asOf.ToUniversalTime();
            string entity = "desktop.session:" + channel;
            string source = channel == ApprovedDesktopChannels.LocalConsole
                ? "Approved supplied local-console snapshot" : "Approved supplied RDP snapshot";
            var sample = allowed.Length == 1 ? allowed[0] : null;
            var list = sample?.Sessions;
            string coverage = allowed.Length switch { 0 => "NotCollected", 1 => "InvalidEvidence", _ => "Ambiguous" };
            if (sample is not null && list is not null && sample.ObservedAt != default &&
                sample.ObservedAt <= asOf && Enum.IsDefined(sample.Coverage))
            {
                if (list.Count > MaximumSessionsPerChannel)
                    coverage = "LimitExceeded";
                else if (sample.Coverage is DesktopSessionCoverage.Complete or DesktopSessionCoverage.Truncated || list.Count == 0)
                {
                    coverage = sample.Coverage.ToString();
                    observedAt = sample.ObservedAt.ToUniversalTime();
                }
            }

            incomplete |= coverage != "Complete";
            Add(entity, "channelCoverage", coverage);
            if (coverage is not ("Complete" or "Truncated"))
            {
                Add(entity, "observedSessionCount", null, "NotCollected");
                continue;
            }
            int invalid = list!.Count(row => row.Reference == Guid.Empty);
            incomplete |= invalid != 0;
            var grouped = list!.Where(row => row.Reference != Guid.Empty).GroupBy(row => row.Reference).OrderBy(row => row.Key).ToArray();
            Add(entity, "observedSessionCount", grouped.Length);
            Add(entity, "invalidReferenceCount", invalid);
            foreach (var group in grouped)
            {
                string session = entity + ":" + group.Key.ToString("N");
                var states = group.Select(row => row.State).Distinct().Take(2).ToArray();
                string state = states.Length != 1 ? "ConflictingEvidence" :
                    Enum.IsDefined(states[0]) ? states[0].ToString() : "InvalidEvidence";
                incomplete |= state is "Unknown" or "ConflictingEvidence" or "InvalidEvidence";
                Add(session, "observedSessionState", state);
                Time(session, "logonUtc", group.Select(row => row.LogonAt));
                Time(session, "connectUtc", group.Select(row => row.ConnectAt));
                Time(session, "disconnectUtc", group.Select(row => row.DisconnectAt));
            }

            void Time(string id, string field, IEnumerable<DateTimeOffset?> values)
            {
                var times = values.Distinct().Take(2).ToArray();
                string status;
                string? value = null;
                if (times.Length != 1)
                    status = "ConflictingEvidence";
                else if (times[0] is not { } time)
                    status = "NotCollected";
                else if (time == default || time > observedAt)
                    status = "InvalidEvidence";
                else
                {
                    status = "Present";
                    value = time.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture);
                }
                incomplete |= status is "ConflictingEvidence" or "InvalidEvidence";
                Add(id, field, value, status);
            }
            void Add(string id, string field, object? value, string state = "Present") =>
                rows.Add(new(id, field, value, source, observedAt, ValueStatus: state,
                    Classification: DataClassification.Restricted));
        }
        return new(incomplete ? RunStatus.Partial : RunStatus.Success, ScopeText, rows.AsReadOnly());
    }
}
