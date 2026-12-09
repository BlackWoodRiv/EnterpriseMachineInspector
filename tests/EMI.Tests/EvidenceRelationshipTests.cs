using EMI.Application.Analysis;

internal static class EvidenceRelationshipTests
{
    private static readonly DateTimeOffset First = new(2026, 12, 9, 6, 0, 0, TimeSpan.Zero);
    private static readonly DateTimeOffset Last = First.AddHours(1);

    public static void Run(Action<bool, string> check)
    {
        CheckApplicationCorrelation(check);

        var configured = Claim("site-a", "pool-1", RelationshipKind.UsesConfigured, RelationshipConfidence.High);
        var observed = Claim("pool-1", "endpoint-1", RelationshipKind.ObservedConnectionTo,
            RelationshipConfidence.Verified, validated: First.AddMinutes(30));

        var set = EvidenceRelationshipSet.Create([observed, configured]);
        check(set.Relationships.Select(claim => claim.FromId).SequenceEqual(["pool-1", "site-a"]),
            "Claims are ordered by source ID, then target ID");

        check(set.Relationships.All(claim => claim.Source == "Synthetic fixture" && claim.EvidenceIds.Count == 1) &&
              set.Relationships[0].Confidence == RelationshipConfidence.Verified &&
              set.Relationships[1].Confidence == RelationshipConfidence.High,
            "A configured claim and a scoped validated observation keep their confidence");

        check(set.ForNode("pool-1").Count == 2 && set.ForNode("site-a").Count == 1,
            "Node lookup returns claims in both directions");

        var nodes = new[] { "site-a", "pool-1", "endpoint-1" };
        nodes[0] = "other-site";
        check(set.Relationships[1].FromId == "site-a", "The set snapshots caller data");

        check(EvidenceRelationshipSet.Create([]).Relationships.Count == 0, "An empty relationship set is valid");

        CheckRejected(() => EvidenceRelationshipSet.Create([
            Claim("a", "b", RelationshipKind.RelatedEvent, RelationshipConfidence.High)]),
            check, "a High-confidence event correlation");
        CheckRejected(() => EvidenceRelationshipSet.Create([
            Claim("a", "b", RelationshipKind.UsesConfigured, RelationshipConfidence.Verified,
                validated: First.AddMinutes(1))]), check, "a Verified configured claim");
        CheckRejected(() => EvidenceRelationshipSet.Create([
            Claim("a", "b", RelationshipKind.ObservedConnectionTo, RelationshipConfidence.Verified)]),
            check, "a Verified observation without a validation time");
        CheckRejected(() => EvidenceRelationshipSet.Create([
            Claim("a", "b", RelationshipKind.UsesConfigured, RelationshipConfidence.High,
                validated: First.AddMinutes(1))]), check, "a validation time on a configured claim");
        CheckRejected(() => EvidenceRelationshipSet.Create([
            Claim("a", "b", RelationshipKind.ObservedConnectionTo, RelationshipConfidence.High,
                validated: First)]), check, "a validation time without Verified confidence");
        CheckRejected(() => EvidenceRelationshipSet.Create([
            Claim("a", "b", RelationshipKind.ObservedConnectionTo, RelationshipConfidence.High),
            Claim("a", "b", RelationshipKind.ObservedConnectionTo, RelationshipConfidence.Low,
                status: RelationshipStatus.Ambiguous)]), check, "a duplicate claim with another confidence");
        check(Claim("a", "b", RelationshipKind.ObservedConnectionTo, RelationshipConfidence.Low,
                  status: RelationshipStatus.Ambiguous) is { Status: RelationshipStatus.Ambiguous } &&
              EvidenceRelationshipSet.Create([
                  Claim("a", "b", RelationshipKind.HostedBy, RelationshipConfidence.Low,
                      status: RelationshipStatus.Unresolved)]).Relationships.Count == 1,
            "Unresolved and ambiguous claims are preserved at Low confidence");

        CheckRejected(() => EvidenceRelationshipSet.Create([
            Claim("a", "a", RelationshipKind.RelatedEvent, RelationshipConfidence.Low)]),
            check, "a self relationship");
        CheckRejected(() => EvidenceRelationshipSet.Create([
            Claim("a", "b", RelationshipKind.HasCertificate, RelationshipConfidence.High),
            Claim("a", "b", RelationshipKind.HasCertificate, RelationshipConfidence.Low)]),
            check, "a second claim for the same directed pair and kind");
        CheckRejected(() => EvidenceRelationshipSet.Create([
            Claim("a", "b", (RelationshipKind)99, RelationshipConfidence.Low)]), check, "an undefined kind");
        CheckRejected(() => EvidenceRelationshipSet.Create([
            Claim("bad/x", "b", RelationshipKind.HostedBy, RelationshipConfidence.High)]),
            check, "an invalid opaque ID");
        CheckRejected(() => EvidenceRelationshipSet.Create([
            Claim("a", "b", RelationshipKind.HostedBy, RelationshipConfidence.High, evidence: [])]),
            check, "a claim without evidence IDs");
        CheckRejected(() => EvidenceRelationshipSet.Create([
            Claim("a", "b", RelationshipKind.HostedBy, RelationshipConfidence.High, evidence: ["e-1", "e-1"])]),
            check, "repeated evidence IDs");
        CheckRejected(() => EvidenceRelationshipSet.Create([
            Claim("a", "b", RelationshipKind.HostedBy, RelationshipConfidence.High,
                first: Last, last: First)]), check, "an inverted observation window");
        CheckRejected(() => EvidenceRelationshipSet.Create([
            new EvidenceRelationship("a", "b", RelationshipKind.HostedBy, RelationshipConfidence.High,
                RelationshipStatus.Observed, ["evidence-1"], "Synthetic fixture", default, Last, null)]),
            check, "a missing observation window");
        CheckRejected(() => EvidenceRelationshipSet.Create([
            Claim("a", "b", RelationshipKind.ObservedConnectionTo, RelationshipConfidence.Verified,
                validated: Last.AddMinutes(1))]), check, "a validation time outside the window");
        CheckRejected(() => EvidenceRelationshipSet.Create([
            Claim("a", "b", RelationshipKind.HostedBy, RelationshipConfidence.High, source: " ")]) ,
            check, "a blank source");
        CheckRejected(() => EvidenceRelationshipSet.Create(
            Enumerable.Range(0, EvidenceRelationshipSet.MaxRelationships + 1)
                .Select(index => Claim($"n{index}", "target", RelationshipKind.HostedBy,
                    RelationshipConfidence.High)).ToArray()), check, "too many claims");
    }

    private static EvidenceRelationship Claim(
        string from, string to, RelationshipKind kind, RelationshipConfidence confidence,
        RelationshipStatus status = RelationshipStatus.Observed, IReadOnlyList<string>? evidence = null,
        string source = "Synthetic fixture", DateTimeOffset? first = null, DateTimeOffset? last = null,
        DateTimeOffset? validated = null) =>
        new(from, to, kind, confidence, status, evidence ?? ["evidence-1"], source,
            first ?? First, last ?? Last, validated);

    private static void CheckApplicationCorrelation(Action<bool, string> check)
    {
        ApplicationEvidenceReferences[] apps = [
            new("app-b", "app-obs-b", null, "shared", "config"),
            new("app-a", "app-obs-a", "shared", "absent", null)
        ];
        ApplicationEvidenceCandidate[] candidates = [
            new(ApplicationEvidenceRole.Configuration, "config", "config-target", "config-obs"),
            new(ApplicationEvidenceRole.Process, "shared", "process-z", "process-obs-z"),
            new(ApplicationEvidenceRole.Host, "shared", "host-a", "host-obs-b"),
            new(ApplicationEvidenceRole.Process, "shared", "process-a", "process-obs-a"),
            new(ApplicationEvidenceRole.Host, "shared", "host-a", "host-obs-a"),
            new(ApplicationEvidenceRole.Host, "shared", "host-a", "host-obs-a")
        ];
        var links = ApplicationEvidenceCorrelation.Correlate(apps, candidates);
        check(links.Count == 6 && links.Select(link => link.ApplicationId)
            .SequenceEqual(["app-a", "app-a", "app-a", "app-b", "app-b", "app-b"]) &&
            links[0] is { Role: ApplicationEvidenceRole.Host, State: ApplicationEvidenceLinkState.Correlated,
                ApplicationEvidenceId: "app-obs-a" } &&
            links[0].Matches.Single().EvidenceIds.SequenceEqual(["host-obs-a", "host-obs-b"]),
            "Only same-role candidates join, with stable application order and distinct source evidence");

        check(links[1] is { State: ApplicationEvidenceLinkState.Unresolved, Matches.Count: 0 } &&
            links[2] is { State: ApplicationEvidenceLinkState.MissingReference, Matches.Count: 0 } &&
            links[3] is { State: ApplicationEvidenceLinkState.MissingReference } &&
            links[4] is { State: ApplicationEvidenceLinkState.Ambiguous } &&
            links[4].Matches.Select(match => match.TargetId).SequenceEqual(["process-a", "process-z"]) &&
            links[5] is { State: ApplicationEvidenceLinkState.Correlated } &&
            links[5].Matches.Single().TargetId == "config-target",
            "Missing references stay distinct from unmatched and ambiguous references; configuration is joined by role");

        var reversed = ApplicationEvidenceCorrelation.Correlate(apps.Reverse(), candidates.Reverse());
        check(System.Text.Json.JsonSerializer.Serialize(links) == System.Text.Json.JsonSerializer.Serialize(reversed),
            "Application evidence correlation is deterministic under input reordering");

        var app = apps[0];
        var candidate = candidates[0];
        candidates[0] = candidate with { EvidenceId = "changed" };
        check(links[5].Matches.Single().EvidenceIds.Single() == "config-obs" &&
            ApplicationEvidenceCorrelation.Correlate([], candidates).Count == 0,
            "Correlation does not retain mutable input or invent links for absent applications");

        CheckRejected(() => ApplicationEvidenceCorrelation.Correlate([app, app], candidates),
            check, "duplicate application identity in a snapshot");
        CheckRejected(() => ApplicationEvidenceCorrelation.Correlate(
            [app with { ConfigurationKey = @"C:\private.txt" }], candidates),
            check, "a non-opaque configuration token");
        CheckRejected(() => ApplicationEvidenceCorrelation.Correlate(
            [app], [candidate with { Role = (ApplicationEvidenceRole)99 }]),
            check, "an undefined application producer role");
        CheckRejected(() => ApplicationEvidenceCorrelation.Correlate(
            [app], Enumerable.Repeat(candidate, ApplicationEvidenceCorrelation.MaxCandidates + 1)),
            check, "oversized application candidate evidence, even when duplicated");
    }

    private static void CheckRejected(Action action, Action<bool, string> check, string input)
    {
        bool rejected = false;
        try
        {
            action();
        }
        catch (ArgumentException)
        {
            rejected = true;
        }

        check(rejected, $"Relationship set rejects {input}");
    }
}
