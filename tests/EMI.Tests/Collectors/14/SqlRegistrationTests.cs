using EMI.Application.Analysis;
using System.Text;
using EMI.Domain;
using EMI.Infrastructure.Windows.Collectors;

internal static class SqlRegistrationTests
{
    internal static async Task RunAsync(Action<bool, string> check)
    {
        CheckAssociation(check);
        var now = new DateTimeOffset(2026, 12, 12, 0, 0, 0, TimeSpan.Zero);
        var clock = new FixtureClock(now);
        int reads = 0;
        var collector = new ApprovedSqlServerRegistrationCollector(null, now, clock, view =>
        {
            reads++;
            if (view == ApprovedSqlServerRegistrationCollector.RegistrationView.Registry32)
                throw new UnauthorizedAccessException();
            return new("Present", 0);
        });
        var result = await collector.CollectAsync(default);
        check(result.Observations.Any(o => o is { Entity: "database.localSqlServerRegistration.Registry64",
                Field: "registrationEntryCount", Value: 0, ValueStatus: "Present" }) &&
            result.Observations.Any(o => o is { Entity: "database.localSqlServerRegistration.Registry32",
                Field: "registrationEntryCount", Value: null, ValueStatus: "NotAccessible" }),
            "Empty registries and inaccessible registry views remain independent");
        var missing = await new ApprovedSqlServerRegistrationCollector(null, now, clock, _ => new("Missing"))
            .CollectAsync(default);
        check(missing.Observations.Count(o => o is { Field: "registrationEntryCount", Value: null, ValueStatus: "Missing" }) == 2,
            "An absent instance registration key does not establish a count of zero");
        var expired = await new ApprovedSqlServerRegistrationCollector(null, now.AddMinutes(-2), clock, _ =>
        {
            reads++;
            return new("Present", 3);
        }).CollectAsync(default);
        check(reads == 2 && expired.Observations.Count(o => o is
                { Field: "registrationEntryCount", Value: null, ValueStatus: "NotCollected" }) == 2,
            "The expired SQL registration scope never reads the registry");
    }

    private static void CheckAssociation(Action<bool, string> check)
    {
        const string input = """
            [{"app":1,"file":1,"provider":"SqlServer"},{"app":1,"file":2,"provider":"Sqlite"},
             {"app":2,"file":3,"provider":"SqlServer"},{"app":3,"file":4,"provider":"Sqlite"}]
            """;
        var links = DatabaseFileAssociationEvidence.Parse(Encoding.UTF8.GetBytes(input), 4);
        var rows = DatabaseFileAssociationEvidence.Project(links,
            [new(true, DatabaseFileProviderHint.SqlServer), new(true, DatabaseFileProviderHint.SqlServer),
             new(true, DatabaseFileProviderHint.Unknown), new(false, DatabaseFileProviderHint.Sqlite)],
            DateTimeOffset.UnixEpoch);
        check(rows.Any(r => r is { Field: "declaredApplicationCount", Value: 3 }) &&
            rows.Any(r => r is { Field: "declaredAssociationCount", Value: 4 }) &&
            rows.Any(r => r is { Field: "observedFileCompatibleHintCount", Value: 1 }) &&
            rows.Any(r => r is { Field: "observedFileConflictingHintCount", Value: 1 }) &&
            rows.Any(r => r is { Field: "observedFileUnknownFormatCount", Value: 1 }) &&
            rows.Any(r => r is { Field: "associatedFileNotObservedCount", Value: 1 }),
            "Declared application/file associations separate hints, conflicts, observed unknowns and unavailable metadata");
        foreach (string invalid in new[]
        {
            """[{"app":1,"file":5,"provider":"SqlServer"}]""",
            """[{"app":1,"file":1,"provider":"SqlServer","server":"PRIVATE_CANARY"}]""",
            """[{"app":1,"app":2,"file":1,"provider":"SqlServer"}]""",
            """[{"app":1,"file":1,"provider":"SqlServer"},{"app":1,"file":1,"provider":"Sqlite"}]""",
            """[{"app":1,"file":1,"provider":"Unknown"}]"""
        })
        {
            bool refused = false;
            try { _ = DatabaseFileAssociationEvidence.Parse(Encoding.UTF8.GetBytes(invalid), 4); }
            catch (FormatException) { refused = true; }
            check(refused, "Unapproved or ambiguous application file binding is rejected");
        }
    }

    private sealed class FixtureClock(DateTimeOffset now) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => now;
    }
}
