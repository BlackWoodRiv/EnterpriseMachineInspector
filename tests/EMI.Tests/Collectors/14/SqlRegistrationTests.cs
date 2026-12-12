using EMI.Domain;
using EMI.Infrastructure.Windows.Collectors;

internal static class SqlRegistrationTests
{
    internal static async Task RunAsync(Action<bool, string> check)
    {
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

    private sealed class FixtureClock(DateTimeOffset now) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => now;
    }
}
