using System.Text.Json;
using EMI.Application.Analysis;

internal static class LogSourceManifestTests
{
    internal static void Run(Action<bool, string> check)
    {
        var scope = Guid.NewGuid();
        var now = new DateTimeOffset(2026, 12, 12, 0, 0, 0, TimeSpan.Zero);
        var sources = Enumerable.Range(0, 3).Select(i => new LogSourceApproval(scope, Guid.NewGuid(),
            (ApplicationLogSourceKind)i, now.AddMinutes(-1), now.AddMinutes(1))).ToArray();
        var rows = sources.Select(a => new LogSourceDeclaration(scope, a.Source, a.Kind,
            ApplicationLogSourceState.Declared, now)).ToArray();
        LogSourceManifestCounts Project(LogSourceApproval[] grants, LogSourceDeclaration[] claims) =>
            ApplicationLogSourceManifest.Summarize(scope, now, grants, claims);
        check(Project(sources, [.. rows, rows[0]]) is { Configured: 1, Framework: 1, Rolled: 1,
            Ambiguous: 0, Rejected: 0 }, "Log source categories are independent and duplicates do not inflate counts");
        check(Project(sources, [rows[0], rows[1] with { State = ApplicationLogSourceState.AccessDenied }])
            is { Configured: 1, Denied: 1, Unobserved: 1, Rolled: 0 }, "Denied and absent sources are not discovered");
        check(Project(sources, [rows[0], rows[0] with { State = ApplicationLogSourceState.Unsupported }, rows[2]])
            is { Ambiguous: 1, Configured: 0, Rolled: 1, Unobserved: 1 }, "Contradictory claims retain independent siblings");
        check(Project(sources, [rows[0] with { Scope = Guid.NewGuid() }, rows[1] with
            { CapturedAt = now.AddMinutes(1) }, rows[2] with { Kind = ApplicationLogSourceKind.Configured }])
            is { Rejected: 3, Unobserved: 3 }, "Foreign, future and wrong-category claims are rejected");
        check(Project([sources[0] with { ExpiresAt = now }], [rows[0]]).InvalidScope &&
            Project([sources[0], sources[0]], [rows[0]]).InvalidScope,
            "Expired or duplicated source approval fails closed");
        check(Project(sources, Enumerable.Repeat(rows[0], ApplicationLogSourceManifest.MaximumDeclarations + 1).ToArray())
            .LimitExceeded, "Oversized claims yield no partial discovery totals");
        var json = JsonSerializer.Serialize(Project(sources, rows));
        check(sources.All(a => !json.Contains(a.Source.ToString(), StringComparison.OrdinalIgnoreCase)),
            "Only aggregate source counts leave the manifest");
    }
}
