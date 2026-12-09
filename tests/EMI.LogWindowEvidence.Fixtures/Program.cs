using System.Text.Json;
using EMI.Application.Analysis;

static void Check(bool condition, string message)
{
    if (!condition) throw new InvalidOperationException(message);
}

var keys = Enumerable.Range(1, 10).Select(n => new Guid(n, 0, 0, new byte[8])).ToArray();
LogReadEvidence Complete(int count) =>
    new(LogAccessAttempt.Readable, LogFormatEvidence.Supported, LogWindowEvidence.Complete, count);
var claims = new LogWindowClaim[]
{
    new(keys[1], Complete(0)),
    new(keys[2], new(LogAccessAttempt.AccessDenied)),
    new(keys[3], new(LogAccessAttempt.Locked)),
    new(keys[4], new(LogAccessAttempt.Readable, LogFormatEvidence.Unsupported)),
    new(keys[5], Complete(3)),
    new(keys[6], new(LogAccessAttempt.Readable, LogFormatEvidence.Supported, LogWindowEvidence.Partial, 0)),
    new(keys[7], Complete(-1)),
    new(keys[8], Complete(0)),
    new(keys[8], Complete(1)),
    new(keys[9], new(LogAccessAttempt.NotAttempted))
};
var result = ExpectedLogWindowCoverage.Summarize(keys, claims);
Check(result == new ExpectedLogWindowCounts(10, 2, 1, 1, 1, 1, 1, 1, 1, 1),
    "Empty, never sampled, denied, locked, unsupported and conflicting evidence remain independent.");
Check(ExpectedLogWindowCoverage.Summarize(keys, [.. claims.Reverse(), claims[0]]) == result,
    "Order and exact duplicate evidence do not affect counts.");
Check(ExpectedLogWindowCoverage.Summarize([keys[0]], []) is { Expected: 1, Unobserved: 1, Empty: 0 },
    "A missing claim is not a readable zero from a fully sampled window.");
Check(ExpectedLogWindowCoverage.Summarize([keys[0], keys[0]], []) is { InvalidScope: true, Expected: 0 } &&
    ExpectedLogWindowCoverage.Summarize([Guid.Empty], []) is { InvalidScope: true, Expected: 0 },
    "Invalid or duplicate expected identities do not establish coverage.");
Check(ExpectedLogWindowCoverage.Summarize([keys[0]], [claims[0]]) is { InvalidScope: true, Expected: 0 },
    "Evidence outside an expected window cannot establish scope.");
Check(ExpectedLogWindowCoverage.Summarize(keys,
    Enumerable.Repeat(claims[0], ExpectedLogWindowCoverage.MaximumClaims + 1).ToArray())
    is { LimitExceeded: true, Expected: 0 }, "Oversized claims emit no partial result.");
Check(!JsonSerializer.Serialize(result).Contains(keys[1].ToString(), StringComparison.Ordinal),
    "Only aggregate evidence is returned.");
Console.WriteLine("Expected application log window fixture: 7 checks passed.");
SegmentCases.Run(Check);
