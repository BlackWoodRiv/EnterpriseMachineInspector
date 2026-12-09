using System.Text.Json;
using EMI.Application;
using EMI.Domain;

internal static class OperationAuditSummaryTests
{
    private static readonly Guid ScanId = Guid.Parse("70630804-cdab-496d-aa98-830b131a5cc5");
    private static readonly Guid ConsentId = Guid.Parse("2711cde0-a91b-4fc6-9374-811f197a4832");
    private const string ModuleSentinel = "synthetic-private-module";

    public static void Run(Action<bool, string> check)
    {
        var empty = OperationAuditSummary.TryCreate([]);
        check(empty == new OperationAuditSummary(0, 0, 0, 0, 0, 0, 0, 0), "Empty audit sequence has zero counts");

        var outcomes = Enum.GetValues<OperationConsentResult>().Select(Audit)
            .Append(Audit(OperationConsentResult.BudgetExceeded))
            .Append(Audit(OperationConsentResult.Approved));
        var result = OperationAuditSummary.TryCreate(outcomes);
        check(result == new OperationAuditSummary(9, 1, 1, 1, 1, 1, 2, 2),
            "Audit summary counts each normalized decision separately");

        using var json = JsonDocument.Parse(JsonSerializer.Serialize(result));
        check(json.RootElement.EnumerateObject().Select(property => property.Name).Order(StringComparer.Ordinal)
            .SequenceEqual(new[] { "Total", "RequiresConsent", "InvalidRequest", "InvalidApproval",
                "OutsideApprovalWindow", "ScopeMismatch", "BudgetExceeded", "Approved" }.Order(StringComparer.Ordinal)) &&
              json.RootElement.EnumerateObject().All(property => property.Value.ValueKind == JsonValueKind.Number),
            "Serialized audit summary is only fixed aggregate counts");
        string encoded = json.RootElement.GetRawText();
        check(!encoded.Contains(ScanId.ToString(), StringComparison.Ordinal) &&
              !encoded.Contains(ConsentId.ToString(), StringComparison.Ordinal) &&
              !encoded.Contains(ModuleSentinel, StringComparison.Ordinal),
            "Audit summary emits no identifying input metadata");

        check(OperationAuditSummary.TryCreate([Audit(OperationConsentResult.Approved), Audit((OperationConsentResult)99)]) is null,
            "An invalid enum value rejects the whole summary without returning earlier counts");
        check(OperationAuditSummary.TryCreate([null!]) is null, "A null record rejects the whole audit summary");

        int limit = OperationAuditSummary.MaximumRecords;
        var approved = Audit(OperationConsentResult.Approved);
        check(OperationAuditSummary.TryCreate(Enumerable.Repeat(approved, limit)) is { Approved: 4096, Total: 4096 },
            "Exact bounded audit input is accepted");

        int visited = 0;
        IEnumerable<OperationConsentAudit> Oversized()
        {
            for (;;)
            {
                visited++;
                if (visited > limit + 1)
                    throw new InvalidOperationException("Aggregation read past its cap");
                yield return approved;
            }
        }

        check(OperationAuditSummary.TryCreate(Oversized()) is null && visited == limit + 1,
            "Over-limit audit stream fails closed after one overflow lookahead");
    }

    private static OperationConsentAudit Audit(OperationConsentResult decision) =>
        new(ScanId, ModuleSentinel, ScopedOperation.DatabaseCatalog, OperationBudgetUnit.Items, 981742,
            ConsentId, DateTimeOffset.UnixEpoch, decision);
}
