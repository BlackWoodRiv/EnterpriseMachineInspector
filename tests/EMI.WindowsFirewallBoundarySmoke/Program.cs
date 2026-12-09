using System.Text.Json;
using EMI.Application.Analysis;

if (!OperatingSystem.IsWindows() ||
    !string.Equals(Environment.GetEnvironmentVariable("GITHUB_ACTIONS"), "true", StringComparison.Ordinal) ||
    !string.Equals(Environment.GetEnvironmentVariable("RUNNER_ENVIRONMENT"), "github-hosted", StringComparison.Ordinal))
    throw new InvalidOperationException("Run the firewall boundary fixture only on disposable hosted Windows.");

// The PowerShell harness supplies three fixed profile records via stdin. No endpoint, rule name,
// filter, path or service identifier is accepted, emitted or evaluated by this fixture.
var input = new char[4097];
int size = Console.In.ReadBlock(input, 0, input.Length);
if (size == 0 || size == input.Length)
    throw new InvalidOperationException("Invalid bounded profile fixture.");

using var document = JsonDocument.Parse(new string(input, 0, size), new JsonDocumentOptions { MaxDepth = 4 });
if (document.RootElement.ValueKind != JsonValueKind.Array || document.RootElement.GetArrayLength() != 3)
    throw new InvalidOperationException("Expected three selected profile rows.");

var names = new HashSet<FirewallProfileScope>();
var supplied = new List<FirewallPolicySample>(3);
foreach (var row in document.RootElement.EnumerateArray())
{
    if (row.EnumerateObject().Count() != 4 ||
        !Enum.TryParse<FirewallProfileScope>(row.GetProperty("profile").GetString(), out var profile) ||
        !Enum.IsDefined(profile) || !names.Add(profile))
        throw new InvalidOperationException("Unexpected profile coverage.");

    bool? enabled = row.GetProperty("enabled").GetString() switch
    {
        "True" => true,
        "False" => false,
        "NotConfigured" => null,
        _ => throw new InvalidOperationException("Unexpected enabled evidence.")
    };
    supplied.Add(new(profile, FirewallPolicySource.EffectiveProvider, enabled,
        ReadAction(row.GetProperty("inbound").GetString()), ReadAction(row.GetProperty("outbound").GetString())));
}

var result = FirewallProfilePolicyEvidence.Summarize(supplied);
if (result.Count != 9 || result.Any(row => row.ConflictingFields != 0 ||
    (row.Source == FirewallPolicySource.EffectiveProvider ? row.ObservedFields == 0 : row.ObservedFields != 0)))
    throw new InvalidOperationException("The read-only fixture did not preserve the provider scope.");

// Exercise the exact same normalized native rows through the standard report contract.
// The existing harness still checks before/after ActiveStore equality and never reads rules.
var report = FirewallProfilePolicyReportEvidence.Project(supplied, DateTimeOffset.UtcNow);
foreach (var profile in Enum.GetValues<FirewallProfileScope>())
{
    string entity = $"firewall.profile.{profile}.EffectiveProvider";
    if (!report.Observations.Any(row => row.Entity == entity && row is
            { Field: "policyProvenance", Value: "EffectiveProvider" }) ||
        !report.Observations.Any(row => row.Entity == entity && row.Field == "providerEvidenceFieldsObserved" &&
            row.Value is int count && count > 0))
        throw new InvalidOperationException("The selected effective provider was not preserved in the report contract.");
}
Console.WriteLine("EMI_FIREWALL_REPORT_BOUNDARY_PASSED");

static FirewallDefaultAction? ReadAction(string? value) => value switch
{
    "Allow" => FirewallDefaultAction.Allow,
    "Block" => FirewallDefaultAction.Block,
    "NotConfigured" => null,
    _ => throw new InvalidOperationException("Unexpected default action evidence.")
};
