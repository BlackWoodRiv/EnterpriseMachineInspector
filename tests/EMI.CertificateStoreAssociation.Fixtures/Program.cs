using System.Text.Json;
using EMI.Application.Analysis;
using EMI.Domain;
using EMI.Reporting;
using S = EMI.Application.Analysis.ApprovedCertificateStore;
using C = EMI.Application.Analysis.CertificateStoreCoverage;

int checks = 0;
void Check(bool ok, string description)
{
    if (!ok) throw new InvalidOperationException(description);
    checks++;
}
var now = new DateTimeOffset(2026, 12, 9, 15, 0, 0, TimeSpan.Zero);
var shared = Guid.NewGuid();
var distinct = Guid.NewGuid();
var excluded = Guid.NewGuid();
var contradictory = Guid.NewGuid();
var personal = new CertificateStoreObservation(S.LocalMachinePersonal, C.Complete, [shared, shared, distinct]);
var web = new CertificateStoreObservation(S.WebHosting, C.Partial, [shared]);
var deny = new CertificateStoreObservation(S.TrustedPeople, C.AccessDenied, []);
var foreign = new CertificateStoreObservation(S.Intermediate, C.Complete, [excluded]);
S[] approved = [S.LocalMachinePersonal, S.LocalMachineRoot, S.WebHosting, S.TrustedPeople];
Collection Make(params CertificateStoreObservation[] stores) => CertificateStoreAssociationReport.Project(approved, stores, now);
Observation Field(Collection report, string entity, string field) =>
    report.Observations.Single(item => item.Entity == entity && item.Field == field);

var report = Make(web, personal, foreign, deny);
string token = "pki.publicReference." + shared.ToString("N");
Check(report.Status == RunStatus.Partial && Field(report, token, "observedStoreCount").Value is 2 &&
    Field(report, token, "seenIn.LocalMachinePersonal").Value is true &&
    Field(report, token, "seenIn.WebHosting").Value is true,
    "The same opaque certificate retains two distinct approved memberships.");
Check(Field(report, "pki.store.LocalMachinePersonal", "observedPublicCertificateCount").Value is 2 &&
    Field(report, "pki.associations", "observedMultipleStoreReferences").Value is 1,
    "Repeated certificate keys in one store do not inflate store counts or memberships.");
Check(Field(report, "pki.store.LocalMachineRoot", "storeCoverage").Value is "NotCollected" &&
    Field(report, "pki.store.TrustedPeople", "storeCoverage").Value is "AccessDenied" &&
    Field(report, "pki.store.WebHosting", "storeCoverage").Value is "Partial" &&
    Field(report, "pki.store.TrustedPeople", "observedPublicCertificateCount").Value is null,
    "Missing, denied and partial sources cannot become observed empty stores.");
Check(Field(report, "pki.associations", "excludedStoreRows").Value is 1 &&
    !report.Observations.Any(item => item.Entity.Contains(excluded.ToString("N"), StringComparison.Ordinal)),
    "Unapproved store membership will not enter the output.");
var withConflicts = Make(personal, web, web with { OpaquePublicCertificateKeys = [contradictory] },
    deny with { OpaquePublicCertificateKeys = [contradictory] });
Check(Field(withConflicts, "pki.store.WebHosting", "storeCoverage").Value is "Ambiguous" &&
    Field(withConflicts, "pki.store.TrustedPeople", "storeCoverage").Value is "Invalid" &&
    Field(withConflicts, token, "observedStoreCount").Value is 1,
    "Contradictory or denied-with-payload sources cannot assert a membership.");
Check(CertificateStoreAssociationReport.Project([S.WebHosting], [web with
    { Coverage = C.Complete, OpaquePublicCertificateKeys = [] }], now).Status == RunStatus.Success &&
    Make(Enumerable.Repeat(personal, 11).ToArray()).ErrorCode == "CertificateStoreScopeLimitExceeded",
    "An explicit complete zero is distinct from missing evidence and limits are enforced.");

var scan = new ScanReport("0.1.0", "0.1.0", Guid.NewGuid(), "fixture", "custom", now, now, report.Status,
    [new(Guid.NewGuid(), new("17", "Certificates"), now, now, 0, report)]);
var directory = Directory.CreateTempSubdirectory("emi-cert-store-association-");
try
{
    ReportWriter.Write(scan, directory);
    var snapshot = ReportValidator.LoadSnapshot(directory);
    var html = File.ReadAllText(Path.Combine(directory.FullName, "index.html"));
    string exported = JsonSerializer.Serialize(snapshot.Report, ReportWriter.Json);
    Check(snapshot is { Validation.Valid: true, Classification: DataClassification.Restricted } &&
        html.Contains("seenIn.WebHosting", StringComparison.Ordinal) &&
        !html.Contains(excluded.ToString("N"), StringComparison.Ordinal) &&
        !exported.Contains(excluded.ToString("N"), StringComparison.Ordinal),
        "The scalar report round-trips scoped identity grouping without any excluded store information.");
}
finally { directory.Delete(recursive: true); }
Console.WriteLine($"Certificate store association report: {checks} checks passed.");
