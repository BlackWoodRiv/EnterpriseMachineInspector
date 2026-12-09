using System.Text.Json;
using EMI.Application.Analysis;
using EMI.Domain;
using EMI.Reporting;

int checks = 0;
void Check(bool pass, string message)
{
    if (!pass) throw new InvalidOperationException(message);
    checks++;
}

var now = DateTimeOffset.UnixEpoch.AddDays(10);
const BackupInventoryCoverage complete = BackupInventoryCoverage.Complete;
const BackupInventoryCoverage partial = BackupInventoryCoverage.Partial;
const BackupInventoryCoverage denied = BackupInventoryCoverage.AccessDenied;
var a = new ApprovedBackupProduct(Guid.Parse("6024c543-314b-4c86-a209-8199dccaa6ff"), "Fixture backup A");
var b = new ApprovedBackupProduct(Guid.Parse("9bfc2bd0-f72b-4190-85c6-53d931a8e228"), "Fixture backup B");
var registration = new BackupRegistrationObservation(a.Key, true);
var service = new BackupServiceObservation(a.Key, Guid.Parse("73c1f597-3053-4f37-82be-44d0706e1d23"), BackupServiceState.Running);
Collection Project(BackupInventorySource<BackupRegistrationObservation> reg, BackupInventorySource<BackupServiceObservation> svc) =>
    ApprovedBackupInventoryReport.Project([b, a], reg, svc, now);
Observation Read(Collection collection, string field, string entity = "backup.inventory") =>
    collection.Observations.Single(row => row.Entity == entity && row.Field == field);

var known = Project(new(complete, [registration, new(b.Key, false)]), new(complete, [service, service]));
Check(known.Status == RunStatus.Success && Read(known, "approvedProductLabel", "backup.inventory.01").Value is "Fixture backup A" &&
    Read(known, "approvedProductLabel", "backup.inventory.02").Value is "Fixture backup B",
    "Approved product labels are explicit and deterministic independent of input order.");
Check(Read(known, "registrationEvidence", "backup.inventory.01").Value is "Registered" &&
    Read(known, "observedRunningServiceCount", "backup.inventory.01").Value is 1 &&
    Read(known, "registrationEvidence", "backup.inventory.02").Value is "ExplicitlyNotRegistered" &&
    Read(known, "observedServiceCount", "backup.inventory.02").Value is 0,
    "Registration and service evidence remain independent; duplicate service rows are not counted twice.");
var inaccessible = Project(new(denied, []), new(complete, [service]));
Check(inaccessible.Status == RunStatus.Partial && Read(inaccessible, "registrationCoverage").Value is "AccessDenied" &&
    Read(inaccessible, "registrationEvidence", "backup.inventory.01").Value is null &&
    Read(inaccessible, "observedRunningServiceCount", "backup.inventory.01").Value is 1,
    "Denied registration remains unknown while the independently observed service survives.");
var partialEmpty = Project(new(complete, [registration]), new(partial, []));
Check(Read(partialEmpty, "observedServiceCount", "backup.inventory.01").Value is null &&
    Read(partialEmpty, "registrationEvidence", "backup.inventory.02").Value is "Unknown",
    "An empty partial service sample is not zero, and a missing registration is not explicit absence.");
var conflicted = Project(new(complete, [registration, registration with { Registered = false }]),
    new(complete, [service, service with { State = BackupServiceState.Stopped }]));
Check(conflicted.Status == RunStatus.Partial &&
    Read(conflicted, "registrationEvidence", "backup.inventory.01").Value is "Conflicting" &&
    Read(conflicted, "observedConflictingServiceCount", "backup.inventory.01").Value is 1,
    "Contradictory claims on either source stay explicit and cannot become a running result.");
var foreign = Project(new(complete, [registration with { ProductId = Guid.NewGuid() }]), new(complete, [service]));
Check(Read(foreign, "registrationCoverage").Value is "Invalid" &&
    Read(foreign, "observedRunningServiceCount", "backup.inventory.01").Value is 1,
    "Out-of-scope registrations invalidate only that source and cannot create extra inventory.");

var path = Directory.CreateTempSubdirectory("emi-approved-backup-inventory-");
try
{
    var report = new ScanReport("0.1.0", "0.1.0", Guid.NewGuid(), "fixture", "custom", now, now,
        known.Status, [new(Guid.NewGuid(), new("30", "Backup"), now, now, 0, known)]);
    ReportWriter.Write(report, path);
    var snapshot = ReportValidator.LoadSnapshot(path);
    var recovered = snapshot.Report?.Runs.SingleOrDefault()?.Result.Observations;
    Check(snapshot is { Validation.Valid: true, Classification: DataClassification.Restricted } &&
        recovered?.Single(row => row.Entity == "backup.inventory.01" && row.Field == "observedRunningServiceCount").Value is
            JsonElement { ValueKind: JsonValueKind.Number } number && number.GetInt32() == 1,
        "Validated standard JSON preserves numeric inventory and its restricted label.");
    string html = File.ReadAllText(Path.Combine(path.FullName, "index.html"));
    Check(html.Contains("Fixture backup A", StringComparison.Ordinal) &&
        html.Contains("not a successful backup or restore test", StringComparison.OrdinalIgnoreCase),
        "The standard HTML output exposes the approved label without inferring a successful backup.");
    Check(path.EnumerateFiles().All(file =>
    {
        string text = File.ReadAllText(file.FullName);
        return new[] { a.Key, b.Key, service.ServiceId }.All(key => !text.Contains(key.ToString(), StringComparison.Ordinal));
    }), "Opaque product and service identities are not exported.");
}
finally { path.Delete(recursive: true); }
Console.WriteLine($"Approved backup inventory report fixture: {checks} checks passed.");
