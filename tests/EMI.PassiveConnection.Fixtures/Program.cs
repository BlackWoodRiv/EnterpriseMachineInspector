using System.Text.Json;
using EMI.Application.Analysis;
using EMI.Domain;
using EMI.Reporting;
using Evidence = EMI.Application.Analysis.ConnectionMetadataCoverage;
using Syntax = EMI.Application.Analysis.PassiveConnectionSyntax;

int checks = 0;
void Check(bool ok, string description)
{
    if (!ok) throw new InvalidOperationException(description);
    checks++;
}
var now = new DateTimeOffset(2026, 12, 9, 15, 0, 0, TimeSpan.Zero);
const string secret = "EMI_SYNTH_CREDENTIAL";
const string embedded = "EMI_SYNTH_LOCAL_PATH";
const string server = "emi-synth-host.invalid";
Collection Make(string? provider, string? value, Syntax syntax = Syntax.KeywordPairs,
    Evidence coverage = Evidence.Observed, bool approved = true) =>
    PassiveConnectionShapeReport.Project(approved, provider, coverage, syntax, value, now);
Observation Field(Collection result, string name) => result.Observations.Single(item => item.Field == name);

(string Provider, string Text, string Expected)[] rows =
[
    ("Microsoft.Data.SqlClient", $"Server={server};Initial Catalog=private-catalog;Encrypt=True;Password=\"{secret};test\"", "present.ServerReference"),
    ("Npgsql", $"Host={server};Port=5432;SSL Mode=Require;Password={secret}", "present.EncryptionOption"),
    ("Microsoft.Data.Sqlite", $"Data Source={embedded};Password={secret}", "present.EmbeddedSource"),
    ("MySqlConnector", $"Server={server};Database=hidden-db;Password={secret}", "present.DatabaseReference"),
    ("Oracle.ManagedDataAccess.Client", $"Data Source={server};Password={secret}", "present.ServerReference"),
    ("MongoDB.Driver", $"Host={server};Port=27017;Tls=true;Password={secret}", "present.PortOption"),
    ("StackExchange.Redis", $"Host={server};Ssl=true;Password={secret}", "present.EncryptionOption"),
    ("FirebirdSql.Data.FirebirdClient", $"DataSource={server};Database=hidden-file;Password={secret}", "present.DatabaseReference"),
    ("System.Data.Odbc", $"Driver={{Fixture Driver}};Pwd={secret}", "present.DriverReference"),
    ("System.Data.OleDb", $"Provider=Fixture.Provider;Password={secret}", "present.DriverReference")
];
foreach (var entry in rows)
{
    var report = Make(entry.Provider, entry.Text);
    Check(report.Status == RunStatus.Success && Field(report, entry.Expected).Value is true &&
        report.Observations.All(o => o.Classification == DataClassification.Restricted),
        "The approved provider reports only recognized field types.");
}

var mongo = Make("MongoDB.Driver", $"mongodb://fixture:{secret}@{server}:27017/secret-db?tls=true&token={secret}",
    Syntax.UriReference);
var redis = Make("StackExchange.Redis", $"rediss://:{secret}@{server}:6380/1", Syntax.UriReference);
Check(mongo.Status == RunStatus.Success && Field(mongo, "present.EncryptionOption").Value is true &&
    Field(mongo, "present.PortOption").Value is true && Field(redis, "present.EncryptionOption").Value is true,
    "Approved URI forms infer field presence without opening a connection or reading credential values.");
Check(Field(Make("Npgsql", "not a connection"), "sourceCoverage").Value is "Malformed" &&
    Field(Make("Npgsql", $"https://{server}/", Syntax.UriReference), "sourceCoverage").Value is "Malformed" &&
    Field(Make("Npgsql", $"Password={secret}"), "sourceCoverage").Value is "Incomplete",
    "Malformed, mismatched and incomplete declarations remain distinct.");
Check(Field(Make("Unsupported.Provider", $"Host={server}"), "sourceCoverage").Value is "Unsupported" &&
    Field(Make("Npgsql", null, coverage: Evidence.AccessDenied), "sourceCoverage").Value is "AccessDenied" &&
    Field(Make("Npgsql", null, coverage: Evidence.NotCollected), "sourceCoverage").Value is "NotCollected" &&
    Make("Npgsql", rows[1].Text, approved: false).Observations.Count == 0,
    "Denied or unapproved data never become observed absence or a parsed report.");

var nowReport = new ScanReport("0.1.0", "0.1.0", Guid.NewGuid(), "fixture", "custom", now, now, RunStatus.Success,
    [new(Guid.NewGuid(), new("14", "Databases"), now, now, 0, mongo)]);
var dir = Directory.CreateTempSubdirectory("emi-passive-db-report-");
try
{
    ReportWriter.Write(nowReport, dir);
    var snapshot = ReportValidator.LoadSnapshot(dir);
    var html = File.ReadAllText(Path.Combine(dir.FullName, "index.html"));
    string exported = JsonSerializer.Serialize(snapshot.Report, ReportWriter.Json);
    Check(snapshot is { Validation.Valid: true, Classification: DataClassification.Restricted } &&
        html.Contains("present.EncryptionOption", StringComparison.Ordinal) &&
        new[] { secret, server, "secret-db", embedded }.All(marker =>
            !html.Contains(marker, StringComparison.Ordinal) && !exported.Contains(marker, StringComparison.Ordinal)) &&
        rows.All(entry => !JsonSerializer.Serialize(Make(entry.Provider, entry.Text)).Contains(secret, StringComparison.Ordinal)),
        "Validated standard reports retain only metadata presence, not any raw values or credentials.");
}
finally { dir.Delete(recursive: true); }

var approvalScope = Guid.NewGuid();
var appKey = Guid.NewGuid();
var providerKey = Guid.NewGuid();
var evidenceKey = Guid.NewGuid();
var before = now.AddMinutes(-15);
var databaseReference = new DependencyReference(approvalScope, appKey, providerKey, DependencyEvidenceFamily.Database,
    evidenceKey, before, now);
var target = new ScopedDatabaseEvidenceCandidate(new(approvalScope, providerKey, Guid.NewGuid(),
    DependencyEvidenceFamily.Database, Guid.NewGuid(), now), DatabaseProviderFamily.PostgreSqlProtocol, Evidence.Observed);
var otherProvider = target with
{
    Provider = DatabaseProviderFamily.MongoDbProtocol,
    Reference = target.Reference with { Target = Guid.NewGuid(), Evidence = Guid.NewGuid() }
};
var foreign = target with
{
    Reference = target.Reference with { Scope = Guid.NewGuid(), Target = Guid.NewGuid(), Evidence = Guid.NewGuid() }
};
var deniedTarget = target with
{
    Coverage = Evidence.AccessDenied,
    Reference = target.Reference with { Target = Guid.NewGuid(), Evidence = Guid.NewGuid() }
};
Collection Relate(Evidence coverage, string?[] markers, params ScopedDatabaseEvidenceCandidate[] targets) =>
    DatabaseRelationshipEvidenceReport.Project(approvalScope, databaseReference, "Npgsql", coverage, markers, targets, now);
var verified = Relate(Evidence.Observed, ["Host", "Password", "Database"], target, otherProvider, foreign, deniedTarget);
Check(verified.Status == RunStatus.Success &&
    Field(verified, "databaseCoverage").Value is "Observed" &&
    Field(verified, "relationKind").Value is "UsesConfigured" &&
    Field(verified, "relationState").Value is "Correlated" &&
    Equals(Field(verified, "targetReference").Value, target.Reference.Target.ToString("N")),
    "Only exact scoped provider evidence can confirm a configured relationship; no active connection is inferred.");
var missingTarget = Relate(Evidence.Observed, ["Host"], otherProvider, foreign, deniedTarget,
    target with { Reference = target.Reference with { ObservedAt = before.AddTicks(-1) } });
Check(missingTarget.Status == RunStatus.Partial &&
    Field(missingTarget, "relationState").Value is "Unresolved" &&
    Field(missingTarget, "targetReference").Value is null,
    "Conflicting provider, denied, foreign and stale candidate data do not establish a target.");
var ambiguity = Relate(Evidence.Observed, ["Host"], target,
    target with { Reference = target.Reference with { Target = Guid.NewGuid(), Evidence = Guid.NewGuid() } });
Check(ambiguity.Status == RunStatus.Partial && Field(ambiguity, "relationState").Value is "Ambiguous" &&
    Field(ambiguity, "targetReference").Value is null, "Competing same-scope targets stay ambiguous.");
var deniedSource = Relate(Evidence.AccessDenied, [], target);
var noServer = Relate(Evidence.Observed, ["Password"], target);
Check(Field(deniedSource, "databaseCoverage").Value is "AccessDenied" &&
    Field(noServer, "databaseCoverage").Value is "Incomplete" &&
    deniedSource.Observations.Count == 1 && noServer.Observations.Count == 1 &&
    DatabaseRelationshipEvidenceReport.Project(Guid.Empty, databaseReference, "Npgsql", Evidence.Observed,
        ["Host"], [target], now).Observations.Count == 0,
    "Denied or unapproved source evidence cannot produce relationships, even with a matching target.");

var relationReport = nowReport with { Runs = [nowReport.Runs[0] with { Result = verified }] };
var relationDir = Directory.CreateTempSubdirectory("emi-passive-db-relationship-");
try
{
    ReportWriter.Write(relationReport, relationDir);
    var snapshot = ReportValidator.LoadSnapshot(relationDir);
    var html = File.ReadAllText(Path.Combine(relationDir.FullName, "index.html"));
    string exported = JsonSerializer.Serialize(snapshot.Report, ReportWriter.Json);
    Check(snapshot is { Validation.Valid: true, Classification: DataClassification.Restricted } &&
        html.Contains("UsesConfigured", StringComparison.Ordinal) &&
        new[] { otherProvider.Reference.Target, foreign.Reference.Target, deniedTarget.Reference.Target, approvalScope }
            .All(id => !html.Contains(id.ToString("N"), StringComparison.Ordinal) &&
                !exported.Contains(id.ToString("N"), StringComparison.Ordinal)) &&
        !html.Contains("Password", StringComparison.Ordinal) && !exported.Contains("Password", StringComparison.Ordinal),
        "Restricted validated exports preserve only admitted metadata and never expose unrelated candidate IDs or sensitive markers.");
}
finally { relationDir.Delete(recursive: true); }
Console.WriteLine($"Passive connection shape report: {checks} checks passed.");
