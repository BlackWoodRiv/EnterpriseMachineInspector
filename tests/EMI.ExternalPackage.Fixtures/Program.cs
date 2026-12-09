using System.Text;
using System.Text.Json;
using EMI.Application.Analysis;
using EMI.Domain;
using EMI.Reporting;
using Format = EMI.Application.Analysis.ExternalPackageFormat;

int checks = 0;
void Check(bool ok, string description)
{
    if (!ok) throw new InvalidOperationException(description);
    checks++;
}
var now = new DateTimeOffset(2026, 12, 9, 15, 0, 0, TimeSpan.Zero);
Collection Read(Format format, string? body) =>
    ExternalPackageDeclarations.Project(format, body is null ? (ReadOnlyMemory<byte>?)null : Encoding.UTF8.GetBytes(body), now);
Observation Field(Collection result, string name) => result.Observations.Single(item => item.Field == name);
bool Contains(Collection result, string name, string role, string? version) =>
    result.Observations.Where(row => Equals(row.Value, name) && row.Field == "packageName")
    .Any(row => result.Observations.Any(item => item.Entity == row.Entity && item.Field == "declaredRole" && Equals(item.Value, role)) &&
        result.Observations.Any(item => item.Entity == row.Entity && item.Field == "declaredVersionConstraint" && Equals(item.Value, version)));

const string canary = "EMI_SYNTH_DEPENDENCY_CREDENTIAL";
var npm = Read(Format.NpmManifest, """
    {"dependencies":{"@fixture/runtime":"^1.2.0","external":"https://EMI_SYNTH_DEPENDENCY_CREDENTIAL@example.invalid"},
     "devDependencies":{"fixture-dev":"~2.0.1"},"optionalDependencies":{"fixture-optional":"3.1.0"},
     "peerDependencies":{"fixture-peer":">=1.0 <2.0","fixture-bad":"1 EMI_SYNTH_DEPENDENCY_CREDENTIAL"},
     "scripts":{"install":"EMI_SYNTH_DEPENDENCY_CREDENTIAL"}}
    """);
Check(npm.Status == RunStatus.Partial && Contains(npm, "@fixture/runtime", "Runtime", "^1.2.0") &&
    Contains(npm, "fixture-dev", "Development", "~2.0.1") &&
    Contains(npm, "fixture-optional", "Optional", "3.1.0") &&
    Contains(npm, "fixture-peer", "Peer", ">=1.0 <2.0") &&
    Contains(npm, "fixture-bad", "Peer", null) &&
    Contains(npm, "external", "Runtime", null), "npm preserves direct scopes and declines URL-backed resolution.");

var composer = Read(Format.ComposerManifest, """
    {"require":{"fixture/runtime":"^1.0","php":">=8.2"},"require-dev":{"fixture/dev":"2.1"}}
    """);
Check(composer.Status == RunStatus.Partial && Contains(composer, "fixture/runtime", "Runtime", "^1.0") &&
    Contains(composer, "fixture/dev", "Development", "2.1") &&
    !composer.Observations.Any(o => Equals(o.Value, "php")),
    "Composer package constraints are separated from an unsupported platform constraint.");

var python = Read(Format.PythonRequirements,
    "# fixture\npackage_one==1.2.3\n-r nested-EMI_SYNTH_DEPENDENCY_CREDENTIAL.txt\nunversioned\n");
Check(python.Status == RunStatus.Partial && Contains(python, "package_one", "Runtime", "1.2.3") &&
    Field(python, "unresolvedDeclarationCount").Value is 2,
    "Python pins are read without resolving nested input or mistaking incomplete lines for installed data.");
const string pomHeader = """<project xmlns="http://maven.apache.org/POM/4.0.0"><dependencies>""";
const string pomFooter = "</dependencies></project>";
var pom = Read(Format.MavenPom, pomHeader + """
    <dependency><groupId>org.fixture</groupId><artifactId>runtime</artifactId><version>1.0</version></dependency>
    <dependency><groupId>org.fixture</groupId><artifactId>testing</artifactId><version>${EMI_SYNTH_DEPENDENCY_CREDENTIAL}</version><scope>test</scope></dependency>
    """ + pomFooter);
Check(pom.Status == RunStatus.Partial && Contains(pom, "org.fixture:runtime", "Runtime", "1.0") &&
    Contains(pom, "org.fixture:testing", "Development", null), "POM roles are typed and property placeholders are not expanded.");
Check(Field(Read(Format.NpmManifest, null), "sourceCoverage").Value is "Unavailable" &&
    Field(Read(Format.NpmManifest, "{}"), "sourceCoverage").Value is "Observed",
    "Unavailable inputs stay distinct from observed empty manifest scopes.");
Check(Field(Read(Format.NpmManifest, """{"dependencies":{"name":"1","name":"2"}}"""), "sourceCoverage").Value is "Ambiguous" &&
    Field(Read(Format.MavenPom, """<!DOCTYPE project SYSTEM "file:///EMI_SYNTH_DEPENDENCY_CREDENTIAL"><project/>"""),
        "sourceCoverage").Value is "Malformed", "Duplicate inputs and external entities fail closed.");
Check(Field(Read(Format.PythonRequirements, string.Concat(Enumerable.Repeat("x".PadRight(260, 'x'), 260))),
    "sourceCoverage").Value is "LimitExceeded", "Source byte bounds are independent of syntax.");

var report = new ScanReport("0.1.0", "0.1.0", Guid.NewGuid(), "fixture", "custom", now, now,
    RunStatus.Partial, [new(Guid.NewGuid(), new("15", "Dependencies and packages"), now, now, 0, npm)]);
var folder = Directory.CreateTempSubdirectory("emi-external-dependencies-");
try
{
    ReportWriter.Write(report, folder);
    var snapshot = ReportValidator.LoadSnapshot(folder);
    string html = File.ReadAllText(Path.Combine(folder.FullName, "index.html"));
    string exported = JsonSerializer.Serialize(snapshot.Report, ReportWriter.Json);
    Check(snapshot is { Validation.Valid: true, Classification: DataClassification.Restricted } &&
        html.Contains("declaredVersionConstraint", StringComparison.Ordinal) &&
        !html.Contains(canary, StringComparison.Ordinal) && !exported.Contains(canary, StringComparison.Ordinal) &&
        !JsonSerializer.Serialize(pom, ReportWriter.Json).Contains(canary, StringComparison.Ordinal),
        "Reports retain declared package evidence, not scripts, credentials, or raw source references.");
}
finally { folder.Delete(recursive: true); }
Console.WriteLine($"External package declarations: {checks} checks passed.");
