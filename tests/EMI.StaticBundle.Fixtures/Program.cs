using System.Buffers.Binary;
using System.Reflection.Metadata;
using System.Reflection.PortableExecutable;
using EMI.Application.Analysis;
using EMI.Domain;
using EMI.Reporting;

int checks = 0;
void Check(bool ok, string description)
{
    if (!ok) throw new InvalidOperationException(description);
    checks++;
}

var signature = Convert.FromHexString("8B1202B96A612038727B930214D7A03213F5B9E6EFAE3318EE3B2DCE24B36AAE");
byte[] TestImage()
{
    var data = new byte[640];
    new byte[] { 0x7f, 0x45, 0x4c, 0x46, 2, 1, 1 }.CopyTo(data, 0);
    signature.CopyTo(data, 128);
    BinaryPrimitives.WriteInt64LittleEndian(data.AsSpan(120), 512);
    BinaryPrimitives.WriteUInt32LittleEndian(data.AsSpan(512), 6);
    BinaryPrimitives.WriteInt32LittleEndian(data.AsSpan(520), 1);
    data[524] = 12;
    "fixture01234"u8.CopyTo(data.AsSpan(525));
    return data;
}

var basis = TestImage();
Check(StaticBundleMarkerEvidence.Inspect(basis) is { State: StaticBundleState.BundleHeaderIndicated, HeaderMajor: 6 },
    "A bounded supported header yields only an indication.");
Check(StaticBundleMarkerEvidence.Inspect([]).State == StaticBundleState.NoInput &&
    StaticBundleMarkerEvidence.Inspect(signature).State == StaticBundleState.UnsupportedImage,
    "No input and a marker outside a recognized host image are distinct.");
var noMarker = TestImage();
Array.Clear(noMarker, 128, signature.Length);
var unbundled = TestImage();
Array.Clear(unbundled, 120, sizeof(long));
Check(StaticBundleMarkerEvidence.Inspect(noMarker).State == StaticBundleState.MarkerNotObserved &&
    StaticBundleMarkerEvidence.Inspect(unbundled).State == StaticBundleState.UnbundledAppHostMarker,
    "An unobserved marker is not a confirmed unbundled apphost marker.");
var duplicated = TestImage();
signature.CopyTo(duplicated, 360);
Check(StaticBundleMarkerEvidence.Inspect(duplicated).State == StaticBundleState.AmbiguousMarker,
    "Duplicate marker bytes do not select a header.");
var invalid = TestImage();
BinaryPrimitives.WriteInt64LittleEndian(invalid.AsSpan(120), long.MaxValue);
Check(StaticBundleMarkerEvidence.Inspect(invalid).State == StaticBundleState.InvalidHeader &&
    StaticBundleMarkerEvidence.Inspect(basis.AsSpan(0, 545)).State == StaticBundleState.InvalidHeader,
    "Out-of-bounds and shortened headers cannot become positive evidence.");
var unknown = TestImage();
BinaryPrimitives.WriteUInt32LittleEndian(unknown.AsSpan(512), 100);
Check(StaticBundleMarkerEvidence.Inspect(unknown) is { State: StaticBundleState.UnsupportedHeader, HeaderMajor: null },
    "Future header types are not guessed.");
var count = TestImage();
BinaryPrimitives.WriteInt32LittleEndian(count.AsSpan(520), 100_000);
Check(StaticBundleMarkerEvidence.Inspect(count).State == StaticBundleState.InvalidHeader,
    "An impossible entry count is not trusted.");
var now = new DateTimeOffset(2026, 12, 9, 12, 0, 0, TimeSpan.Zero);
var projected = StaticBundleMarkerEvidence.Project(basis, now);
var report = new ScanReport("0.1.0", "0.1.0", Guid.NewGuid(), "fixture", "custom", now, now,
    RunStatus.Partial, [new(Guid.NewGuid(), new("12", "Application discovery"), now, now, 0, projected)]);
var dir = Directory.CreateTempSubdirectory("emi-singlefile-report-");
try
{
    ReportWriter.Write(report, dir);
    var snapshot = ReportValidator.LoadSnapshot(dir);
    string html = File.ReadAllText(Path.Combine(dir.FullName, "index.html"));
    Check(snapshot is { Validation.Valid: true, Classification: DataClassification.Restricted } &&
        html.Contains("BundleHeaderIndicated", StringComparison.Ordinal) &&
        html.Contains("obfuscation are not verified", StringComparison.Ordinal) &&
        !html.Contains("fixture01234", StringComparison.Ordinal),
        "Reports show bounded evidence, not the bundle identifier or obfuscation guesses.");
}
finally { dir.Delete(recursive: true); }

if (args.Length != 0)
{
    if (args.Length is not (2 or 4))
        throw new ArgumentException("Supply owned single-file and normal apphosts, optionally followed by original and symbol-renamed assemblies.");
    var single = ReadOwnedFixture(args[0]);
    var normal = ReadOwnedFixture(args[1]);
    Check(StaticBundleMarkerEvidence.Inspect(single) is { State: StaticBundleState.BundleHeaderIndicated, HeaderMajor: 6 },
        "The actual SDK single-file output contains a supported header.");
    Check(StaticBundleMarkerEvidence.Inspect(normal).State == StaticBundleState.UnbundledAppHostMarker,
        "An actual normal SDK apphost output has an unbundled marker.");
    if (args.Length == 4)
    {
        var originalAssembly = ReadOwnedFixture(args[2]);
        var renamedAssembly = ReadOwnedFixture(args[3]);
        var originalNames = ReadMethodNames(originalAssembly);
        var renamedNames = ReadMethodNames(renamedAssembly);
        Check(originalNames.Contains("ExplainPrivateFixtureValue") && !originalNames.Contains("a") &&
            !renamedNames.Contains("ExplainPrivateFixtureValue") && renamedNames.Contains("a"),
            "The controlled fixture really differs in its private managed metadata symbol.");
        var metadata = new StaticApplicationMetadata("owned-fixture", "1.0", DeclaredApplicationRuntime.DotNet, "10.0");
        var firstReport = StaticApplicationMetadataReport.Project(metadata, originalAssembly, [], now);
        var renamedReport = StaticApplicationMetadataReport.Project(metadata, renamedAssembly, [], now);
        Check(firstReport.Observations.SequenceEqual(renamedReport.Observations) &&
            firstReport.Observations.Any(o => o is { Field: "assemblyVersion", Value: string }),
            "The same platform and version evidence survives a private symbol rename without guessing obfuscation status.");
        var publishedOnly = ApplicationDeploymentEvidence.Project(
            [new(StaticDeploymentMarker.DotNetProject, false), new(StaticDeploymentMarker.DotNetRuntimeConfiguration, true)], now);
        var unobservedSource = ApplicationDeploymentEvidence.Project(
            [new(StaticDeploymentMarker.DotNetRuntimeConfiguration, true)], now);
        Check(publishedOnly.Observations.Any(o => o is
                { Entity: "application.deployment.DotNet", Field: "deploymentLayout", Value: "PublishedOnly" }) &&
            unobservedSource.Observations.Any(o => o is
                { Entity: "application.deployment.DotNet", Field: "deploymentLayout", Value: "PublicationWithUnknownSource" }),
            "The examined publish output is publish-only within its checked scope, not when source coverage is unavailable.");
        var unavailable = StaticApplicationMetadataReport.Project(new(null, null, null, null), ReadOnlyMemory<byte>.Empty, [], now);
        Check(unavailable.Observations.Any(o => o is { Field: "imageHeaderMachine", Value: null, ValueStatus: "NotCollected" }) &&
            unavailable.Observations.Any(o => o is { Field: "approvedApplicationIdentity", Value: null }),
            "Unavailable binaries and identity declarations never acquire positive metadata.");
    }
}
Console.WriteLine($"Static bundle evidence: {checks} checks passed.");

static byte[] ReadOwnedFixture(string path)
{
    using var file = File.OpenRead(path);
    if (file.Length is <= 0 or > StaticBundleMarkerEvidence.MaximumImageBytes)
        throw new InvalidOperationException("Fixture is outside the bounded size.");
    var bytes = new byte[(int)file.Length];
    file.ReadExactly(bytes);
    return bytes;
}

static HashSet<string> ReadMethodNames(byte[] image)
{
    using var stream = new MemoryStream(image, writable: false);
    using var reader = new PEReader(stream);
    var metadata = reader.GetMetadataReader(MetadataReaderOptions.None);
    return metadata.MethodDefinitions.Select(handle =>
        metadata.GetString(metadata.GetMethodDefinition(handle).Name)).ToHashSet(StringComparer.Ordinal);
}
