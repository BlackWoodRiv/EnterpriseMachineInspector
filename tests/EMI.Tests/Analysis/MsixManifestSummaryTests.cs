using System.Text;
using System.Text.Json;
using EMI.Application.Analysis;
using EMI.Domain;

internal static class MsixManifestSummaryTests
{
    internal static void Run(Action<bool, string> check)
    {
        const string prefix = "<Package xmlns=\"http://schemas.microsoft.com/appx/manifest/foundation/windows10\">";
        static MsixManifestEvidence Inspect(string raw) => MsixManifestSummary.Inspect(Encoding.UTF8.GetBytes(raw));
        var observed = Inspect(prefix +
            "<Identity Name='private-fixture' Publisher='private-publisher' Version='2.3.4.5' ProcessorArchitecture='x64'/>" +
            "<Applications><Application Id='private-app' Executable='private.exe'/></Applications>" +
            "<Dependencies><PackageDependency Name='private-dependency'/><TargetDeviceFamily Name='private-family'/></Dependencies></Package>");
        check(observed is { Status: MsixManifestStatus.Observed, ApplicationDeclarations: 1,
                PackageDependencyDeclarations: 1, DeclaredArchitecture: "x64" } &&
            observed.DeclaredVersion == new Version(2, 3, 4, 5) &&
            !JsonSerializer.Serialize(observed).Contains("private", StringComparison.Ordinal),
            "MSIX manifest declarations are static, scoped, and do not expose identity, publisher, paths or dependency names");

        var partial = Inspect(prefix + "<Identity Version='2.3.65536.0' ProcessorArchitecture='unknown'/></Package>");
        check(partial is { Status: MsixManifestStatus.Partial, DeclaredVersion: null, DeclaredArchitecture: null } &&
            Inspect(prefix + "<Identity Version='1.0.0.0'/><Identity Version='2.0.0.0'/></Package>").Status ==
                MsixManifestStatus.Ambiguous,
            "Malformed quad versions and contradictory identity sections are not guessed");
        check(Inspect("<!DOCTYPE Package>" + prefix + "</Package>").Status == MsixManifestStatus.InvalidXml &&
            Inspect("<Package xmlns='urn:fixture:unsupported'/>").Status == MsixManifestStatus.UnsupportedSchema &&
            MsixManifestSummary.Inspect(new byte[MsixManifestSummary.MaximumBytes + 1]).Status == MsixManifestStatus.LimitExceeded,
            "DTD processing is disabled and unsupported or oversized inputs fail closed");
        check(Inspect(prefix + "<Identity Version='1.0.0.0'/><Applications>" +
                string.Concat(Enumerable.Repeat("<Application/>", MsixManifestSummary.MaximumDeclarations + 1)) +
                "</Applications></Package>").Status == MsixManifestStatus.LimitExceeded &&
            MsixManifestSummary.Inspect(ReadOnlyMemory<byte>.Empty).Status == MsixManifestStatus.Absent,
            "Declaration counts are bounded and absent bytes remain distinct");
        CheckReport(prefix, check);
    }

    private static void CheckReport(string prefix, Action<bool, string> check)
    {
        var time = new DateTimeOffset(2026, 12, 9, 0, 0, 0, TimeSpan.Zero);
        Collection Read(string raw) => MsixManifestSummary.CreateReport(MsixManifestReadStatus.Read,
            Encoding.UTF8.GetBytes(raw), time);
        static Observation Find(Collection report, string field) => report.Observations.Single(row => row.Field == field);
        var report = Read(prefix + "<Identity Name='private-fixture' Publisher='private-publisher' " +
            "Version='2.3.4.5' ProcessorArchitecture='arm64'/></Package>");
        check(report.Status == RunStatus.Success &&
            Find(report, "declaredArchitecture") is { Value: "arm64", ValueStatus: "Present",
                Entity: "software.msixAppxManifest" } &&
            Find(report, "applicationDeclarations") is { Value: 0, Unit: "count" } &&
            !JsonSerializer.Serialize(report).Contains("private-", StringComparison.Ordinal),
            "MSIX/AppX report tracks scoped declaration metadata without retaining names or publishers");
        var missingArchitecture = Read(prefix + "<Identity Version='malformed'/></Package>");
        var invalidArchitecture = Read(prefix + "<Identity Version='2.3.4.5' ProcessorArchitecture='private-canary'/></Package>");
        check(Find(missingArchitecture, "declaredArchitecture") is { Value: null, ValueStatus: "Missing" } &&
            Find(invalidArchitecture, "declaredArchitecture") is { Value: null, ValueStatus: "Unresolved" } &&
            Find(invalidArchitecture, "declaredVersion") is { Value: "2.3.4.5" } &&
            !JsonSerializer.Serialize(invalidArchitecture).Contains("private-canary", StringComparison.Ordinal),
            "An absent or invalid architecture stays distinct from independent version metadata");
        var denied = MsixManifestSummary.CreateReport(MsixManifestReadStatus.AccessDenied, ReadOnlyMemory<byte>.Empty, time);
        check(denied.Status == RunStatus.AccessDenied &&
            Find(denied, "sourceReadStatus") is { Value: "AccessDenied" } &&
            Find(denied, "declaredArchitecture") is { Value: null, ValueStatus: "NotAccessible" } &&
            Find(denied, "applicationDeclarations") is { Value: null, ValueStatus: "NotAccessible" },
            "Denied manifest reads cannot produce metadata or zero declarations");
        check(Find(Read(""), "manifestStatus") is { Value: "Absent" } &&
            Find(Read(""), "declaredArchitecture") is { Value: null, ValueStatus: "Missing" } &&
            Find(Read("<invalid"), "manifestStatus") is { Value: "InvalidXml" },
            "Read absence and invalid XML remain distinct from a denied source");
        try
        {
            MsixManifestSummary.CreateReport(MsixManifestReadStatus.NotCollected, Encoding.UTF8.GetBytes(prefix), time);
            check(false, "An uncollected source cannot supply manifest bytes");
        }
        catch (ArgumentException)
        {
            check(true, "An uncollected source cannot supply manifest bytes");
        }
    }
}
