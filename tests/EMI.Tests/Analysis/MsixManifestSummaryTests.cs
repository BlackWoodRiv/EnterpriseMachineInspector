using System.Text;
using System.Text.Json;
using EMI.Application.Analysis;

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
    }
}
