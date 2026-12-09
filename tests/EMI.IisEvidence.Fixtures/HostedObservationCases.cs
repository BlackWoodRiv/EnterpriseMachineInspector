using System.Globalization;
using EMI.Application.Analysis;

internal static class HostedObservationCases
{
    // Test-only boundary. Native setup and sample reading are confined to the hosted script.
    // The test executable accepts only bounded scalar observations; no arbitrary files or paths.
    internal static void Run(string[] args)
    {
        if (args is not ["--hosted-observation", _, _, _, _, _, _, _, _])
            throw new InvalidOperationException("Expected a bounded hosted observation.");

        var installed = Flag(args[1]);
        var https = Flag(args[2]);
        var sni = Flag(args[3]);
        var host = Flag(args[4]);
        var poolLinked = Flag(args[5]);
        var directoryCount = Count(args[6], 2);
        var supportedLog = Flag(args[7]);
        var records = Count(args[8], 1);

        var configuration = IisConfigurationEvidence.Classify(new(
            installed ? IisInstallationEvidence.Installed : IisInstallationEvidence.NotInstalled,
            IisConfigurationSource.Local, IisConfigurationRead.Readable, IisConfigurationSource.Local));
        Require(configuration == IisConfigurationOutcome.EffectiveLocal, "isolated local IIS configuration");
        var binding = IisConfigurationEvidence.ClassifySni(
            https ? IisBindingProtocol.Https : IisBindingProtocol.Unknown, sni, host);
        Require(binding == IisSniOutcome.Configured, "declared SNI");

        // Stable synthetic identities deliberately do not encode native identifiers or paths.
        var site = Key(1);
        var app = Key(2);
        var pool = Key(3);
        var topology = IisVirtualDirectoryCoverage.Summarize(
            Enumerable.Range(4, directoryCount).Select(n => new IisVirtualDirectoryClaim(Key(n), app)).ToArray(),
            [new(app, site, poolLinked ? pool : null)], [site], [pool]);
        Require(topology == new IisVirtualDirectoryCounts(2, 0, 0, 0, false), "two linked virtual directories");

        var frame = Key(6);
        var sample = new LogReadEvidence(LogAccessAttempt.Readable,
            supportedLog ? LogFormatEvidence.Supported : LogFormatEvidence.Unsupported,
            LogWindowEvidence.Complete, records);
        var coverage = ExpectedLogWindowCoverage.Summarize([frame], [new(frame, sample)]);
        Require(coverage == new ExpectedLogWindowCounts(1, 0, 1, 0, 0, 0, 0, 0, 0, 0), "one readable synthetic log window");
        Console.WriteLine("EMI_HOSTED_IIS_ANALYSIS_PASSED: local configuration, declared SNI, two linked directories and one synthetic log window.");
    }

    private static Guid Key(int value) => new(value, 0, 0, new byte[8]);

    private static bool Flag(string value) => value switch
    {
        "0" => false,
        "1" => true,
        _ => throw new InvalidOperationException("Expected a binary observation.")
    };

    private static int Count(string value, int limit)
    {
        if (value.Length != 1 || !int.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out var number)
            || number > limit)
            throw new InvalidOperationException("Expected a bounded count.");
        return number;
    }

    private static void Require(bool verified, string observation)
    {
        if (!verified) throw new InvalidOperationException($"Unexpected aggregate for {observation}.");
    }
}
