using System.Diagnostics;
using System.Text;
using EMI.Domain;
using EMI.Infrastructure.Windows.Collectors;

internal static class ConfigurationScaleTests
{
    internal static void Run(Action<bool, string> check)
    {
        const int cap = ExplicitTextSelectionLimits.MaximumFileBytes;
        var stopwatch = Stopwatch.StartNew();
        long allocated = GC.GetAllocatedBytesForCurrentThread();
        int inspected = 0;
        foreach (var (format, prefix, suffix, status) in new[]
        {
            (InferenceInput.Json, "{\"DetailedErrors\":true,\"padding\":\"", "\"}", "Evaluated"),
            (InferenceInput.Json, "{/*", "*/}", "Evaluated"),
            (InferenceInput.Json, "{\"padding\":\"", "", "Malformed"),
            (InferenceInput.Xml, "<configuration><!--", "--></configuration>", "Evaluated"),
            (InferenceInput.Xml, "<Project><PropertyGroup><AssemblyName>", "</AssemblyName></PropertyGroup></Project>", "Evaluated"),
            (InferenceInput.Text, "Note=", " # Debug=true", "Evaluated")
        })
        {
            foreach (int length in new[] { 1024, 32768, cap - 1, cap, cap + 1 })
            {
                var bytes = Encoding.UTF8.GetBytes(prefix + new string('a', length - prefix.Length - suffix.Length) + suffix);
                var result = ConfigurationInference.CheckExplicitFile(format, bytes);
                check(result.Coverage == (length > cap ? "LimitExceeded" : status),
                    $"Expected bounded {format} handling at {length} bytes. Received {result.Coverage}.");
                inspected++;
            }
        }
        static InferenceResult Ini(string input) =>
            ConfigurationInference.CheckIniExplicitFile(Encoding.UTF8.GetBytes(input));
        var distinct = Ini("[first]\nMode=one\n[second]\nMode=two\n;Mode=ignored");
        check(distinct.Coverage == "Evaluated" &&
            distinct.Findings.Any(f => f.Id == "T08" && f.Outcome == "InferredFromStructure") &&
            distinct.Findings.Any(f => f.Id == "T09" && f.Outcome == "InferredFromStructure"),
            "INI permits the same assignment name in different sections.");
        var duplicate = Ini("[first]\nMode=one\nmode=two");
        check(duplicate.Coverage == "PartialCoverage" &&
            duplicate.Findings.Any(f => f.Id == "T09" && f.Outcome == "AmbiguousDeclaration" &&
                f.Basis.Contains("line 3")), "INI reports repeated assignments without disclosing names or values.");
        var repeated = Ini("[first]\nMode=one\n[FIRST]\nOther=two");
        check(repeated.Coverage == "PartialCoverage" &&
            repeated.Findings.Any(f => f.Id == "T08" && f.Outcome == "AmbiguousDeclaration"),
            "INI repeated sections remain ambiguous.");
        var unsupported = Ini("[first]\nMode=one\nnot an assignment");
        check(unsupported.Coverage == "PartialCoverage" &&
            unsupported.Findings.Any(f => f.Id == "T09" && f.Outcome == "SupplementalEvidence"),
            "INI unsupported dialect syntax is not complete coverage.");
        check(Ini(";[fake]\n#Mode=one").Findings.All(f => f.Id is not ("T08" or "T09")),
            "INI comments do not become active structural declarations.");
        check(ConfigurationInference.CheckIniExplicitFile(new byte[cap + 1]).Coverage == "LimitExceeded",
            "INI preserves the explicit file byte limit.");
        check(Ini(new string('\n', 2048)).Coverage == "LimitExceeded",
            "INI preserves the line limit.");
        check(ExplicitTextSelectionLimits.MaximumProjectFileBytes == 100 * 1024 * 1024,
            "Automatic project file limit is exactly 100 MiB.");
        var largerJson = Encoding.UTF8.GetBytes("{\"padding\":\"" + new string('a', 150 * 1024) + "\",\"DetailedErrors\":true}");
        var projectJson = ConfigurationInference.CheckExplicitFile(InferenceInput.Json, largerJson, projectFile: true);
        check(projectJson.Coverage == "Evaluated" && projectJson.Findings.Any(f => f.Id == "J12"),
            "Automatic project JSON assessment reads beyond the former 100 KiB threshold.");
        check(ConfigurationInference.CheckExplicitFile(InferenceInput.Json, largerJson).Coverage == "LimitExceeded",
            "The separate explicit-file CLI retains its original byte limit.");
        var largerXml = Encoding.UTF8.GetBytes("<configuration><!--" + new string('a', 150 * 1024) + "--><system.web><compilation debug=\"true\"/></system.web></configuration>");
        var projectXml = ConfigurationInference.CheckExplicitFile(InferenceInput.Xml, largerXml, projectFile: true);
        check(projectXml.Coverage == "Evaluated" && projectXml.Findings.Any(f => f.Id == "X01"),
            "Automatic project XML assessment reads beyond the former threshold.");
        var largerIni = Encoding.UTF8.GetBytes(";" + new string('a', 150 * 1024) + "\n[Section]\nMode=one");
        var projectIni = ConfigurationInference.CheckIniExplicitFile(largerIni, projectFile: true);
        check(projectIni.Coverage == "Evaluated" && projectIni.Findings.Any(f => f.Id == "T09"),
            "Automatic project INI analysis accepts files beyond the former threshold.");
        static InferenceResult Structure(string input, bool yaml) =>
            ConfigurationInference.CheckStructuredTextFile(Encoding.UTF8.GetBytes(input), yaml);
        var toml = Structure("[one]\nmode=true\n[two]\nmode=false", false);
        check(toml.Coverage == "Evaluated" && toml.Findings.Any(f => f.Id == "T09" && f.Outcome == "InferredFromStructure"),
            "TOML assignment names may repeat in different tables.");
        var tomlDuplicate = Structure("[one]\nmode=true\nmode=false", false);
        check(tomlDuplicate.Coverage == "PartialCoverage" && tomlDuplicate.Findings.Any(f => f.Id == "T09" &&
            f.Outcome == "AmbiguousDeclaration" && f.Basis.Contains("line 3")), "TOML duplicate assignment is ambiguous.");
        check(Structure("[one]\nmode=true\n[one]", false).Coverage == "PartialCoverage",
            "TOML repeated table is partial coverage.");
        check(Structure("items=[1, 2]", false).Coverage == "PartialCoverage",
            "TOML arrays are outside the structural subset.");
        var yaml = Structure("one:\n  mode: true\ntwo:\n  mode: false", true);
        check(yaml.Coverage == "Evaluated" && yaml.Findings.Any(f => f.Id == "T09" && f.Outcome == "InferredFromStructure"),
            "YAML indentation creates independent mapping scopes.");
        var yamlDuplicate = Structure("one:\n  mode: true\n  mode: false", true);
        check(yamlDuplicate.Coverage == "PartialCoverage" && yamlDuplicate.Findings.Any(f => f.Id == "T09" &&
            f.Outcome == "AmbiguousDeclaration"), "YAML duplicate mapping key is ambiguous.");
        check(Structure("one: true\n  mode: false", true).Coverage == "PartialCoverage",
            "YAML scalar cannot introduce a nested mapping in this subset.");
        check(Structure("one: |\n  mode: true", true).Coverage == "PartialCoverage",
            "YAML block scalar is not treated as active configuration.");
        check(Structure("# mode: true", true).Findings.All(f => f.Id != "T09"),
            "YAML comments are not structural assignments.");
        check(Structure("one: &anchor true", true).Coverage == "PartialCoverage",
            "YAML anchors are not evaluated.");
        if (Environment.GetEnvironmentVariable("EMI_SCALE_RESULTS") == "1")
            Console.Error.WriteLine($"Configuration scale: {inspected} inputs, {stopwatch.ElapsedMilliseconds} ms, {GC.GetAllocatedBytesForCurrentThread() - allocated} allocated bytes.");
    }
}
