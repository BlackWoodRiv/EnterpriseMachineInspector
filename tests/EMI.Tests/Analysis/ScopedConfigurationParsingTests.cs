using System.Text;
using System.Text.Json;
using EMI.Application.Analysis;

internal static class ScopedConfigurationParsingTests
{
    internal static void Run(Action<bool, string> check)
    {
        var first = new ConfigurationSettingSelection(Guid.NewGuid(), "Group:PRIVATE-SECRET");
        var second = new ConfigurationSettingSelection(Guid.NewGuid(), "Other");
        static ConfigurationArtifact Json(int priority, string text) =>
            new(priority, ConfigurationArtifactFormat.JsonSettings, Encoding.UTF8.GetBytes(text));
        static ConfigurationArtifact Xml(int priority, string text) =>
            new(priority, ConfigurationArtifactFormat.XmlAppSettings, Encoding.UTF8.GetBytes(text));
        var baseline = Json(10, """{"group":{"private-secret":"CANARY-JSON"},"Unused":"CANARY-UNSELECTED"}""");
        var overlay = Xml(20, """
            <configuration><appSettings><add key="Group:PRIVATE-SECRET" value="CANARY-XML"/></appSettings></configuration>
            """);
        ScopedConfigurationEvidence Inspect(params ConfigurationArtifact[] sources) =>
            ScopedConfigurationParsing.Inspect([10, 20], [first, second], sources);
        var both = Inspect(overlay, baseline);
        check(both.Sources.SequenceEqual([
                new ConfigurationArtifactCoverage(20, ConfigurationArtifactStatus.Observed),
                new ConfigurationArtifactCoverage(10, ConfigurationArtifactStatus.Observed)]) &&
            both.Settings[0].Reference == first.Reference &&
            both.Settings[0].Precedence.Resolution == new ConfigurationPresenceResolution(ConfigurationPresenceOutcome.Present, 20) &&
            both.Settings[0].Precedence.Scopes.All(scope => scope.ObservedPresent) &&
            both.Settings[1].Precedence.Resolution.Outcome == ConfigurationPresenceOutcome.Absent,
            "JSON and XML declarations retain ordered override provenance and positive absence separately");
        string rendered = JsonSerializer.Serialize(both);
        check(!rendered.Contains("CANARY", StringComparison.Ordinal) &&
            !rendered.Contains("PRIVATE-SECRET", StringComparison.Ordinal) &&
            !rendered.Contains("Unused", StringComparison.Ordinal),
            "Scoped results contain approved opaque references instead of configuration names or values");

        var missing = Inspect(baseline, new ConfigurationArtifact(20, ConfigurationArtifactFormat.XmlAppSettings,
            Bytes: null, ObservedMissing: true));
        var unexamined = Inspect(baseline);
        check(missing.Sources[0].Status == ConfigurationArtifactStatus.Missing &&
            missing.Settings[0].Precedence.Resolution.DecisivePriority == 10 &&
            unexamined.Sources[0].Status == ConfigurationArtifactStatus.Unavailable &&
            unexamined.Settings[0].Precedence.Resolution == new ConfigurationPresenceResolution(ConfigurationPresenceOutcome.Unknown, 20),
            "An observed missing override falls through while an unexamined override stays unknown");

        foreach (var (bad, expected) in new (ConfigurationArtifact, ConfigurationArtifactStatus)[]
        {
            (Json(20, """{"Group":{"$ref":"CANARY-EXTERNAL"}}"""), ConfigurationArtifactStatus.ExternalReference),
            (Xml(20, """<appSettings file="CANARY-EXTERNAL"/>"""), ConfigurationArtifactStatus.ExternalReference),
            (Xml(20, """<appSettings configSource="CANARY-EXTERNAL"/>"""), ConfigurationArtifactStatus.ExternalReference),
            (Xml(20, """<!DOCTYPE appSettings SYSTEM "CANARY-EXTERNAL"><appSettings/>"""), ConfigurationArtifactStatus.Malformed),
            (Json(20, """{"group":{"private-secret":1,"PRIVATE-SECRET":2}}"""), ConfigurationArtifactStatus.Ambiguous),
            (Xml(20, """<appSettings><add key="A" value="1"/><add key="a" value="2"/></appSettings>"""),
                ConfigurationArtifactStatus.Ambiguous),
            (Json(20, """{"group":[{"private-secret":1}]}"""), ConfigurationArtifactStatus.Malformed),
            (Xml(20, """<appSettings><clear/></appSettings>"""), ConfigurationArtifactStatus.Malformed),
            (Json(20, string.Concat(Enumerable.Repeat("{\"a\":", 10)) + "null" + new string('}', 10)),
                ConfigurationArtifactStatus.Malformed),
            (Xml(20, string.Concat(Enumerable.Repeat("<a>", 10)) + string.Concat(Enumerable.Repeat("</a>", 10))),
                ConfigurationArtifactStatus.LimitExceeded),
            (new ConfigurationArtifact(20, ConfigurationArtifactFormat.JsonSettings,
                new byte[ScopedConfigurationParsing.MaximumSourceBytes + 1]), ConfigurationArtifactStatus.LimitExceeded)
        })
            check(Inspect(baseline, bad) is { } result && result.Sources[0].Status == expected &&
                result.Settings[0].Precedence.Resolution.Outcome == ConfigurationPresenceOutcome.Unknown &&
                result.Settings[0].Precedence.Scopes[1].ObservedPresent,
                "Unusable higher-priority input remains distinct and does not erase lower source coverage");

        var jsonc = Json(10, """
            { // ignored test comment
              "group": { "private-secret": "CANARY-COMMENTED", },
            }
            """) with { Format = ConfigurationArtifactFormat.JsoncSettings };
        ConfigurationArtifact Ini(string text) => new(20, ConfigurationArtifactFormat.IniSettings, Encoding.UTF8.GetBytes(text));
        var ini = Ini("[Group]\n# ignored\nprivate-secret = CANARY-INI\n");
        var overlayFormats = Inspect(jsonc, ini);
        check(overlayFormats.Settings[0].Precedence.Resolution.DecisivePriority == 20 &&
            overlayFormats.Settings[0].Precedence.Scopes.All(s => s.ObservedPresent),
            "Approved JSONC comments and INI sections preserve override coverage.");
        check(Inspect(jsonc with { Format = ConfigurationArtifactFormat.JsonSettings }, ini).Sources[1].Status ==
            ConfigurationArtifactStatus.Malformed, "Strict JSON is not silently relaxed.");
        check(Inspect(jsonc, Ini("include=CANARY-EXTERNAL")).Sources[0].Status == ConfigurationArtifactStatus.ExternalReference &&
            Inspect(jsonc, Ini("@include CANARY-EXTERNAL")).Sources[0].Status == ConfigurationArtifactStatus.ExternalReference,
            "INI include instructions are never dereferenced.");
        check(Inspect(jsonc, Ini("[GROUP]\nA=one\na=two")).Sources[0].Status == ConfigurationArtifactStatus.Ambiguous &&
            Inspect(jsonc, Ini("[GROUP]\na=one\n[group]\nb=two")).Sources[0].Status == ConfigurationArtifactStatus.Ambiguous,
            "Duplicate INI key paths and sections are not silently resolved.");
        check(!JsonSerializer.Serialize(overlayFormats).Contains("CANARY", StringComparison.Ordinal),
            "New formats also omit raw names and values.");
        ConfigurationArtifact Scalars(ConfigurationArtifactFormat format, string content) =>
            new(20, format, Encoding.UTF8.GetBytes(content));
        var toml = Scalars(ConfigurationArtifactFormat.TomlScalarSettings, "[Group]\nprivate-secret = \"TOML-CANARY\"");
        var yaml = Scalars(ConfigurationArtifactFormat.YamlMappingSettings, "Group:\n  private-secret: YAML-CANARY");
        var properties = Scalars(ConfigurationArtifactFormat.PropertiesSettings, "Other=PROPERTIES-CANARY");
        var env = Scalars(ConfigurationArtifactFormat.EnvDeclarations, "Other=ENV-CANARY");
        check(new[] { toml, yaml }.All(a => Inspect(baseline, a).Settings[0].Precedence.Resolution.DecisivePriority == 20) &&
            new[] { properties, env }.All(a => Inspect(baseline, a).Settings[1].Precedence.Resolution.DecisivePriority == 20),
            "Approved scalar TOML, block-mapping YAML, properties and environment declarations resolve across priorities.");
        foreach (var bad in new[]
        {
            Scalars(ConfigurationArtifactFormat.TomlScalarSettings, "[[Group]]\nprivate-secret = 1"),
            Scalars(ConfigurationArtifactFormat.TomlScalarSettings, "[Group]\nprivate-secret = ["),
            Scalars(ConfigurationArtifactFormat.YamlMappingSettings, "Group:\n  private-secret: &anchor hidden"),
            Scalars(ConfigurationArtifactFormat.YamlMappingSettings, "Group:\n   private-secret: value"),
            Scalars(ConfigurationArtifactFormat.PropertiesSettings, "Other:unsupported"),
            Scalars(ConfigurationArtifactFormat.EnvDeclarations, "export Other=unsupported")
        })
            check(Inspect(baseline, bad).Sources[0].Status == ConfigurationArtifactStatus.UnsupportedSyntax &&
                Inspect(baseline, bad).Settings[0].Precedence.Resolution.Outcome == ConfigurationPresenceOutcome.Unknown,
                "Non-subset grammar remains explicitly unsupported, not observed absence.");
        check(Inspect(baseline, Scalars(ConfigurationArtifactFormat.EnvDeclarations,
                "Other=${SYNTHETIC-CANARY}")).Sources[0].Status == ConfigurationArtifactStatus.ExternalReference &&
            Inspect(baseline, Scalars(ConfigurationArtifactFormat.YamlMappingSettings,
                "Group:\n  private-secret: value\n  PRIVATE-SECRET: second")).Sources[0].Status ==
                ConfigurationArtifactStatus.Ambiguous &&
            !JsonSerializer.Serialize(Inspect(baseline, yaml)).Contains("CANARY", StringComparison.Ordinal),
            "Substitutions are not expanded, duplicates stay ambiguous and no payload is exported.");
        string excessive = "{" + string.Join(',', Enumerable.Range(0, ScopedConfigurationParsing.MaximumDeclarations + 1)
            .Select(i => $"\"a{i}\":null")) + "}";
        check(Inspect(baseline, Json(20, excessive)).Sources[0].Status == ConfigurationArtifactStatus.LimitExceeded,
            "Declaration counts are bounded before returning partial setting evidence");
    }
}
