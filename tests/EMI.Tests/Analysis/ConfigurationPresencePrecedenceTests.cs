using EMI.Application.Analysis;
using EMI.Domain;
using System.Text.Json;

internal static class ConfigurationPresencePrecedenceTests
{
    public static void Run(Action<bool, string> check)
    {
        CheckFlagResolution(check);
        CheckApplicationEnvironmentEvidence(check);
        const ConfigurationPresence present = ConfigurationPresence.Present;
        const ConfigurationPresence absent = ConfigurationPresence.Absent;
        const ConfigurationPresence unknown = ConfigurationPresence.Unknown;

        static ConfigurationPresenceResolution Evaluate(params ConfigurationPresenceEvidence[] rows) =>
            ConfigurationPresencePrecedence.Resolve(rows);

        check(Evaluate(new(0, present), new(10, present), new(5, absent)) ==
            new ConfigurationPresenceResolution(ConfigurationPresenceOutcome.Present, 10),
            "Explicit priority, not input order, identifies the decisive scope");
        check(Evaluate(new(1, absent), new(20, absent), new(0, present)) ==
            new ConfigurationPresenceResolution(ConfigurationPresenceOutcome.Present, 0),
            "Absence at higher scopes allows a lower observed setting to be considered");
        check(Evaluate(new(10, unknown), new(0, present), new(30, absent)) ==
            new ConfigurationPresenceResolution(ConfigurationPresenceOutcome.Unknown, 10),
            "An unexamined higher scope blocks an optimistic result from lower known presence");
        check(Evaluate(new(1, unknown), new(2, present)) ==
            new ConfigurationPresenceResolution(ConfigurationPresenceOutcome.Present, 2),
            "A lower unknown scope cannot override evidence of presence at higher priority");
        check(Evaluate(new(1, present), new(1, absent), new(0, present)) ==
            new ConfigurationPresenceResolution(ConfigurationPresenceOutcome.Ambiguous, 1)
            && Evaluate(new(1, absent), new(1, present)) ==
                new ConfigurationPresenceResolution(ConfigurationPresenceOutcome.Ambiguous, 1),
            "Conflicting evidence at the same decisive scope stays ambiguous regardless of row order");
        check(Evaluate(new(1, present), new(1, unknown)).Outcome == ConfigurationPresenceOutcome.Unknown
            && Evaluate(new(2, absent), new(2, unknown), new(1, present)).Outcome ==
                ConfigurationPresenceOutcome.Unknown,
            "Mixed known and unavailable evidence in one scope remains conservative");
        check(Evaluate(new(4, present), new(4, present)).Outcome == ConfigurationPresenceOutcome.Present
            && Evaluate(new(4, absent), new(4, absent), new(0, absent)) ==
                new ConfigurationPresenceResolution(ConfigurationPresenceOutcome.Absent, null),
            "Identical duplicate readings agree, and all observed absences produce an absent result");
        check(Evaluate() == new ConfigurationPresenceResolution(ConfigurationPresenceOutcome.Unknown, null),
            "No supplied scope is not evidence that a setting is absent");
        check(Evaluate(new(int.MaxValue, present), new(-1, unknown)).Outcome == ConfigurationPresenceOutcome.InvalidEvidence
            && Evaluate(new ConfigurationPresenceEvidence(0, (ConfigurationPresence)101)).Outcome ==
                ConfigurationPresenceOutcome.InvalidEvidence,
            "Malformed evidence invalidates the scan even below a higher known scope");
        check(Evaluate(Enumerable.Repeat(new ConfigurationPresenceEvidence(3, present),
                ConfigurationPresencePrecedence.MaxEvidence).ToArray()).Outcome == ConfigurationPresenceOutcome.Present
            && Evaluate(Enumerable.Repeat(new ConfigurationPresenceEvidence(3, present),
                ConfigurationPresencePrecedence.MaxEvidence + 1).ToArray()) ==
                new ConfigurationPresenceResolution(ConfigurationPresenceOutcome.InvalidEvidence, null),
            "Even repeated rows count toward the evidence budget without publishing partial decisions");

        var assessed = ConfigurationPresencePrecedence.Assess([
            new(1, unknown), new(10, present), new(1, present), new(5, absent), new(1, absent), new(5, absent)
        ]);
        check(assessed.Resolution == new ConfigurationPresenceResolution(ConfigurationPresenceOutcome.Present, 10) &&
            assessed.Scopes.Select(scope => scope.Priority).SequenceEqual([10, 5, 1]) &&
            assessed.Scopes[2] is { HasUnknown: true, HasContradiction: true } &&
            assessed.Scopes[1] is { ObservedAbsent: true, HasContradiction: false, HasUnknown: false },
            "Coverage is ordered and includes uncertainty below the decisive scope without counting duplicate readings");
        check(ConfigurationPresencePrecedence.Assess([new(5, present), new(-1, absent)]).Scopes.Count == 0 &&
            ConfigurationPresencePrecedence.Assess([]).Scopes.Count == 0,
            "Invalid evidence does not expose partial coverage, and an empty assessment invents no scopes");

        var unexamined = ConfigurationPresencePrecedence.AssessExpectedScopes([0, 10], [new(0, present)]);
        check(unexamined.Resolution == new ConfigurationPresenceResolution(ConfigurationPresenceOutcome.Unknown, 10) &&
            unexamined.Scopes[0] is { HasUnknown: true, ObservedAbsent: false },
            "An unexamined expected high scope blocks lower known presence without inventing absence");
        check(ConfigurationPresencePrecedence.AssessExpectedScopes([0, 10], [new(0, absent), new(10, absent)])
                .Resolution.Outcome == ConfigurationPresenceOutcome.Absent &&
            ConfigurationPresencePrecedence.AssessExpectedScopes([0, 10], [new(10, present)])
                .Resolution.Outcome == ConfigurationPresenceOutcome.Present,
            "Explicit all-scope absence and explicit higher presence remain decisive");
        check(ConfigurationPresencePrecedence.AssessExpectedScopes([10, 10], []).Scopes.Count == 0 &&
            ConfigurationPresencePrecedence.AssessExpectedScopes([10], [new(0, present)]).Resolution.Outcome ==
                ConfigurationPresenceOutcome.InvalidEvidence,
            "Duplicate expected scope and unexpected evidence fail closed without partial scope output");
        check(ConfigurationPresencePrecedence.AssessExpectedScopes([0, 10],
                Enumerable.Repeat(new ConfigurationPresenceEvidence(0, present),
                    ConfigurationPresencePrecedence.MaxEvidence).ToArray()).Resolution.Outcome ==
                ConfigurationPresenceOutcome.InvalidEvidence,
            "Materialized unknown scopes count toward the existing analysis limit");
        ConfigurationPresenceOutcome[] outcomes =
        [
            ConfigurationPresenceOutcome.Present, ConfigurationPresenceOutcome.Absent,
            ConfigurationPresenceOutcome.Unknown, ConfigurationPresenceOutcome.Ambiguous,
            ConfigurationPresenceOutcome.InvalidEvidence, (ConfigurationPresenceOutcome)999,
            ConfigurationPresenceOutcome.Present
        ];
        var totals = ConfigurationPresencePrecedence.SummarizeOutcomes(outcomes);
        check(totals == new ConfigurationPresenceOutcomeCounts(2, 1, 1, 1, 2, false) &&
            ConfigurationPresencePrecedence.SummarizeOutcomes(outcomes.Reverse().ToArray()) == totals,
            "Independent setting outcomes preserve unknown, ambiguous and invalid counts without order dependence");
        check(ConfigurationPresencePrecedence.SummarizeOutcomes([]) == default,
            "Empty outcome evidence supplies no coverage");
        var maximum = Enumerable.Repeat(ConfigurationPresenceOutcome.Unknown,
            ConfigurationPresencePrecedence.MaxEvidence).ToArray();
        check(ConfigurationPresencePrecedence.SummarizeOutcomes(maximum) ==
            new ConfigurationPresenceOutcomeCounts(0, 0, ConfigurationPresencePrecedence.MaxEvidence, 0, 0, false) &&
            ConfigurationPresencePrecedence.SummarizeOutcomes([.. maximum, ConfigurationPresenceOutcome.Present]) ==
            new ConfigurationPresenceOutcomeCounts(0, 0, 0, 0, 0, true),
            "Outcome summary bounds are inclusive and excess input produces no partial totals");
        bool nullRejected = false;
        try { ConfigurationPresencePrecedence.SummarizeOutcomes(null!); }
        catch (ArgumentNullException) { nullRejected = true; }
        check(nullRejected, "Null outcome input is not evidence of absence");

    }
    private static void CheckApplicationEnvironmentEvidence(Action<bool, string> check)
    {
        Guid scope = Guid.Parse("247a0feb-42f3-4848-bccf-92397390d34b");
        Guid[] keys = Enumerable.Range(1, 5).Select(i => new Guid(i, 0, 0, new byte[8])).ToArray();
        var approval = new ApplicationEnvironmentApproval(scope, keys);
        const ApplicationEnvironmentSource app = ApplicationEnvironmentSource.Application;
        const ApplicationEnvironmentSource machine = ApplicationEnvironmentSource.Machine;
        var now = new DateTimeOffset(2026, 12, 9, 0, 0, 0, TimeSpan.Zero);
        EnvironmentKeyObservation Row(int index, ApplicationEnvironmentSource source, EnvironmentKeyPresence presence) =>
            new(scope, keys[index], source, presence);
        EnvironmentKeyObservation[] supplied =
        [
            Row(0, app, EnvironmentKeyPresence.Present), Row(0, machine, EnvironmentKeyPresence.AccessDenied),
            Row(1, app, EnvironmentKeyPresence.Absent), Row(1, machine, EnvironmentKeyPresence.Present),
            Row(2, machine, EnvironmentKeyPresence.Present),
            Row(3, app, EnvironmentKeyPresence.Present), Row(3, app, EnvironmentKeyPresence.Absent),
            Row(3, machine, EnvironmentKeyPresence.Absent),
            Row(4, app, EnvironmentKeyPresence.Absent), Row(4, machine, EnvironmentKeyPresence.Absent)
        ];
        var report = ApplicationEnvironmentEvidence.CreateReport(approval, supplied, now);
        const string entity = "applicationEnvironment";
        int Count(string name, string field) =>
            (int)report.Observations.Single(item => item.Entity == name && item.Field == field).Value!;
        check(report.Status == RunStatus.Partial && Count(entity, "applicationScopeWins") == 1 &&
            Count(entity, "machineFallback") == 1 && Count(entity, "absentAtBothSources") == 1 &&
            Count(entity, "unknown") == 1 && Count(entity, "ambiguous") == 1,
            "Application wins, machine fallback, observed absence, unavailable precedence, and conflicts stay distinct");
        check(Count(entity + ".machine", "accessDenied") == 1 && Count(entity + ".machine", "present") == 2 &&
            Count(entity + ".application", "unavailable") == 1 && Count(entity + ".application", "conflicting") == 1,
            "Machine and application source coverage remain independent of the precedence outcome");
        string rendered = JsonSerializer.Serialize(report);
        check(!rendered.Contains(scope.ToString(), StringComparison.Ordinal) &&
            keys.All(key => !rendered.Contains(key.ToString(), StringComparison.Ordinal)) &&
            rendered == JsonSerializer.Serialize(ApplicationEnvironmentEvidence.CreateReport(
                approval, [.. supplied.Reverse(), supplied[0]], now)),
            "Reports omit scope and opaque key references, and ordering or duplicates cannot change counts");

        var wrongScope = supplied[0] with { ScopeId = Guid.NewGuid() };
        var wrongKey = supplied[0] with { KeyReference = Guid.NewGuid() };
        check(ApplicationEnvironmentEvidence.CreateReport(approval, [.. supplied, wrongScope], now) is
                { Status: RunStatus.AccessDenied, Observations.Count: 0 } &&
            ApplicationEnvironmentEvidence.CreateReport(approval, [.. supplied, wrongKey], now) is
                { Status: RunStatus.AccessDenied, Observations.Count: 0 },
            "Evidence outside the approved application or selected keys contributes no report rows");
        check(ApplicationEnvironmentEvidence.CreateReport(approval with
                { ApprovedKeyReferences = [keys[0], keys[0]] }, [], now) is
                { Status: RunStatus.Failed, ErrorCode: "InvalidEnvironmentEvidence", Observations.Count: 0 } &&
            ApplicationEnvironmentEvidence.CreateReport(approval,
                [supplied[0] with { Source = (ApplicationEnvironmentSource)99 }], now) is
                { Status: RunStatus.Failed, ErrorCode: "InvalidEnvironmentEvidence", Observations.Count: 0 },
            "An ambiguous approval or unrecognized scope classification fails without partial output");
        check(ApplicationEnvironmentEvidence.CreateReport(approval,
                Enumerable.Repeat(supplied[0], ApplicationEnvironmentEvidence.MaximumObservations + 1).ToArray(), now) is
                { ErrorCode: "EnvironmentEvidenceLimitExceeded", Observations.Count: 0 },
            "The supplied environment evidence budget covers duplicate inputs before aggregation");
    }

    private static void CheckFlagResolution(Action<bool, string> check)
    {
        var scope = Guid.Parse("247a0feb-42f3-4848-bccf-92397390d34b");
        var declarationId = Guid.Parse("956e3194-b535-4029-a724-d5d37b049f6c");
        var token = Guid.Parse("5a700256-0a47-4a2d-85c1-a00bd023401a");
        var bindingId = Guid.Parse("0a700256-0a47-4a2d-85c1-a00bd023401a");
        var verifier = Guid.Parse("1a700256-0a47-4a2d-85c1-a00bd023401a");
        var literal = new ScopedFlagDeclaration(scope, declarationId, ConfiguredValue: false);
        var reference = new ScopedFlagDeclaration(scope, declarationId, SubstitutionToken: token);
        var binding = new ScopedFlagBinding(scope, token, bindingId, false);
        var proof = new ScopedFlagVerification(scope, declarationId, verifier, false);

        check(ScopedConfigurationFlagResolution.Resolve(literal, []) ==
                new ScopedFlagResult(ScopedFlagProvenance.Configured, false) &&
            ScopedConfigurationFlagResolution.Resolve(reference, [binding, binding]) ==
                new ScopedFlagResult(ScopedFlagProvenance.Inferred, false),
            "An explicit false flag and a supported false substitution retain different provenance");
        check(ScopedConfigurationFlagResolution.Resolve(reference, [binding], proof) ==
                new ScopedFlagResult(ScopedFlagProvenance.Verified, false) &&
            ScopedConfigurationFlagResolution.Resolve(reference, [binding], proof with { Value = true }) ==
                new ScopedFlagResult(ScopedFlagProvenance.Conflicting, null),
            "Independent matching verification is required; disagreement does not output a value");
        check(ScopedConfigurationFlagResolution.Resolve(reference, [], proof) ==
                new ScopedFlagResult(ScopedFlagProvenance.Unavailable, null) &&
            ScopedConfigurationFlagResolution.Resolve(reference, [binding, binding with { Value = null }]) ==
                new ScopedFlagResult(ScopedFlagProvenance.Unavailable, null) &&
            ScopedConfigurationFlagResolution.Resolve(reference, [binding, binding with { Value = true }]) ==
                new ScopedFlagResult(ScopedFlagProvenance.Conflicting, null),
            "Missing and conflicting substitutions fail closed and cannot be invented by verification");
        check(RejectFlag(() => ScopedConfigurationFlagResolution.Resolve(reference, [binding],
                proof with { EvidenceId = bindingId })) &&
            RejectFlag(() => ScopedConfigurationFlagResolution.Resolve(reference, [binding],
                proof with { ScopeId = token })) &&
            RejectFlag(() => ScopedConfigurationFlagResolution.Resolve(reference,
                Enumerable.Repeat(binding, ScopedConfigurationFlagResolution.MaxBindings + 1))),
            "Self-verification, wrong scope and oversized binding lists are rejected");
    }

    private static bool RejectFlag(Action operation)
    {
        try { operation(); }
        catch (ArgumentException) { return true; }
        return false;
    }

}
