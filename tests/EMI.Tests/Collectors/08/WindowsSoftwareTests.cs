using EMI.Domain;
using EMI.Infrastructure.Windows;
using EMI.Infrastructure.Windows.Collectors;
using Registration = EMI.Infrastructure.Windows.Collectors.WindowsSoftwareCollector.Registration;
using RegistrySource = EMI.Infrastructure.Windows.Collectors.WindowsSoftwareCollector.RegistrySource;

internal static class WindowsSoftwareTests
{
    internal static async Task RunAsync(Action<bool, string> check)
    {
        var collector = new WindowsSoftwareCollector(() => true, () =>
        [
            new RegistrySource("machine", _ =>
            [
                new Registration("id", "Product", "1.0", "Vendor",
                    DeclaredDate: WindowsSoftwareCollector.NormalizeRegistrationDate("20240229")),
                new Registration("unnamed", null, null, null),
                new Registration("denied", null, null, null, "NotAccessible")
            ]),
            new RegistrySource("unreadable", _ => throw new UnauthorizedAccessException()),
            new RegistrySource("current-user", _ => [new Registration("id", "Product", null, null)])
        ]);
        var result = await collector.CollectAsync(default);
        Observation Find(string entity, string field) =>
            result.Observations.Single(item => item.Entity == entity && item.Field == field);

        check(result.Status == RunStatus.Partial && Find(@"machine\id", "displayVersion") is
            { Value: "1.0", EvidenceType: "Configured" } && Find(@"current-user\id", "displayVersion").ValueStatus == "Missing",
            "Identical key names in distinct scopes retain independent evidence");
        check(result.Observations.All(item => item.Entity != @"machine\unnamed") &&
            Find("machine", "readableSoftwareCount").Value is 1,
            "Unnamed registrations do not become installed software");
        check(Find(@"machine\denied", "registration").ValueStatus == "NotAccessible" &&
            Find("unreadable", "sourceReadable").ValueStatus == "NotAccessible" &&
            Find("current-user", "readableSoftwareCount").Value is 1,
            "A denial is distinct from an empty source and does not stop independent scopes");

        check(Find("machine", "registrationSampleCoverage").Value is "Partial" &&
            Find("machine", "sampledRegistrations") is { Value: 3, Unit: "count", EvidenceType: "Inferred" } &&
            Find("machine", "unavailableRegistrations").Value is 1 && Find("machine", "unnamedRegistrations").Value is 1 &&
            Find("current-user", "registrationSampleCoverage").Value is "Complete" &&
            Find("current-user", "sampledRegistrations").Value is 1 &&
            Find("unreadable", "sampledRegistrations") is { Value: null, ValueStatus: "NotAccessible" },
            "Registry views expose independent bounded registration counts without assuming an unreadable scope is empty");

        check(Find(@"machine\id", "registeredInstallDate") is
                { Value: "2024-02-29", ValueStatus: "Present", EvidenceType: "Configured",
                    Source: @"machine\id\InstallDate" } &&
            Find(@"current-user\id", "registeredInstallDate") is { Value: null, ValueStatus: "Missing" } &&
            Find(@"current-user\id", "publisher").ValueStatus == "Missing",
            "A declared calendar date has independent coverage and no inferred time or timezone");
        check(new[] { "20230229", "1405/09/21", " 20260101", "202601011", "２０２６０１０１", "2026\0\0\0\0" }
                .All(value => WindowsSoftwareCollector.NormalizeRegistrationDate(value) is
                    { IsoDate: null, Status: "Unresolved" }),
            "Malformed, oversized, ambiguous and non-ASCII registration dates are never echoed");

        var scopeCoverage = await new WindowsSoftwareCollector(() => true, () =>
        [
            new RegistrySource("machine64", _ => [new Registration("same", "Fixture", "1.0", null)], WindowsSoftwareCollector.RegistrationScope.Machine),
            new RegistrySource("machine32", _ => [new Registration("same", "Fixture", " ", null)], WindowsSoftwareCollector.RegistrationScope.Machine),
            new RegistrySource("machine-denied", _ => throw new UnauthorizedAccessException(), WindowsSoftwareCollector.RegistrationScope.Machine),
            new RegistrySource("user-denied", _ => throw new UnauthorizedAccessException(), WindowsSoftwareCollector.RegistrationScope.CurrentUser)
        ]).CollectAsync(default);
        Observation ScopeField(string scope, string field) =>
            scopeCoverage.Observations.Single(item => item.Entity == scope && item.Field == field);
        check(ScopeField("software:machine", "sampledVersionCoverage").Value is "Partial" &&
            ScopeField("software:machine", "sampledRegistrationsWithVersion") is { Value: 1, ValueStatus: "Partial" } &&
            ScopeField("software:machine", "sampledRegistrationsWithoutUsableVersion") is { Value: 1, ValueStatus: "Partial" },
            "Machine coverage sums sampled registration rows across views, preserving inaccessible view evidence");
        check(ScopeField("software:currentUser", "sampledVersionCoverage").Value is "NotAccessible" &&
            ScopeField("software:currentUser", "sampledRegistrationsWithVersion") is { Value: null, ValueStatus: "NotAccessible" },
            "An inaccessible user scope is not reported as zero installations");

        var fieldTypes = await new WindowsSoftwareCollector(() => true, () =>
        [
            new RegistrySource("types", _ =>
            [
                new Registration("missing", "fixture", null, null),
                new Registration("wrong", "fixture", 123, new[] { "must not appear" }),
                new Registration("blank", "fixture", "", " "),
                new Registration("text", "fixture", "2.0", "Example")
            ])
        ]).CollectAsync(default);
        Observation FieldType(string key, string field) =>
            fieldTypes.Observations.Single(item => item.Entity == @"types\" + key && item.Field == field);
        check(FieldType("missing", "displayVersion") is { Value: null, ValueStatus: "Missing" } &&
            FieldType("wrong", "displayVersion") is { Value: null, ValueStatus: "Unresolved" } &&
            FieldType("wrong", "publisher") is { Value: null, ValueStatus: "Unresolved" } &&
            FieldType("blank", "displayVersion") is { Value: "", ValueStatus: "Present" } &&
            FieldType("text", "publisher") is { Value: "Example", ValueStatus: "Present" },
            "Wrong-type display fields are unresolved and never exposed as raw data or empty strings");
        check(fieldTypes.Observations.Single(item => item.Field == "namedRegistrationsWithVersion").Value is 1 &&
            fieldTypes.Observations.Single(item => item.Field == "namedRegistrationsWithPublisher").Value is 1,
            "Only usable nonblank text contributes to version and publisher coverage");

        var many = new WindowsSoftwareCollector(() => true, () =>
        [
            new RegistrySource("fixture", _ => Enumerable.Range(0, WindowsSoftwareCollector.MaximumEntriesPerSource + 1)
                .Select(index => new Registration(index.ToString(), "Product", null, null)))
        ]);
        var capped = await many.CollectAsync(default);
        check(capped.Observations.Single(item => item.Field == "entryLimitReached").Value is true &&
            capped.Observations.Count(item => item.Field == "displayName") == WindowsSoftwareCollector.MaximumEntriesPerSource,
            "Software enumeration reports when its entry budget truncates results");
        check(capped.Observations.Single(item => item.Field == "registrationSampleCoverage").Value is "Truncated" &&
            capped.Observations.Single(item => item.Field == "sampledRegistrations").Value is int samples &&
            samples == WindowsSoftwareCollector.MaximumEntriesPerSource,
            "The counts describe the bounded sample, not the extra candidate used to detect truncation");

        var metadata = await new WindowsSoftwareCollector(() => true, () =>
        [
            new RegistrySource("machine", _ =>
            [
                new Registration("reported", "Product", "2.0", "Vendor"),
                new Registration("blank", "Product", "   ", "Vendor"),
                new Registration("oversized", "Product", "1.0", new string('x', 4097)),
                new Registration("unnamed", null, "2.0", "Vendor"),
                new Registration("denied", null, null, null, "NotAccessible")
            ]),
            new RegistrySource("empty", _ => []),
            new RegistrySource("inaccessible", _ => throw new UnauthorizedAccessException())
        ]).CollectAsync(default);
        Observation Summary(string scope, string field) =>
            metadata.Observations.Single(item => item.Entity == scope && item.Field == field);
        check(Summary("machine", "namedRegistrationsWithVersion") is { Value: 2, Unit: "count", EvidenceType: "Inferred" } &&
            Summary("machine", "namedRegistrationsWithoutUsableVersion").Value is 1 &&
            Summary("machine", "namedRegistrationsWithPublisher").Value is 2 &&
            Summary("machine", "namedRegistrationsWithoutUsablePublisher").Value is 1 &&
            Summary("machine", "registrationSampleCoverage").Value is "Partial",
            "Metadata counts use only readable named registrations and classify blank or oversized values as unusable");
        check(Summary("empty", "namedRegistrationsWithVersion") is { Value: 0, ValueStatus: "Present" } &&
            Summary("inaccessible", "namedRegistrationsWithVersion") is { Value: null, ValueStatus: "NotAccessible" } &&
            Summary("inaccessible", "namedRegistrationsWithoutUsablePublisher").Value is null,
            "An inaccessible view never substitutes observed zero metadata");

        var dates = await new WindowsSoftwareCollector(() => true, () =>
        [
            new RegistrySource("dates", _ =>
            [
                new Registration("valid", "Product", null, null, DeclaredDate: WindowsSoftwareCollector.NormalizeRegistrationDate("20260228")),
                new Registration("blank", "Product", null, null, DeclaredDate: WindowsSoftwareCollector.NormalizeRegistrationDate("  ")),
                new Registration("empty-date", "Product", null, null, DeclaredDate: WindowsSoftwareCollector.NormalizeRegistrationDate("")),
                new Registration("missing", "Product", null, null),
                new Registration("malformed", "Product", null, null, DeclaredDate: WindowsSoftwareCollector.NormalizeRegistrationDate("20260230")),
                new Registration("denied", "Product", null, null, DeclaredDate: new(null, "NotAccessible"))
            ]),
            new RegistrySource("no-scope", _ => throw new UnauthorizedAccessException())
        ]).CollectAsync(default);
        Observation DateCount(string scope, string field) =>
            dates.Observations.Single(item => item.Entity == scope && item.Field == field);
        check(DateCount("dates", "validDeclaredInstallDateCount").Value is 1 &&
            DateCount("dates", "blankDeclaredInstallDateCount").Value is 2 &&
            DateCount("dates", "unavailableDeclaredInstallDateCount").Value is 3 &&
            DateCount("no-scope", "blankDeclaredInstallDateCount") is { Value: null, ValueStatus: "NotAccessible" } &&
            dates.Observations.Count(item => item.Field == "registeredInstallDate" && item.Value is string) == 1,
            "The bounded scope separates explicit blank declarations from unavailable dates without echoing invalid data");

        var candidateEvidence = await new WindowsSoftwareCollector(() => true, () =>
        [
            new RegistrySource("machine-view", _ =>
            [
                new Registration("m-1", " Shared Label ", "1.0", "A"),
                new Registration("m-2", "Only Here", null, null),
                new Registration("m-3", "Only Here", null, null)
            ]),
            new RegistrySource("user-view", _ => [new Registration("u-1", "shared label", "2.0", "B")]),
            new RegistrySource("denied-view", _ => throw new UnauthorizedAccessException())
        ]).CollectAsync(default);
        check(candidateEvidence.Observations.Single(item => item.Field == "sameDisplayLabelCrossViewCandidateGroups") is
                { Value: 1, ValueStatus: "Partial" } &&
            candidateEvidence.Observations.Single(item => item.Field == "sameDisplayLabelCrossViewCandidateRows") is
                { Value: 2, Unit: "count", EvidenceType: "Inferred" } &&
            candidateEvidence.Observations.Count(item => item.Field == "displayName") == 4 &&
            candidateEvidence.Observations.Count(item => item.Field == "registeredInstallDate" &&
                item.ValueStatus == "Missing") == 4,
            "Same-label values form unresolved cross-view candidates without merging entries or inventing dates");
        check(capped.Observations.Single(item => item.Field == "sameDisplayLabelCrossViewCandidateGroups") is
            { Value: null, ValueStatus: "Unresolved" }, "One bounded view cannot establish cross-view coverage");

        var unsupported = new WindowsSoftwareCollector(() => false, () => throw new InvalidOperationException());
        check((await unsupported.CollectAsync(default)).Status == RunStatus.NotSupported &&
            WindowsInventory.CreateCollectors().Single(module => module.Descriptor.Id == "08") is WindowsSoftwareCollector,
            "Software module uses the independent platform-guarded collector");
    }
}
