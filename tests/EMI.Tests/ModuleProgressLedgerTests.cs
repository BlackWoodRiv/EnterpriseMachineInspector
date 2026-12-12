using System.Globalization;
using EMI.Application;

internal static class ModuleProgressLedgerTests
{
    internal static void Run(Action<bool, string> check)
    {
        var definitions = ModuleProgressLedger.All;
        var ids = definitions.Select(definition => definition.Id).ToArray();
        var expectedIds = Enumerable.Range(1, 40)
            .Select(number => number.ToString("D2", CultureInfo.InvariantCulture)).ToArray();
        check(ids.SequenceEqual(expectedIds) && ids.SequenceEqual(Catalog.All.Select(module => module.Id)),
            "The delivery ledger contains every catalog ID exactly once, in numeric order across both halves");
        check(definitions.All(definition => definition.Criteria.Length > 0
            && definition.Criteria.All(criterion => !string.IsNullOrWhiteSpace(criterion.Title))),
            "Every module ledger definition has explicitly scoped nonblank criteria");

        var summaries = definitions.Select(ModuleDeliveryProgress.Calculate).ToArray();
        check(summaries.Select(summary => summary.Id).SequenceEqual(ids),
            "Every curated ledger definition can be calculated without changing module order");
        check(definitions.Zip(summaries).All(pair =>
        {
            int delivered = pair.First.Criteria.Count(criterion => criterion.EvidenceTask is not null);
            int total = pair.First.Criteria.Length;
            return pair.Second.DeliveredCriteria == delivered && pair.Second.TotalCriteria == total
                && pair.Second.Percent == decimal.Floor(100m * delivered / total);
        }), "Delivery counts and integer floor percentages are derived from each module's criteria");
        check(definitions.Zip(summaries).All(pair =>
        {
            var (_, delivered, total, _, state, validation) = pair.Second;
            return state == (delivered == 0 ? ModuleDeliveryState.NotStarted
                    : delivered == total ? ModuleDeliveryState.Complete : ModuleDeliveryState.Partial)
                && Enum.IsDefined(validation) && validation == pair.First.Validation;
        }), "Delivery state follows explicit criteria and never promotes the declared platform validation");

        var hostedScopes = new (string Module, string Evidence)[]
        {
            ("03", "WIN-03F"), ("04", "WIN-04B"), ("09", "WIN-09E2")
        };
        check(hostedScopes.All(item => definitions.Single(module => module.Id == item.Module) is
                { Validation: ModulePlatformValidation.WindowsPartial } definition &&
                definition.Criteria.Count(criterion => criterion.EvidenceTask == item.Evidence) == 1 &&
                (item.Module is "03" or "04" || definition.Criteria.Any(criterion => criterion.EvidenceTask is null))),
            "Historical hosted slices retain scoped platform evidence; later hardware implementation is separate");

        var hardware = definitions.Single(item => item.Id == "03");
        check(ModuleDeliveryProgress.Calculate(hardware) is { DeliveredCriteria: 12, TotalCriteria: 12,
            State: ModuleDeliveryState.Complete, Validation: ModulePlatformValidation.WindowsPartial } &&
            hardware.Criteria.Count(criterion => criterion.EvidenceTask == "WIN-03-COMPONENTS-01") == 1,
            "Hardware implementation is complete while native acceptance remains scoped");
        var windowsTime = definitions.Single(item => item.Id == "38");
        var sdk = definitions.Single(item => item.Id == "31");
        check(hardware.Criteria.Count(criterion => criterion.EvidenceTask == "WIN-03G") == 1 &&
            windowsTime.Validation == ModulePlatformValidation.WindowsPartial &&
            windowsTime.Criteria.Count(criterion => criterion.EvidenceTask == "WIN-38C") == 1 &&
            windowsTime.Criteria.Count(criterion => criterion.EvidenceTask == "MOD-H60B" &&
                criterion.Title.Contains("actual synchronization", StringComparison.Ordinal)) == 1 &&
            !sdk.Criteria.Any(criterion => criterion.EvidenceTask is "WIN-31C" or "WIN-31D"),
            "Shipped hardware and time slices count without closing synchronization or a fixture-only SDK adapter");

        var moduleSlices = new (string Module, string Evidence)[]
        {
            ("03", "WIN-03I"), ("03", "WIN-03K"), ("04", "WIN-04F"), ("06", "WIN-06F"), ("08", "WIN-08C"),
            ("09", "WIN-09H"), ("10", "WIN-10D")
        };
        check(moduleSlices.All(slice => definitions.Single(module => module.Id == slice.Module) is { } definition &&
            definition.Criteria.Count(criterion => criterion.EvidenceTask == slice.Evidence) == 1 &&
            (slice.Module is "03" or "04" or "06" || definition.Criteria.Any(criterion => criterion.EvidenceTask is null)) &&
            definition.Validation != ModulePlatformValidation.WindowsComplete),
            "Exact verified subfeatures retain their evidence without claiming full Windows acceptance");

        var storage = definitions.Single(item => item.Id == "04");
        check(ModuleDeliveryProgress.Calculate(storage) is { DeliveredCriteria: 9, TotalCriteria: 9,
            State: ModuleDeliveryState.Complete, Validation: ModulePlatformValidation.WindowsPartial } &&
            storage.Criteria.Count(criterion => criterion.EvidenceTask == "WIN-04-ACTIVITY-01") == 1,
            "Storage implementation completes its rubric without promoting native acceptance");
        var network = definitions.Single(item => item.Id == "06");
        check(network.Criteria.Count(item => item.EvidenceTask == "WIN-06K") == 1 &&
            network.Criteria.Count(item => item.EvidenceTask == "NET-06-CONFIG-IMPLEMENTATION-01") == 1 &&
            network.Criteria.Count(item => item.EvidenceTask == "NET-06-OWNERSHIP-IMPLEMENTATION-01") == 1 &&
            ModuleDeliveryProgress.Calculate(network) is { DeliveredCriteria: 8, TotalCriteria: 8,
                State: ModuleDeliveryState.Complete, Validation: ModulePlatformValidation.WindowsPartial },
            "Scoped endpoint ownership and network declarations complete implementation, not native acceptance");

        var followupSlices = new (string Module, string Evidence)[]
        {
            ("02", "WIN-02D"), ("03", "WIN-03N"), ("04", "WIN-04K"),
            ("06", "WIN-06H"), ("08", "WIN-08E"), ("09", "WIN-09I"),
            ("10", "WIN-10F"),
            ("04", "MOD-G04")
        };
        check(followupSlices.All(slice => definitions.Single(module => module.Id == slice.Module) is { } definition &&
            definition.Criteria.Count(criterion => criterion.EvidenceTask == slice.Evidence) == 1 &&
            (slice.Module is "02" or "03" or "04" or "06" || definition.Criteria.Any(criterion => criterion.EvidenceTask is null)) &&
            definition.Validation != ModulePlatformValidation.WindowsComplete),
            "New implementation criteria cite exact evidence without closing Windows gates");

        var configuration = definitions.Single(item => item.Id == "13");
        check(configuration.Criteria.Count(item => item.EvidenceTask == "APP-13D") == 1 &&
            configuration.Criteria.Count(item => item.EvidenceTask == "M10B-01") == 1 &&
            ModuleDeliveryProgress.Calculate(configuration) is { DeliveredCriteria: 6, TotalCriteria: 6,
                State: ModuleDeliveryState.Complete, Validation: ModulePlatformValidation.WindowsPartial },
            "Scoped configuration discovery completes the module rubric without claiming full Windows acceptance");

        var certificates = definitions.Single(item => item.Id == "17");
        var appHealth = definitions.Single(item => item.Id == "32");
        check(certificates.Criteria.Count(criterion => criterion.EvidenceTask == "WIN-17-W100-058") == 1 &&
            ModuleDeliveryProgress.Calculate(certificates) is { DeliveredCriteria: 10, TotalCriteria: 10,
                State: ModuleDeliveryState.Complete, Validation: ModulePlatformValidation.WindowsPartial } &&
            certificates.Criteria.Count(criterion => criterion.EvidenceTask == "MOD-G55") == 1 &&
            certificates.Validation == ModulePlatformValidation.WindowsPartial &&
            appHealth.Criteria.Count(criterion => criterion.EvidenceTask == "MOD-G32") == 1 &&
            appHealth.Criteria.Count(criterion => criterion.EvidenceTask == "APP-32E" &&
                criterion.Title.Contains("health checks", StringComparison.Ordinal)) == 1 &&
            ModuleDeliveryProgress.Calculate(appHealth) is { DeliveredCriteria: 5, TotalCriteria: 5,
                State: ModuleDeliveryState.Complete, Validation: ModulePlatformValidation.PortableFixtures },
            "Explicit unchecked PKI scope and portable application-health rubric do not imply live acceptance");

        var software = definitions.Single(item => item.Id == "08");
        var services = definitions.Single(item => item.Id == "09");
        check(software.Criteria.Count(criterion => criterion.EvidenceTask == "MOD-G47") == 1 &&
            software.Criteria.Count(criterion => criterion.EvidenceTask == "WIN-08H") == 1 &&
            ModuleDeliveryProgress.Calculate(software) is { DeliveredCriteria: 6, TotalCriteria: 7,
                State: ModuleDeliveryState.Partial, Validation: ModulePlatformValidation.PortableFixtures } &&
            software.Criteria.Count(criterion => criterion.EvidenceTask == "SW-08-INVENTORY-IMPLEMENTATION-01" &&
                criterion.Title.Contains("MSIX", StringComparison.Ordinal)) == 1 &&
            software.Criteria.Single(criterion => criterion.EvidenceTask is null)
                .Title.Contains("Windows acceptance", StringComparison.Ordinal) &&
            services.Criteria.Count(criterion => criterion.EvidenceTask == "MOD-G09") == 1 &&
            services.Validation == ModulePlatformValidation.WindowsPartial &&
            ModuleDeliveryProgress.Calculate(services).State == ModuleDeliveryState.Partial,
            "Software inventory implementation does not imply Windows acceptance or close the service origin criterion");

        var compliance = definitions.Single(item => item.Id == "40");
        var complianceProgress = ModuleDeliveryProgress.Calculate(compliance);
        check(compliance.Criteria.Count(criterion => criterion.EvidenceTask == "MOD-G40") == 1 &&
            compliance.Criteria.Count(criterion => criterion.EvidenceTask == "MOD-G60") == 1 &&
            complianceProgress is { DeliveredCriteria: 4, TotalCriteria: 4, Percent: 100,
                State: ModuleDeliveryState.Complete, Validation: ModulePlatformValidation.PortableFixtures },
            "Completing portable policy analysis and report criteria does not change the platform grade");

        var database = definitions.Single(item => item.Id == "14");
        var dependency = definitions.Single(item => item.Id == "15");
        check(database.Criteria.Count(item => item.EvidenceTask == "MOD-G52") == 1 &&
            database.Criteria.Count(item => item.EvidenceTask == "MOD-H41B") == 1 &&
            database.Criteria.Count(item => item.EvidenceTask == "APP-14G") == 1 &&
            database.Criteria.Count(item => item.EvidenceTask == "DB-14-METADATA-IMPLEMENTATION-01") == 1 &&
            database.Criteria.Count(item => item.EvidenceTask is null) == 1 &&
            dependency.Criteria.Count(item => item.EvidenceTask == "MOD-G15") == 1 &&
            dependency.Criteria.Count(item => item.EvidenceTask == "MOD-H43") == 1 &&
            dependency.Criteria.Count(item => item.EvidenceTask == "APP-15H") == 1 &&
            ModuleDeliveryProgress.Calculate(database) is { DeliveredCriteria: 6, TotalCriteria: 7,
                State: ModuleDeliveryState.Partial, Validation: ModulePlatformValidation.PortableFixtures } &&
            dependency.Criteria.Count(item => item.EvidenceTask == "MOD15-SBOM-PRODUCT-07") == 1 &&
            ModuleDeliveryProgress.Calculate(dependency) is { DeliveredCriteria: 6, TotalCriteria: 6,
                State: ModuleDeliveryState.Complete, Validation: ModulePlatformValidation.PortableFixtures },
            "The bounded SBOM implementation closes dependency delivery without claiming native source or database acceptance");

        var drift = definitions.Single(item => item.Id == "36");
        check(drift.Criteria.Count(item => item.EvidenceTask == "MOD-G36") == 1 &&
            drift.Criteria.Count(item => item.EvidenceTask == "MOD-H58C") == 1 &&
            ModuleDeliveryProgress.Calculate(drift) is { DeliveredCriteria: 5, TotalCriteria: 5,
                State: ModuleDeliveryState.Complete, Validation: ModulePlatformValidation.PortableFixtures },
            "Explicit canonical policy evidence completes the portable drift rubric without promoting platform coverage");

        var remoteAccess = definitions.Single(item => item.Id == "27");
        check(remoteAccess.Criteria.Count(item => item.EvidenceTask == "MOD-G27") == 1 &&
            remoteAccess.Criteria.Count(item => item.EvidenceTask == "WIN-27B") == 1 &&
            ModuleDeliveryProgress.Calculate(remoteAccess) is { DeliveredCriteria: 4, TotalCriteria: 4,
                State: ModuleDeliveryState.Complete, Validation: ModulePlatformValidation.WindowsPartial } &&
            remoteAccess.Criteria.Count(item => item.EvidenceTask == "WIN-27-WINRM-LOCAL-01" &&
                item.Title.Contains("WinRM", StringComparison.Ordinal)) == 1,
            "Explicit local WinRM configuration completes implementation without proving remote reachability or full Windows acceptance");

        var execution = definitions.Single(item => item.Id == "01");
        check(execution.Criteria.Count(item => item.EvidenceTask == "MOD-G41") == 1 &&
            execution.Criteria.Count(item => item.EvidenceTask == "WIN-01-LOCAL-CONTEXT-01") == 1 &&
            execution.Criteria.Count(item => item.EvidenceTask == "WIN-01-ASINVOKER-02") == 1 &&
            execution.Criteria.Count(item => item.EvidenceTask == "WIN-01-PRIVILEGE-01") == 1 &&
            ModuleDeliveryProgress.Calculate(execution) is { DeliveredCriteria: 6, TotalCriteria: 6,
                State: ModuleDeliveryState.Complete, Validation: ModulePlatformValidation.WindowsPartial },
            "Execution-context implementation is complete without claiming full native acceptance");

        var tasks = definitions.Single(item => item.Id == "20");
        var time = definitions.Single(item => item.Id == "38");
        check(tasks.Criteria.Count(item => item.EvidenceTask == "MOD-G57") == 1 &&
            tasks.Criteria.Count(item => item.EvidenceTask == "WIN-20G") == 1 &&
            tasks.Criteria.Count(item => item.EvidenceTask == "WIN-20H") == 1 &&
            tasks.Criteria.Count(item => item.EvidenceTask == "WIN-20-FOLDER-NATIVE-01") == 1 &&
            ModuleDeliveryProgress.Calculate(tasks) is { DeliveredCriteria: 5, TotalCriteria: 5,
                State: ModuleDeliveryState.Complete, Validation: ModulePlatformValidation.WindowsPartial } &&
            time.Criteria.Count(item => item.EvidenceTask == "MOD-G38") == 1 &&
            ModuleDeliveryProgress.Calculate(time) is { DeliveredCriteria: 6, TotalCriteria: 6,
                State: ModuleDeliveryState.Complete, Validation: ModulePlatformValidation.WindowsPartial },
            "Exact Windows fixture evidence remains scoped after portable reference-offset delivery");

        var firewall = definitions.Single(item => item.Id == "07");
        var logs = definitions.Single(item => item.Id == "16");
        var containers = definitions.Single(item => item.Id == "29");
        check(firewall.Criteria.Count(item => item.EvidenceTask == "MOD-G46") == 1 &&
            firewall.Criteria.Count(item => item.EvidenceTask == "MOD-H34") == 1 &&
            firewall.Criteria.Count(item => item.EvidenceTask == "WIN-07C") == 1 &&
            firewall.Criteria.Count(item => item.EvidenceTask == "WIN-07D") == 1 &&
            firewall.Criteria.Count(item => item.EvidenceTask == "WIN-07E") == 1 &&
            ModuleDeliveryProgress.Calculate(firewall) is { DeliveredCriteria: 5, TotalCriteria: 5,
                State: ModuleDeliveryState.Complete, Validation: ModulePlatformValidation.WindowsPartial } &&
            logs.Criteria.Count(item => item.EvidenceTask == "MOD-G54") == 1 &&
            logs.Criteria.Count(item => item.EvidenceTask == "MOD-H09C") == 1 &&
            logs.Criteria.Count(item => item.EvidenceTask == "MOD-H08") == 1 &&
            logs.Criteria.Count(item => item.EvidenceTask == "MOD-H07C") == 1 &&
            ModuleDeliveryProgress.Calculate(logs) is { DeliveredCriteria: 7, TotalCriteria: 8,
                State: ModuleDeliveryState.Partial, Validation: ModulePlatformValidation.PortableFixtures } &&
            containers.Criteria.Count(item => item.EvidenceTask == "MOD-G58") == 1 &&
            containers.Criteria.Count(item => item.EvidenceTask == "WIN-29-DOCKER-LOCAL-01") == 2 &&
            containers.Criteria.Count(item => item.EvidenceTask == "CT-29-METADATA-IMPLEMENTATION-01") == 1 &&
            ModuleDeliveryProgress.Calculate(containers) is { DeliveredCriteria: 4, TotalCriteria: 4,
                State: ModuleDeliveryState.Complete, Validation: ModulePlatformValidation.NotVerified },
            "Exact boundary fixtures credit only verified defensive criteria, with scoped rather than full firewall Windows coverage");

        var backup = definitions.Single(item => item.Id == "30");
        check(backup.Criteria.Count(item => item.EvidenceTask == "MOD-H26B") == 1 &&
            ModuleDeliveryProgress.Calculate(backup) is { DeliveredCriteria: 4, TotalCriteria: 4,
                State: ModuleDeliveryState.Complete, Validation: ModulePlatformValidation.WindowsPartial },
            "Scoped hosted backup metadata completes the rubric but does not confer full Windows verification");

        var eventLog = definitions.Single(item => item.Id == "18");
        check(eventLog.Criteria.Count(criterion => criterion.EvidenceTask == "MOD-G56") == 1 &&
            eventLog.Criteria.Count(criterion => criterion.EvidenceTask == "MOD-H13") == 1 &&
            eventLog.Criteria.Count(criterion => criterion.EvidenceTask == "MODULE-18AB") == 1 &&
            eventLog.Criteria.Count(criterion => criterion.EvidenceTask == "MODULE-18AC") == 1 &&
            eventLog.Criteria.Count(criterion => criterion.EvidenceTask == "WIN-18-UTC" &&
                criterion.Title.Contains("authorized Application channel", StringComparison.Ordinal)) == 1 &&
            ModuleDeliveryProgress.Calculate(eventLog) is { DeliveredCriteria: 5, TotalCriteria: 5, Percent: 100,
                State: ModuleDeliveryState.Complete, Validation: ModulePlatformValidation.WindowsPartial },
            "Explicit authorized live reader completes the event-log rubric without promoting Windows acceptance");

        var fileSystem = definitions.Single(item => item.Id == "19");
        var securityPosture = definitions.Single(item => item.Id == "22");
        var drivers = definitions.Single(item => item.Id == "26");
        check(fileSystem.Criteria.Count(item => item.EvidenceTask == "WIN-19-IDENTITY-CLI-01") == 1 &&
            ModuleDeliveryProgress.Calculate(fileSystem) is { DeliveredCriteria: 7, TotalCriteria: 7,
                State: ModuleDeliveryState.Complete, Validation: ModulePlatformValidation.WindowsPartial } &&
            fileSystem.Criteria.Count(item => item.EvidenceTask == "WIN-19-HASH-PAIR-01" &&
                item.Title.Contains("hashing", StringComparison.Ordinal)) == 1,
            "Independent exact-file metadata, hash and parser delivery completes implementation without full Windows acceptance");
        check(securityPosture.Criteria.Count(item => item.EvidenceTask == "WIN-22-POSTURE-NATIVE-01") == 3 &&
            ModuleDeliveryProgress.Calculate(securityPosture) is { DeliveredCriteria: 4, TotalCriteria: 4,
                State: ModuleDeliveryState.Complete, Validation: ModulePlatformValidation.WindowsPartial } &&
            drivers.Criteria.Count(item => item.EvidenceTask == "WIN-26-PNP-IDENTITY-01") == 1 &&
            drivers.Criteria.Count(item => item.EvidenceTask == "WIN-26-SIGNER-NATIVE-01") == 1 &&
            ModuleDeliveryProgress.Calculate(drivers) is { DeliveredCriteria: 4, TotalCriteria: 4,
                State: ModuleDeliveryState.Complete, Validation: ModulePlatformValidation.WindowsPartial },
            "Security and driver implementation evidence does not establish full native acceptance");

        check(services.Criteria.Count(item => item.EvidenceTask == "MOD-H36B") == 1 &&
            ModuleDeliveryProgress.Calculate(services) is { DeliveredCriteria: 8, TotalCriteria: 9,
                State: ModuleDeliveryState.Partial, Validation: ModulePlatformValidation.WindowsPartial },
            "Portable scoped service declarations leave origin and native access coverage open");

        var processes = definitions.Single(item => item.Id == "10");
        check(processes.Criteria.Count(item => item.EvidenceTask == "MOD-H38C") == 1 &&
            processes.Criteria.Count(item => item.EvidenceTask == "PROC-10-IDENTITY-IMPLEMENTATION-01") == 1 &&
            processes.Criteria.Count(item => item.EvidenceTask is null) == 1 &&
            ModuleDeliveryProgress.Calculate(processes) is { DeliveredCriteria: 7, TotalCriteria: 8,
                State: ModuleDeliveryState.Partial, Validation: ModulePlatformValidation.WindowsPartial },
            "One approved process identity does not establish native endpoints, ETW or broader process access");

        var os = definitions.Single(item => item.Id == "02");
        check(os.Criteria.Count(item => item.EvidenceTask == "MOD-H29B") == 1 &&
            os.Criteria.Count(item => item.EvidenceTask == "WIN-02-IDENTITY-INTEGRATION-01") == 1 &&
            os.Criteria.Count(item => item.EvidenceTask == "WIN-02-POSTURE-INTEGRATION-01") == 1 &&
            ModuleDeliveryProgress.Calculate(os) is { DeliveredCriteria: 7, TotalCriteria: 7,
                State: ModuleDeliveryState.Complete, Validation: ModulePlatformValidation.WindowsPartial },
            "Scoped OS identity and posture implementation is complete without claiming full Windows acceptance");

        var localGroups = definitions.Single(item => item.Id == "05");
        check(localGroups.Criteria.Count(item => item.EvidenceTask == "WIN-05B") == 1 &&
            localGroups.Criteria.Count(item => item.EvidenceTask == "WIN-05C") == 1 &&
            localGroups.Criteria.Count(item => item.EvidenceTask == "MOD-H32B") == 1 &&
            localGroups.Criteria.Count(item => item.EvidenceTask == "WIN-05D") == 1 &&
            ModuleDeliveryProgress.Calculate(localGroups) is { DeliveredCriteria: 5, TotalCriteria: 5,
                State: ModuleDeliveryState.Complete, Validation: ModulePlatformValidation.WindowsPartial },
            "Supplied offline account, policy and session evidence completes the rubric but does not extend Windows validation");

        var iis = definitions.Single(item => item.Id == "11");
        check(iis.Criteria.Count(item => item.EvidenceTask == "MOD-H02B") == 1 &&
            iis.Criteria.Count(item => item.EvidenceTask == "MOD-H03C") == 1 &&
            iis.Criteria.Count(item => item.EvidenceTask == "IIS-11-ACCEPT-01") == 1 &&
            iis.Criteria.Count(item => item.EvidenceTask == "IIS-11-ACCEPT-02") == 1 &&
            ModuleDeliveryProgress.Calculate(iis) is { DeliveredCriteria: 6, TotalCriteria: 7,
                State: ModuleDeliveryState.Partial, Validation: ModulePlatformValidation.WindowsPartial },
            "Scoped effective settings and shared topology do not close runtime and log correlation");

        var startup = definitions.Single(item => item.Id == "21");
        check(startup.Criteria.Count(item => item.EvidenceTask == "MOD-G21") == 1 &&
            startup.Criteria.Count(item => item.EvidenceTask == "MOD-H46") == 1 &&
            ModuleDeliveryProgress.Calculate(startup) is { DeliveredCriteria: 4, TotalCriteria: 4,
                State: ModuleDeliveryState.Complete, Validation: ModulePlatformValidation.WindowsPartial } &&
            startup.Criteria.Count(item => item.EvidenceTask == "WIN-21C" &&
                item.Title.Contains("signer", StringComparison.Ordinal)) == 1,
            "Startup rubric completion retains partial Windows evidence and does not imply execution or signer trust");

        check(sdk.Criteria.Count(item => item.EvidenceTask == "WIN-31F") == 1 &&
            sdk.Criteria.Count(item => item.EvidenceTask == "WIN-31H") == 1 &&
            sdk.Criteria.Count(item => item.EvidenceTask == "APP-31J") == 1 &&
            sdk.Criteria.Count(item => item.EvidenceTask == "APP-31K") == 1 &&
            sdk.Criteria.Count(item => item.EvidenceTask == "APP-31L") == 1 &&
            ModuleDeliveryProgress.Calculate(sdk) is { DeliveredCriteria: 7, TotalCriteria: 7,
                State: ModuleDeliveryState.Complete, Validation: ModulePlatformValidation.WindowsPartial },
            "Scoped supplied runtime evidence completes the rubric but does not establish full native host acceptance");

        check(windowsTime.Criteria.Count(item => item.EvidenceTask == "WIN-38I") == 1 &&
            windowsTime.Criteria.Count(item => item.EvidenceTask == "WIN-38D") == 1 &&
            ModuleDeliveryProgress.Calculate(windowsTime) is { DeliveredCriteria: 6, TotalCriteria: 6,
                State: ModuleDeliveryState.Complete, Validation: ModulePlatformValidation.WindowsPartial },
            "Existing scoped reference offsets do not prove current source or synchronization");

        var update = definitions.Single(item => item.Id == "23");
        check(update.Criteria.Count(item => item.EvidenceTask == "WIN-23C") == 1 &&
            update.Criteria.Count(item => item.EvidenceTask == "WIN-23D") == 1 &&
            update.Criteria.Count(item => item.EvidenceTask == "WIN-23-LOCAL-KB-01") == 1 &&
            ModuleDeliveryProgress.Calculate(update) is { DeliveredCriteria: 4, TotalCriteria: 4,
                State: ModuleDeliveryState.Complete, Validation: ModulePlatformValidation.WindowsPartial },
            "Scoped local CBS inventory and stored WUA history complete the implementation rubric independently of Windows acceptance");

        var shares = definitions.Single(item => item.Id == "24");
        check(shares.Criteria.Count(item => item.EvidenceTask == "MOD-H49") == 1 &&
            shares.Criteria.Count(item => item.EvidenceTask == "WIN-24C") == 1 &&
            shares.Criteria.Count(item => item.EvidenceTask == "WIN-24D") == 1 &&
            ModuleDeliveryProgress.Calculate(shares) is { DeliveredCriteria: 4, TotalCriteria: 4,
                State: ModuleDeliveryState.Complete, Validation: ModulePlatformValidation.WindowsPartial },
            "Supplied share activity completes the module rubric without validating native share permissions or live session inventory");

        var ntfs = definitions.Single(item => item.Id == "25");
        check(ntfs.Criteria.Count(item => item.EvidenceTask == "MOD-H22") == 1 &&
            ntfs.Criteria.Count(item => item.EvidenceTask == "MOD-H23" && item.Title.Contains("effective-access", StringComparison.Ordinal)) == 1 &&
            ModuleDeliveryProgress.Calculate(ntfs) is { DeliveredCriteria: 4, TotalCriteria: 4,
                State: ModuleDeliveryState.Complete, Validation: ModulePlatformValidation.WindowsPartial },
            "Scoped offline ACL estimate completes the NTFS rubric but does not extend hosted Windows evidence");

        var portableCompletion = ModuleDeliveryProgress.Calculate(new(
            definitions[0].Id, ModulePlatformValidation.WindowsPartial,
            new ModuleDeliveryCriterion("Synthetic completed criterion", "FIXTURE-01")));
        check(portableCompletion is
            { State: ModuleDeliveryState.Complete, Validation: ModulePlatformValidation.WindowsPartial },
            "A fully delivered synthetic definition can still have partial Windows validation");

        string firstTitle = definitions[0].Criteria[0].Title;
        definitions[0].Criteria[0] = new("Synthetic caller-side mutation");
        check(ModuleProgressLedger.All[0].Criteria[0].Title == firstTitle,
            "Mutating one caller's criteria snapshot cannot change the static delivery ledger");
    }
}
