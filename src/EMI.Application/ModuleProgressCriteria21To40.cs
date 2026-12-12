namespace EMI.Application;

/// <summary>
/// Operator acceptance slices from Master Plan §2, modules 21–40. An evidence key refers to
/// a verified DEVELOPMENT-STATUS work item covering the stated slice, not the entire module.
/// </summary>
internal static class ModuleProgressCriteria21To40
{
    internal static IReadOnlyList<ModuleDeliveryDefinition> All { get; } = Array.AsReadOnly<ModuleDeliveryDefinition>(
    [
        new("21", ModulePlatformValidation.WindowsPartial,
            new("Inventory names under machine and current-user Run and RunOnce registry keys with scope and access coverage", "WIN-21A"),
            new("Inventory explicitly approved Startup folders and distinguish per-user from machine entries", "MOD-G21"),
            new("Associate startup entries with relevant approved applications, services and scheduled tasks", "MOD-H46"),
            new("Provide approved signer and version metadata with source provenance without executing entries", "WIN-21C")),

        new("22", ModulePlatformValidation.WindowsPartial,
            new("Report selected UAC settings and the registry Secure Boot indicator with explicit unknown and source coverage", "WIN-22A"),
            new("Collect Defender or supported security-provider status, version and signature age without remediation", "WIN-22-POSTURE-NATIVE-01"),
            new("Report supported TPM, BitLocker and VBS posture", "WIN-22-POSTURE-NATIVE-01"),
            new("Distinguish local security policy evidence and unsupported providers across applicable environments", "WIN-22-POSTURE-NATIVE-01")),

        new("23", ModulePlatformValidation.WindowsPartial,
            new("Report selected Windows restart-marker presence by source without starting an update operation", "WIN-23A"),
            new("Inventory installed updates and KB identifiers separately from update history", "WIN-23-LOCAL-KB-01"),
            new("Report update-source policy and last observed success or failure", "WIN-23D"),
            new("Report operating-system servicing support status from supported evidence", "WIN-23C")),

        new("24", ModulePlatformValidation.WindowsPartial,
            new("Enumerate visible local share names and types with bounded results and coverage", "WIN-24A"),
            new("Report approved share paths and descriptions", "WIN-24C"),
            new("Report share ACLs separately from related NTFS ACL references", "MOD-H49"),
            new("Summarize sessions or open files only in an explicitly authorized local scope without remote crawling", "WIN-24D")),

        new("25", ModulePlatformValidation.WindowsPartial,
            new("Read owner and group for approved paths without changing ACLs", "MOD-H20"),
            new("Preserve access allow and deny entries together with explicit and inherited distinctions", "MOD-H21"),
            new("Resolve supported SIDs and preserve unresolved identifiers explicitly", "MOD-H22"),
            new("Calculate requested effective-access estimates with documented limitations", "MOD-H23")),

        new("26", ModulePlatformValidation.WindowsPartial,
            new("Report local driver service names, types and states using read-only service-control metadata", "WIN-26A"),
            new("Inventory associated PnP device identifiers and device classes", "WIN-26-PNP-IDENTITY-01"),
            new("Report installed driver provider, version and date with fixture agreement", "WIN-26-PRESENT"),
            new("Report available signer and package details without installing or updating drivers", "WIN-26-SIGNER-NATIVE-01")),

        new("27", ModulePlatformValidation.WindowsPartial,
            new("Report configured local and Group Policy Remote Desktop settings, configured port and NLA separately", "WIN-27A"),
            new("Correlate firewall associations with independently observed local listener evidence", "WIN-27B"),
            new("Report WinRM listener and authentication metadata and Remote Management roles", "WIN-27-WINRM-LOCAL-01"),
            new("Keep configured, listening and reachable states distinct without contacting remote systems", "MOD-G27")),

        new("28", ModulePlatformValidation.WindowsPartial,
            new("Report Windows-visible processor virtualization capability flags", "WIN-28A"),
            new("Record observed x86 or x64 CPUID hypervisor-presence evidence", "WIN-28B"),
            new("Inventory approved Hyper-V VM state, CPU and RAM plus virtual disk and network associations", "WIN-28-HYPERV-01"),
            new("Report WSL distribution metadata within the approved scope without starting guests", "WIN-28-WSL-REGISTRATION-01")),

        new("29", ModulePlatformValidation.NotVerified,
            new("Report the explicitly authorized local container engine version and daemon access limitations", "WIN-29-DOCKER-LOCAL-01"),
            new("Inventory approved container and image identity metadata and state", "WIN-29-DOCKER-LOCAL-01"),
            new("Report approved ports, mounts, resource limits or usage, and logging-driver metadata", "CT-29-METADATA-IMPLEMENTATION-01"),
            new("Verify unsupported or denied engine access is explicit and no secret environment values or actions are used", "MOD-G58")),

        new("30", ModulePlatformValidation.WindowsPartial,
            new("Inventory approved backup software and service evidence", "MOD-H24"),
            new("Report configured backup schedules and recent observed history", "MOD-H25C"),
            new("Summarize scoped backup-file metadata, age and coverage", "MOD-H26B"),
            new("Preserve existing restore-test evidence separately from file presence without initiating backup or restore", "MOD-H27B")),

        new("31", ModulePlatformValidation.WindowsPartial,
            new("Report the local .NET Framework 4 Full release registry value with conservative version mapping", "WIN-31A"),
            new("Report allowlisted Windows-installer registrations for shared runtimes with registry-view coverage", "WIN-31B"),
            new("Report bounded installer-declared SDK registration versions by architecture without assuming on-disk installation", "WIN-31F"),
            new("Distinguish readable shared-runtime registry scopes with and without valid version labels from unavailable scopes", "WIN-31H"),
            new("Inventory approved machine and current-user environment metadata and allowed PATH entries with source scopes", "APP-31K"),
            new("Identify supported SDKs, tools and unregistered runtime installations", "APP-31L"),
            new("Report approved application-specific overrides without secret values or other-process memory", "APP-31J")),

        new("32", ModulePlatformValidation.PortableFixtures,
            new("Evaluate expected-running status from supplied service evidence and distinguish uncertain or conflicting observations", "ANALYSIS-32A"),
            new("Aggregate supplied expected service states without confusing uncertain evidence with application availability", "ANALYSIS-32B"),
            new("Summarize supplied typed application component outcomes with unknown readiness kept explicit", "ANALYSIS-32C"),
            new("Derive site, pool, service and process health from normalized application evidence", "MOD-G32"),
            new("Correlate error trends and support specifically authorized health checks with timeout and no automatic credentials", "APP-32E")),

        new("33", ModulePlatformValidation.PortableFixtures,
            new("Build a bounded deterministic immutable graph from caller-supplied opaque evidence identities", "ANALYSIS-33A"),
            new("Represent supplied relationship confidence, scope, validation time and ambiguous or unresolved outcomes", "ANALYSIS-33B"),
            new("Correlate application, host, process and configuration evidence from normalized producers", "MOD-H55D"),
            new("Correlate database, package, certificate and diagnostic relationships while preserving their provenance", "APP-33C")),

        new("34", ModulePlatformValidation.PortableFixtures,
            new("Match supplied exact package versions against a supplied dated offline advisory set with explicit uncertainty", "ANALYSIS-34A"),
            new("Evaluate supported affected-version ranges and confidence from the advisory dataset", "MOD-H56"),
            new("Present advisory identifier, severity, source and appropriate remediation guidance", "MOD-H56B"),
            new("Verify the approved advisory refresh workflow preserves authorization, provenance and default offline behavior", "MOD-H56C")),

        new("35", ModulePlatformValidation.PortableFixtures,
            new("Classify bounded normalized disk capacity against explicit thresholds and preserve missing or invalid evidence", "ANALYSIS-35A"),
            new("Summarize scoped fixed-volume capacity assessments without emitting volume identity", "ANALYSIS-35C"),
            new("Assess available memory using matching normalized OS-usable and available measurements", "ANALYSIS-35D"),
            new("Evaluate fixed-volume and memory observation freshness against an explicit time policy", "ANALYSIS-35G"),
            new("Report CPU, RAM and disk performance or saturation within supported units and time windows", "ANALYSIS-35H"),
            new("Combine service and event trends with health coverage without assuming unavailable evidence is healthy", "MOD-H57")),

        new("36", ModulePlatformValidation.PortableFixtures,
            new("Distinguish module coverage limitations before interpreting observations as comparable changes", "REPORT-36A"),
            new("Compare explicitly selected stable fields with missing and ambiguous evidence kept separate", "REPORT-39B"),
            new("Summarize confirmed and uncertain stable-field changes without copying original field values", "REPORT-36C"),
            new("Provide approved canonical drift for additional entity and configuration types", "MOD-G36"),
            new("Compare authorized policy and allowed configuration changes without retaining protected values", "MOD-H58C")),

        new("37", ModulePlatformValidation.WindowsPartial,
            new("Report the observed Windows edition SKU without collecting product keys", "WIN-37A"),
            new("Report approved product activation and licensing metadata separately from edition", "WIN-37-ACTIVATION-NATIVE-01"),
            new("Present supplied entitlement evidence and visible expiry metadata without claiming legal compliance", "MOD-H59C")),

        new("38", ModulePlatformValidation.WindowsPartial,
            new("Report locally configured Windows Time mode, peers and client settings with explicit coverage", "WIN-38A"),
            new("Derive local time and offset from one UTC instant, with skipped and repeated wall-hour coverage in fixtures", "WIN-38C"),
            new("Derive daylight-saving state from the captured UTC instant and local zone rules without inferring synchronization", "WIN-38D"),
            new("Verify local time, UTC time and timezone correspondence across supported Windows configurations", "MOD-G38"),
            new("Report actual synchronization status, source and last successful sync separately from configuration", "MOD-H60B"),
            new("Report existing offset evidence without initiating synchronization or unapproved network requests", "WIN-38I")),

        new("39", ModulePlatformValidation.WindowsPartial,
            new("Check declared machine identity confirmation, supported schema compatibility and planned scope", "REPORT-39A"),
            new("Load bounded snapshot bytes whose integrity was checked against the supplied report bundle", "REPORT-39D"),
            new("Compare verified stable OS and service configuration evidence with classification and failure attribution", "REPORT-39E"),
            new("Expose verified comparison JSON through a read-only command", "REPORT-39F"),
            new("Support approved schema migration with explicit compatibility boundaries", "REPORT-39T"),
            new("Match additional supported entities and export deltas while distinguishing unknown from removed evidence", "REPORT-39S")),

        new("40", ModulePlatformValidation.PortableFixtures,
            new("Evaluate an explicit required-module coverage rule without interpreting unavailable evidence as compliant", "ANALYSIS-40A"),
            new("Evaluate a supplied versioned rule set with applicability and waived exceptions over module coverage", "ANALYSIS-40C"),
            new("Evaluate organization-defined evidence rules beyond required-module coverage with applicability and uncertainty", "MOD-G40"),
            new("Report scoped policy evidence and exceptions without remediation or certification", "MOD-G60"))
    ]);
}
