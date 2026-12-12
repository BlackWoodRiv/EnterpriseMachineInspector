# Project status

Ledger snapshot **2026-12-12 UTC** · SHA-256 `340eac506deabf4a29bf44edf5720d255a523076ee7277547c83f8d88033c924`

**Implementation coverage: 226/232 criteria (97.4%).**
Modules: 34 complete, 6 partial, 0 not started, out of 40.
Platform evidence: 0 full Windows, 28 scoped Windows, 11 portable fixtures, 1 not verified.

This is the ratio of evidenced implementation criteria to all criteria in the console ledger, not a time estimate, release score, or claim that all 40 modules can scan live systems. Per-module percentages are rounded down to match the console. An absent evidence key means the criterion remains open; a green smoke test does not close an entire module.

Sources: [Master Plan](../EMI-MASTER-PLAN-v1.0.0.md), [open tasks, blockers and exact verification](../DEVELOPMENT-STATUS.md#parallel-implementation-queue), [hosted verification and remaining release gates](module-validation-evidence.md), and [CI workflow audit](ci-workflow-audit.md).

## Roadmap at a glance

| Plan phases | In use now | Still open |
| --- | --- | --- |
| P00–P02: planning, foundation, execution | Master Plan, modular CLI, private output, scope preview and selected consent/ACL checks | Remaining permission matrix, resource budgets and security acceptance |
| P03–P07: local inventory and processes | Selected Windows, hardware, volume, network, software, service and process metadata | Broader device/storage, local identity, network policy and timed performance coverage |
| P08–P13: application, diagnostics and analysis | Safe normalized fixture analyses and selected live local collectors | Live IIS/database adapters and authorization, broader diagnostics and enterprise acceptance |
| P14: reports and comparison | Offline HTML, versioned JSON, limited CSV/text/NDJSON/XLSX exports, integrity and stable-field comparison | Broader snapshot and export interoperability; desktop Excel and assistive-technology checks |
| P15: enterprise release | Hosted package smoke and candidate evidence helpers | Full Windows/privilege matrix, performance, signing, release/operator acceptance |

## Module progress

| ID | Module | Criteria | Implementation | Platform evidence |
| --- | --- | ---: | --- | --- |
| 01 | [Execution context](#module-01) | 6/6 (100%) | Complete | Scoped Windows |
| 02 | [Operating system](#module-02) | 7/7 (100%) | Complete | Scoped Windows |
| 03 | [Hardware](#module-03) | 12/12 (100%) | Complete | Scoped Windows |
| 04 | [Storage](#module-04) | 9/9 (100%) | Complete | Scoped Windows |
| 05 | [Windows users and groups](#module-05) | 5/5 (100%) | Complete | Scoped Windows |
| 06 | [Network infrastructure](#module-06) | 8/8 (100%) | Complete | Scoped Windows |
| 07 | [Windows Firewall](#module-07) | 5/5 (100%) | Complete | Scoped Windows |
| 08 | [Installed software](#module-08) | 6/7 (85%) | Partial | Portable fixtures |
| 09 | [Windows services](#module-09) | 8/9 (88%) | Partial | Scoped Windows |
| 10 | [Processes and performance](#module-10) | 7/8 (87%) | Partial | Scoped Windows |
| 11 | [IIS infrastructure](#module-11) | 6/7 (85%) | Partial | Scoped Windows |
| 12 | [Application discovery](#module-12) | 5/5 (100%) | Complete | Portable fixtures |
| 13 | [Application configuration](#module-13) | 6/6 (100%) | Complete | Scoped Windows |
| 14 | [Databases](#module-14) | 6/7 (85%) | Partial | Portable fixtures |
| 15 | [Dependencies and packages](#module-15) | 6/6 (100%) | Complete | Portable fixtures |
| 16 | [Application logs](#module-16) | 7/8 (87%) | Partial | Portable fixtures |
| 17 | [Certificates and PKI](#module-17) | 10/10 (100%) | Complete | Scoped Windows |
| 18 | [Windows event logs](#module-18) | 5/5 (100%) | Complete | Scoped Windows |
| 19 | [File system](#module-19) | 7/7 (100%) | Complete | Scoped Windows |
| 20 | [Scheduled tasks](#module-20) | 5/5 (100%) | Complete | Scoped Windows |
| 21 | [Startup](#module-21) | 4/4 (100%) | Complete | Scoped Windows |
| 22 | [Security posture](#module-22) | 4/4 (100%) | Complete | Scoped Windows |
| 23 | [Windows Update](#module-23) | 4/4 (100%) | Complete | Scoped Windows |
| 24 | [Shared folders](#module-24) | 4/4 (100%) | Complete | Scoped Windows |
| 25 | [NTFS permissions](#module-25) | 4/4 (100%) | Complete | Scoped Windows |
| 26 | [Drivers](#module-26) | 4/4 (100%) | Complete | Scoped Windows |
| 27 | [Remote access](#module-27) | 4/4 (100%) | Complete | Scoped Windows |
| 28 | [Virtualization](#module-28) | 4/4 (100%) | Complete | Scoped Windows |
| 29 | [Containers](#module-29) | 4/4 (100%) | Complete | Not verified |
| 30 | [Backup](#module-30) | 4/4 (100%) | Complete | Scoped Windows |
| 31 | [Environment](#module-31) | 7/7 (100%) | Complete | Scoped Windows |
| 32 | [Application health](#module-32) | 5/5 (100%) | Complete | Portable fixtures |
| 33 | [Dependency graph](#module-33) | 4/4 (100%) | Complete | Portable fixtures |
| 34 | [Vulnerabilities](#module-34) | 4/4 (100%) | Complete | Portable fixtures |
| 35 | [System health](#module-35) | 6/6 (100%) | Complete | Portable fixtures |
| 36 | [Configuration drift](#module-36) | 5/5 (100%) | Complete | Portable fixtures |
| 37 | [Licenses](#module-37) | 3/3 (100%) | Complete | Scoped Windows |
| 38 | [Time synchronization](#module-38) | 6/6 (100%) | Complete | Scoped Windows |
| 39 | [Report comparison](#module-39) | 6/6 (100%) | Complete | Scoped Windows |
| 40 | [Compliance](#module-40) | 4/4 (100%) | Complete | Portable fixtures |

## Criteria by module

### Module 01

**Execution context** · Scoped Windows

- Delivered (WIN-01A): Report token elevation type and integrity label, preserving unavailable evidence.
- Delivered (WIN-01B): Report bounded read-only capability observations for the registry, SCM, and machine root store.
- Delivered (WIN-01-ASINVOKER-02): Document and verify normal versus elevated and service-account execution with no automatic elevation.
- Delivered (WIN-01-LOCAL-CONTEXT-01): Report allowed machine and account context, session, architecture, locale, and timezone.
- Delivered (WIN-01-PRIVILEGE-01): Show available and enabled privileges and output ACL context.
- Delivered (MOD-G41): Distinguish permission denial, unavailable platform capability, and required consent for supported collectors.

### Module 02

**Operating system** · Scoped Windows

- Delivered (WIN-02A): Report baseline OS identity, architecture, reported install date, and inferred boot time.
- Delivered (WIN-02B): Report observed BIOS or UEFI boot mode without guessing an unknown mode.
- Delivered (WIN-02D): Report registry numeric build and revision coverage independently of live OS version.
- Delivered (MOD-H28): Cross-check build and architecture and distinguish upgrade-reported installation date from an original install date.
- Delivered (WIN-02-IDENTITY-INTEGRATION-01): Report supported servicing lifecycle, activation metadata, and current device or domain join state.
- Delivered (MOD-H29B): Report applicable runtime and SDK, feature and role, regional, and system settings inventory.
- Delivered (WIN-02-POSTURE-INTEGRATION-01): Report OS security, update history, virtualization, and recovery evidence with source limitations.

### Module 03

**Hardware** · Scoped Windows

- Delivered (WIN-03A): Report selected system board and firmware labels with provenance and missing evidence.
- Delivered (WIN-03B): Read processor model and vendor labels for processor zero.
- Delivered (WIN-03C): Distinguish installed physical bytes from OS-usable RAM.
- Delivered (WIN-03N): Compare coherent installed and usable RAM samples without inferring the cause of the difference.
- Delivered (WIN-03D): Distinguish process-visible CPU count from Windows active processor and group counts.
- Delivered (WIN-03F): Report the Windows process memory page size in bytes with source context.
- Delivered (WIN-03G): Report native virtual-memory allocation granularity independently of page size.
- Delivered (WIN-03I): Report bounded physical-core and topology logical counts without exposing processor affinity masks.
- Delivered (WIN-03K): Aggregate observed cache line-size range and distinct known types by cache level.
- Delivered (WIN-03-CPU-DIMM-NATIVE-01): Inventory physical CPU topology, cache, clocks, and memory modules.
- Delivered (WIN-03-COMPONENTS-01): Inventory GPUs and display, device, battery, sensor, and TPM evidence with unknowns preserved.
- Delivered (WIN-03-DISK-INVENTORY-01): Inventory physical disks and distinguish them from virtual devices without treating unsupported sensors as zero.

### Module 04

**Storage** · Scoped Windows

- Delivered (WIN-04A): Report fixed-volume GUID identity, label, and free or used capacity with source context.
- Delivered (WIN-04B): Bound the drive-letter sample and distinguish complete, truncated, and inaccessible enumeration.
- Delivered (WIN-04F): Report selected basic file-system feature flags for fixed volumes with explicit unreadable evidence.
- Delivered (WIN-04K): Calculate reported allocation-unit bytes for supported sampled fixed roots with independent availability.
- Delivered (WIN-04-BACKING-01): Inventory physical disks, partition layout, and physical-to-volume associations.
- Delivered (WIN-04-MOUNT-INVENTORY-01): Discover mount-only and other supported volume types, with coverage by type.
- Delivered (MOD-G04): Expose free bytes, GiB, and percentage separately; preserve missing and inconsistent capacity.
- Delivered (WIN-04-POSTURE-02): Report applicable filesystem, online state and BitLocker metadata.
- Delivered (WIN-04-ACTIVITY-01): Report bounded optional storage performance and existing snapshot metadata without creating snapshots.

### Module 05

**Windows users and groups** · Scoped Windows

- Delivered (WIN-05A): Return bounded visible local group names with classification and explicit coverage.
- Delivered (MOD-H32B): Report local users and distinguish disabled, locked and unknown logon evidence.
- Delivered (WIN-05B): Resolve supported group membership by SID and preserve unresolved SIDs and nested-coverage limits.
- Delivered (WIN-05D): Report authorized local and RDP session evidence.
- Delivered (WIN-05C): Report read-only account-policy metadata, without collecting credentials.

### Module 06

**Network infrastructure** · Scoped Windows

- Delivered (WIN-06A): Report passive local interface and IP configuration, preserving address families and per-adapter coverage.
- Delivered (WIN-06B): Report IPv4 interface index, MTU, and DHCP state where supported.
- Delivered (WIN-06C): Report IPv6 interface index and MTU with independent coverage.
- Delivered (WIN-06F): Count observed local unicast families, adapter states and incomplete addressing coverage.
- Delivered (WIN-06H): Separate observed DHCP modes and unavailable local IPv4 properties in the bounded adapter sample.
- Delivered (WIN-06K): Report additional interface identity, protocol configuration, routes and neighbor evidence with source limitations.
- Delivered (NET-06-OWNERSHIP-IMPLEMENTATION-01): Report authorized local TCP and UDP endpoint ownership, distinguishing wildcard, loopback and remote peers.
- Delivered (NET-06-CONFIG-IMPLEMENTATION-01): Report optional local proxy, VPN, and remote-access configuration with an explicit read scope.

### Module 07

**Windows Firewall** · Scoped Windows

- Delivered (MOD-H34): Report effective Domain, Private, and Public firewall profiles and their policy provenance.
- Delivered (WIN-07C): Join rules with applicable address, port, application, service, and protocol filters.
- Delivered (WIN-07D): Distinguish local and effective stores and preserve group-policy and filter coverage gaps.
- Delivered (WIN-07E): Keep supported third-party policy evidence separate and never equate allow rules with actual exposure.
- Delivered (MOD-G46): Apply the no-modification requirement in an authorized Windows fixture.

### Module 08

**Installed software** · Portable fixtures

- Delivered (WIN-08A): Read bounded machine and current-user uninstall registry display inventory with source coverage.
- Delivered (WIN-08C): Report bounded registration date declarations without asserting a first-install date.
- Delivered (WIN-08E): Distinguish blank, valid and unavailable uninstall-registry date declarations by view.
- Delivered (SW-08-INVENTORY-IMPLEMENTATION-01): Add supported MSIX/AppX, Windows feature and approved portable-application inventory.
- Delivered (WIN-08H): Distinguish application and runtime architectures, package identities, and non-registry runtime coverage.
- Delivered (MOD-G47): Preserve unresolved duplicates and unavailable installation dates without asserting that installed software is running.
- Open: Verify broader read-only sources, provenance and permissions in Windows acceptance fixtures.

### Module 09

**Windows services** · Scoped Windows

- Delivered (WIN-09A): Enumerate visible Win32 services and report observed state and process ID through SCM.
- Delivered (WIN-09B): Report bounded SCM start mode separately from observed runtime state.
- Delivered (WIN-09C): Read the delayed-start flag for visible automatic services.
- Delivered (WIN-09E2): Distinguish observed dedicated and shared SCM service hosting; preserve unknown flags.
- Delivered (WIN-09H): Summarize configured start-mode coverage separately for running, stopped and other observed states.
- Delivered (WIN-09I): Summarize service PID availability without treating stopped, transitional or unknown states as reliable PIDs.
- Delivered (MOD-H36B): Report service relationships, triggers, recovery settings, and permitted configuration and binary metadata.
- Delivered (MOD-G09): Preserve shared process ownership without inventing per-service CPU or RAM attribution.
- Open: Classify service origins with provenance and verify read-only enumeration across access scopes.

### Module 10

**Processes and performance** · Scoped Windows

- Delivered (WIN-10A): Report a bounded local process identity and memory snapshot.
- Delivered (WIN-10B): Report cumulative CPU time with units and an independent availability status.
- Delivered (WIN-10D): Classify finite cumulative CPU-time evidence counts separately from denial and uncertainty.
- Delivered (WIN-10F): Report thread count and explicit coverage for bounded local process snapshots without recording stacks.
- Delivered (MOD-H37): Verify PID reuse and short-lived process handling with bounded, monotonic sampling.
- Delivered (MOD-H38C): Calculate timed CPU and I/O deltas without conflating totals, rates or physical disk I/O.
- Open: Relate optional authorized endpoint and ETW evidence to supported processes with missing-event coverage.
- Delivered (PROC-10-IDENTITY-IMPLEMENTATION-01): Report permitted additional process identity and ownership metadata without claiming inaccessible data.

### Module 11

**IIS infrastructure** · Scoped Windows

- Delivered (IIS-11A): Summarize synthetic opaque IIS site and app-pool relationship evidence, including missing and duplicate claims.
- Delivered (IIS-11B): Evaluate expected pool assignments without turning missing or ambiguous evidence into readiness.
- Delivered (IIS-11-ACCEPT-01): Inventory installed IIS server and effective configuration using authorized read-only access.
- Delivered (MOD-H02B): Inventory sites, applications, virtual directories, and their paths and binding provenance within permission scope.
- Delivered (MOD-H03C): Report configured pools, worker relationships, recycling and runtime state separately.
- Delivered (IIS-11-ACCEPT-02): Verify shared configuration, independent virtual directories and SNI bindings on disposable IIS fixtures.
- Open: Correlate authorized logging and runtime evidence without activating IIS or contacting endpoints.

### Module 12

**Application discovery** · Portable fixtures

- Delivered (APP-12A): Infer bounded application hosting hints from normalized signals without claiming discovery.
- Delivered (APP-12-ROOT-NATIVE-01): Discover and deduplicate only approved application roots and preserve multiple applications in one root.
- Delivered (APP-12G): Classify supported published or source-present technologies using static deployment evidence.
- Delivered (APP-12H): Report supported application identity, architecture, hosting and runtime metadata without loading executable code.
- Delivered (APP-12K): Verify publish-only, single-file, obfuscated and unavailable evidence cases in target fixtures.

### Module 13

**Application configuration** · Scoped Windows

- Delivered (APP-13A): Resolve synthetic configuration presence and precedence evidence without reading names or values.
- Delivered (APP-13D): Aggregate bounded normalized configuration outcomes without using setting names, values, or files.
- Delivered (M10B-01): Identify supported configuration sources within authorized roots and preserve source ownership.
- Delivered (APP-13L): Parse approved formats with bounded safe handling and preserve provenance and override chains.
- Delivered (APP-13I): Distinguish configured, inferred, verified and unavailable values with limited resolution of substitutions.
- Delivered (APP-13H): Verify sensitive-value exclusion and authorized export behavior across fixtures.

### Module 14

**Databases** · Portable fixtures

- Delivered (APP-14A): Classify explicit normalized provider identifiers without claiming a deployed or reachable engine.
- Delivered (APP-14B): Summarize supported, unknown and absent provider hints without returning raw identifiers.
- Delivered (MOD-H41B): Parse authorized passive connection metadata across the specified provider cases while keeping credentials excluded.
- Delivered (DB-14-METADATA-IMPLEMENTATION-01): Inventory approved local engine, instance and database-file metadata and relate it to application evidence.
- Open: Verify explicit approval gates, failure distinctions and read-only catalog adapters for required disposable engines.
- Delivered (MOD-G52): Preserve backup and health coverage, measurement windows, and cancellation without assuming missing evidence is zero.
- Delivered (APP-14G): Verify database coverage, authorized metadata output and relationship accuracy without touching user data.

### Module 15

**Dependencies and packages** · Portable fixtures

- Delivered (APP-15A): Summarize normalized opaque package relationships with separate direct, transitive and unknown evidence.
- Delivered (APP-15B): Distinguish inconsistent normalized dependency relationship evidence from valid mixed sources.
- Delivered (MOD-G15): Inspect authorized PE and assembly metadata statically and keep assembly and package versions separate.
- Delivered (MOD-H43): Parse approved NuGet artifacts and distinguish missing and target-specific assets.
- Delivered (APP-15H): Extract supported non-NuGet ecosystem dependencies and preserve incomplete source coverage.
- Delivered (MOD15-SBOM-PRODUCT-07): Produce and validate the chosen SBOM schema with relationship provenance and license coverage.

### Module 16

**Application logs** · Portable fixtures

- Delivered (APP-16A): Aggregate normalized diagnostic severity counters without retaining message payloads.
- Delivered (APP-16B): Summarize normalized counters inside an explicit UTC window.
- Delivered (APP-16F): Distinguish empty, occupied and unobserved evidence in bounded hourly UTC buckets.
- Open: Discover approved configured, framework-specific, and rolled log sources with provenance and consent.
- Delivered (MOD-H07C): Parse supported log formats and rotation, encoding, and archival fixtures within bounds.
- Delivered (MOD-G54): Verify access-denied, locked-file, unsupported-format, and retention-gap behavior without altering sources.
- Delivered (MOD-H08): Correlate authorized records across applications and time windows without implying causality.
- Delivered (MOD-H09C): Verify sensitive payload exclusions and authorized diagnostics outputs.

### Module 17

**Certificates and PKI** · Scoped Windows

- Delivered (WIN-17A): Read selected machine certificate stores and report public fingerprints and validity metadata.
- Delivered (WIN-17B): Report public-key and signature algorithm OIDs without key export.
- Delivered (WIN-17C): Report declared X.509 Key Usage flags from normalized evidence.
- Delivered (WIN-17D): Report declared Extended Key Usage purpose OIDs without trust inference.
- Delivered (WIN-17F): Report the declared X.509 CA flag and optional path length without inferring trust.
- Delivered (WIN-17I): Count observed, missing and unavailable public extension declarations in each sampled store.
- Delivered (WIN-17J): Summarize the duration of public certificate validity intervals independently from current expiry and trust.
- Delivered (WIN-17-W100-058): Cover additional approved stores and preserve the same certificate's distinct store associations.
- Delivered (MOD-G55): Separate expiry from chain trust and preserve explicitly unchecked revocation coverage.
- Delivered (APP-17C): Verify authorized local binding associations and offline behavior without private key access.

### Module 18

**Windows event logs** · Scoped Windows

- Delivered (WIN-18-UTC): Query the authorized Application channel over a 30-day UTC window, with explicit event-level selection.
- Delivered (MODULE-18AB): Use bounded server-side filtering and preserve structured fields when message rendering fails.
- Delivered (MODULE-18AC): Record requested and actual time range, retention coverage and denied channels distinctly.
- Delivered (MOD-H13): Derive bounded source and event trends and correlations without implying causes.
- Delivered (MOD-G56): Verify level exclusion, UTC boundary, channel permissions and no source modification.

### Module 19

**File system** · Scoped Windows

- Delivered (FS-19A): Exercise bounded metadata traversal on synthetic entries with no reparse descent and explicit incomplete coverage.
- Delivered (FS-19B): Read bounded batches of immediate metadata from verified Windows directory handles.
- Delivered (FS-19C): Verify pinned parent-relative traversal, junction refusal and cumulative entry limits on disposable Windows fixtures.
- Delivered (FS-19D): Classify bounded supplied byte-prefix evidence for specified benign file types without opening files.
- Delivered (WIN-19-PROJECT-CONSENT-01): Wire trusted consent and declared root, type, time, depth and byte budgets to the operator workflow.
- Delivered (WIN-19-IDENTITY-CLI-01): Report authorized ACL and file identity metadata without following out-of-scope paths.
- Delivered (WIN-19-HASH-PAIR-01): Verify approved hashing and changed-file races, bounded parsers, and missing or denied evidence handling.

### Module 20

**Scheduled tasks** · Scoped Windows

- Delivered (WIN-20A): Read visible task names and states in the scheduler root and the two fixed Windows folders.
- Delivered (WIN-20-FOLDER-NATIVE-01): Traverse additional authorized task folders within limits and preserve hidden or denied coverage.
- Delivered (WIN-20G): Report enabled state, supported triggers and next/last run and result evidence.
- Delivered (WIN-20H): Report allowed principal, action, settings and ownership metadata without executing tasks.
- Delivered (MOD-G57): Verify disabled and hidden tasks, and status interpretation independent of localization.

### Module 21

**Startup** · Scoped Windows

- Delivered (WIN-21A): Inventory names under machine and current-user Run and RunOnce registry keys with scope and access coverage
- Delivered (MOD-G21): Inventory explicitly approved Startup folders and distinguish per-user from machine entries
- Delivered (MOD-H46): Associate startup entries with relevant approved applications, services and scheduled tasks
- Delivered (WIN-21C): Provide approved signer and version metadata with source provenance without executing entries

### Module 22

**Security posture** · Scoped Windows

- Delivered (WIN-22A): Report selected UAC settings and the registry Secure Boot indicator with explicit unknown and source coverage
- Delivered (WIN-22-POSTURE-NATIVE-01): Collect Defender or supported security-provider status, version and signature age without remediation
- Delivered (WIN-22-POSTURE-NATIVE-01): Report supported TPM, BitLocker and VBS posture
- Delivered (WIN-22-POSTURE-NATIVE-01): Distinguish local security policy evidence and unsupported providers across applicable environments

### Module 23

**Windows Update** · Scoped Windows

- Delivered (WIN-23A): Report selected Windows restart-marker presence by source without starting an update operation
- Delivered (WIN-23-LOCAL-KB-01): Inventory installed updates and KB identifiers separately from update history
- Delivered (WIN-23D): Report update-source policy and last observed success or failure
- Delivered (WIN-23C): Report operating-system servicing support status from supported evidence

### Module 24

**Shared folders** · Scoped Windows

- Delivered (WIN-24A): Enumerate visible local share names and types with bounded results and coverage
- Delivered (WIN-24C): Report approved share paths and descriptions
- Delivered (MOD-H49): Report share ACLs separately from related NTFS ACL references
- Delivered (WIN-24D): Summarize sessions or open files only in an explicitly authorized local scope without remote crawling

### Module 25

**NTFS permissions** · Scoped Windows

- Delivered (MOD-H20): Read owner and group for approved paths without changing ACLs
- Delivered (MOD-H21): Preserve access allow and deny entries together with explicit and inherited distinctions
- Delivered (MOD-H22): Resolve supported SIDs and preserve unresolved identifiers explicitly
- Delivered (MOD-H23): Calculate requested effective-access estimates with documented limitations

### Module 26

**Drivers** · Scoped Windows

- Delivered (WIN-26A): Report local driver service names, types and states using read-only service-control metadata
- Delivered (WIN-26-PNP-IDENTITY-01): Inventory associated PnP device identifiers and device classes
- Delivered (WIN-26-PRESENT): Report installed driver provider, version and date with fixture agreement
- Delivered (WIN-26-SIGNER-NATIVE-01): Report available signer and package details without installing or updating drivers

### Module 27

**Remote access** · Scoped Windows

- Delivered (WIN-27A): Report configured local and Group Policy Remote Desktop settings, configured port and NLA separately
- Delivered (WIN-27B): Correlate firewall associations with independently observed local listener evidence
- Delivered (WIN-27-WINRM-LOCAL-01): Report WinRM listener and authentication metadata and Remote Management roles
- Delivered (MOD-G27): Keep configured, listening and reachable states distinct without contacting remote systems

### Module 28

**Virtualization** · Scoped Windows

- Delivered (WIN-28A): Report Windows-visible processor virtualization capability flags
- Delivered (WIN-28B): Record observed x86 or x64 CPUID hypervisor-presence evidence
- Delivered (WIN-28-HYPERV-01): Inventory approved Hyper-V VM state, CPU and RAM plus virtual disk and network associations
- Delivered (WIN-28-WSL-REGISTRATION-01): Report WSL distribution metadata within the approved scope without starting guests

### Module 29

**Containers** · Not verified

- Delivered (WIN-29-DOCKER-LOCAL-01): Report the explicitly authorized local container engine version and daemon access limitations
- Delivered (WIN-29-DOCKER-LOCAL-01): Inventory approved container and image identity metadata and state
- Delivered (CT-29-METADATA-IMPLEMENTATION-01): Report approved ports, mounts, resource limits or usage, and logging-driver metadata
- Delivered (MOD-G58): Verify unsupported or denied engine access is explicit and no secret environment values or actions are used

### Module 30

**Backup** · Scoped Windows

- Delivered (MOD-H24): Inventory approved backup software and service evidence
- Delivered (MOD-H25C): Report configured backup schedules and recent observed history
- Delivered (MOD-H26B): Summarize scoped backup-file metadata, age and coverage
- Delivered (MOD-H27B): Preserve existing restore-test evidence separately from file presence without initiating backup or restore

### Module 31

**Environment** · Scoped Windows

- Delivered (WIN-31A): Report the local .NET Framework 4 Full release registry value with conservative version mapping
- Delivered (WIN-31B): Report allowlisted Windows-installer registrations for shared runtimes with registry-view coverage
- Delivered (WIN-31F): Report bounded installer-declared SDK registration versions by architecture without assuming on-disk installation
- Delivered (WIN-31H): Distinguish readable shared-runtime registry scopes with and without valid version labels from unavailable scopes
- Delivered (APP-31K): Inventory approved machine and current-user environment metadata and allowed PATH entries with source scopes
- Delivered (APP-31L): Identify supported SDKs, tools and unregistered runtime installations
- Delivered (APP-31J): Report approved application-specific overrides without secret values or other-process memory

### Module 32

**Application health** · Portable fixtures

- Delivered (ANALYSIS-32A): Evaluate expected-running status from supplied service evidence and distinguish uncertain or conflicting observations
- Delivered (ANALYSIS-32B): Aggregate supplied expected service states without confusing uncertain evidence with application availability
- Delivered (ANALYSIS-32C): Summarize supplied typed application component outcomes with unknown readiness kept explicit
- Delivered (MOD-G32): Derive site, pool, service and process health from normalized application evidence
- Delivered (APP-32E): Correlate error trends and support specifically authorized health checks with timeout and no automatic credentials

### Module 33

**Dependency graph** · Portable fixtures

- Delivered (ANALYSIS-33A): Build a bounded deterministic immutable graph from caller-supplied opaque evidence identities
- Delivered (ANALYSIS-33B): Represent supplied relationship confidence, scope, validation time and ambiguous or unresolved outcomes
- Delivered (MOD-H55D): Correlate application, host, process and configuration evidence from normalized producers
- Delivered (APP-33C): Correlate database, package, certificate and diagnostic relationships while preserving their provenance

### Module 34

**Vulnerabilities** · Portable fixtures

- Delivered (ANALYSIS-34A): Match supplied exact package versions against a supplied dated offline advisory set with explicit uncertainty
- Delivered (MOD-H56): Evaluate supported affected-version ranges and confidence from the advisory dataset
- Delivered (MOD-H56B): Present advisory identifier, severity, source and appropriate remediation guidance
- Delivered (MOD-H56C): Verify the approved advisory refresh workflow preserves authorization, provenance and default offline behavior

### Module 35

**System health** · Portable fixtures

- Delivered (ANALYSIS-35A): Classify bounded normalized disk capacity against explicit thresholds and preserve missing or invalid evidence
- Delivered (ANALYSIS-35C): Summarize scoped fixed-volume capacity assessments without emitting volume identity
- Delivered (ANALYSIS-35D): Assess available memory using matching normalized OS-usable and available measurements
- Delivered (ANALYSIS-35G): Evaluate fixed-volume and memory observation freshness against an explicit time policy
- Delivered (ANALYSIS-35H): Report CPU, RAM and disk performance or saturation within supported units and time windows
- Delivered (MOD-H57): Combine service and event trends with health coverage without assuming unavailable evidence is healthy

### Module 36

**Configuration drift** · Portable fixtures

- Delivered (REPORT-36A): Distinguish module coverage limitations before interpreting observations as comparable changes
- Delivered (REPORT-39B): Compare explicitly selected stable fields with missing and ambiguous evidence kept separate
- Delivered (REPORT-36C): Summarize confirmed and uncertain stable-field changes without copying original field values
- Delivered (MOD-G36): Provide approved canonical drift for additional entity and configuration types
- Delivered (MOD-H58C): Compare authorized policy and allowed configuration changes without retaining protected values

### Module 37

**Licenses** · Scoped Windows

- Delivered (WIN-37A): Report the observed Windows edition SKU without collecting product keys
- Delivered (WIN-37-ACTIVATION-NATIVE-01): Report approved product activation and licensing metadata separately from edition
- Delivered (MOD-H59C): Present supplied entitlement evidence and visible expiry metadata without claiming legal compliance

### Module 38

**Time synchronization** · Scoped Windows

- Delivered (WIN-38A): Report locally configured Windows Time mode, peers and client settings with explicit coverage
- Delivered (WIN-38C): Derive local time and offset from one UTC instant, with skipped and repeated wall-hour coverage in fixtures
- Delivered (WIN-38D): Derive daylight-saving state from the captured UTC instant and local zone rules without inferring synchronization
- Delivered (MOD-G38): Verify local time, UTC time and timezone correspondence across supported Windows configurations
- Delivered (MOD-H60B): Report actual synchronization status, source and last successful sync separately from configuration
- Delivered (WIN-38I): Report existing offset evidence without initiating synchronization or unapproved network requests

### Module 39

**Report comparison** · Scoped Windows

- Delivered (REPORT-39A): Check declared machine identity confirmation, supported schema compatibility and planned scope
- Delivered (REPORT-39D): Load bounded snapshot bytes whose integrity was checked against the supplied report bundle
- Delivered (REPORT-39E): Compare verified stable OS and service configuration evidence with classification and failure attribution
- Delivered (REPORT-39F): Expose verified comparison JSON through a read-only command
- Delivered (REPORT-39T): Support approved schema migration with explicit compatibility boundaries
- Delivered (REPORT-39S): Match additional supported entities and export deltas while distinguishing unknown from removed evidence

### Module 40

**Compliance** · Portable fixtures

- Delivered (ANALYSIS-40A): Evaluate an explicit required-module coverage rule without interpreting unavailable evidence as compliant
- Delivered (ANALYSIS-40C): Evaluate a supplied versioned rule set with applicability and waived exceptions over module coverage
- Delivered (MOD-G40): Evaluate organization-defined evidence rules beyond required-module coverage with applicability and uncertainty
- Delivered (MOD-G60): Report scoped policy evidence and exceptions without remediation or certification

## Updating this page

For an atomic code and docs change, fingerprint the ledger and regenerate the page. Use the same UTC date for verification. A separate verified source commit can be referenced with `--source-commit`.

```bash
python3 tools/generate_project_status.py --as-of "$(date -u +%F)"
python3 tools/generate_project_status.py --as-of "$(date -u +%F)" --check
```
