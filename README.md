# Enterprise Machine Inspector

Enterprise Machine Inspector (EMI) is a .NET 10 console tool for **read-only inventory of the Windows machine it runs on**. It helps operators see what the scan actually observed, which parts were unavailable, and what changed between two verified reports. The output is a private local report with an HTML dashboard that works offline.

**This is an alpha development build, not a release candidate.** The catalog describes 40 planned modules; a catalog entry does not guarantee a live collector or complete coverage. Start with the [current project status](docs/project-status.md), which lists the implementation percentage, delivered and open criteria, and applicable platform evidence for every module.

The [Wave 100 evidence checkpoint](docs/module-completion-wave-100.md#verified-implementation-slices-and-remaining-acceptance) separates recent supplied-data verification from the Windows or hardware acceptance still needed.

For release decisions, use the [current evidence and open gates](docs/release-verification.md#current-development-evidence). A hosted smoke pass does not replace the Windows edition and privilege matrix, desktop Excel, signing, or operator acceptance.

[Master Plan](EMI-MASTER-PLAN-v1.0.0.md) · [70-task closure queue](docs/remaining-criteria-wave-70.md) · [40-task module closure queue](docs/module-closure-wave-40.md) · [100-task completion queue](docs/module-completion-wave-100.md) · [Task and ownership ledger](DEVELOPMENT-STATUS.md) · [60-task module completion queue](docs/module-completion-wave-h.md) · [Report guide](docs/report-review.md) · [Export formats](docs/report-export-matrix.md) · [CI and quality evidence](docs/ci-workflow-audit.md) · [Wiki](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/wiki)

## Development snapshot

**226 of 232 plan criteria (97.4%)** have implementation evidence, and **34 of 40 modules** meet their implementation rubric. **6 criteria remain open.** See the [generated per-module status](docs/project-status.md) for what is complete; scoped Windows CI does not establish full production support.

- **IIS:** approved physical folders and explicitly selected neighbors can produce bounded, read-only metadata reports. Supplied topology can narrow the approved list. Separate opt-in content checks apply to `web.config` and `appsettings.json` only. [Metadata fixture](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/actions/runs/48527543042/job/149086129976) and [content fixture](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/actions/runs/48528228111/job/149088515483) passed on temporary Windows CI. Automatic discovery from installed IIS and authorized log-source discovery/correlation remain open.
- **Data volumes:** opt-in [aggregate inventory](docs/data-volume-metadata-inventory.md) skips the Windows installation volume, does not open file contents, and reports when its depth or entry budget limits coverage. The [isolated Windows job](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/actions/runs/48531411185/job/149099489998) passed on one disposable virtual disk; this is not acceptance on production data.
- **Configuration findings:** the [300-rule catalog](docs/config-inference-rules.md) covers JSON, configuration XML, unconditional MSBuild literals and text assignments. HTML groups normalized findings and offers independent search, category and evidence filters. Possible sensitive signals, storage declarations and hash-like shapes are not verification. The JSON schema is unchanged.
- **Verification:** the [CI audit](docs/ci-workflow-audit.md#current-development-checkpoint) records the exact source, workflow results, and what they do not prove. Windows edition/privilege coverage, signing, desktop Excel and formal operator acceptance remain release gates.

## Quick start on Windows x64

Build with the .NET SDK version in [global.json](global.json). Only the build machine needs the SDK when publishing the self-contained Windows executable.

```powershell
dotnet build EMI.slnx -c Release
dotnet run --project tests/EMI.Tests -c Release --no-build
dotnet publish src/EMI.Console -c Release -r win-x64 --self-contained -p:PublishSingleFile=true -p:DebugType=none -o artifacts/win-x64
```

Open an interactive terminal in the published directory. The compact menu groups Scan and Tools with file checks inside Full scan. Cyan identifies the title, green highlights the common scan choices, and yellow is reserved for cautions. Set `NO_COLOR=1` for plain output. Full scan selects all 40 catalog modules but does not expand permissions or enable optional content/data-drive reads. The interactive display shows actual module processing, then a separate report-writing stage; redirected CLI output stays script-friendly. Run `.\emi.exe` or `.\emi.exe menu` to preview a scan, select modules, check permissions, or validate an existing report. Menu option **4** shows per-module delivery progress. Choose **1 → Full scan** for the explicitly scoped [data-drive metadata inspection](docs/data-volume-metadata-inventory.md) for Module 19. Use the scriptable commands below when running unattended.

```powershell
.\emi.exe version --json
.\emi.exe modules
.\emi.exe plan --profile quick
.\emi.exe scan --profile quick
.\emi.exe scan --module 02 --module 03 --module 04 --module 31 --module 38
```

Menu and CLI scans default to a private `EMI-<scan-id>` folder beside the executable, independent of the working directory. If this location is read-only, run `emi scan --profile full --output D:\Reports` with an existing writable directory on a fixed local drive. A scan creates a new report directory and prints its path. Exit code **1** means partial coverage and can accompany a successfully written report. Use `.\emi.exe --help` for current commands and profiles.

For an explicitly supplied single-target NuGet lock artifact, the portable CLI can export a bounded CycloneDX 1.6 component and dependency document:

```powershell
Get-Content -Raw .\packages.lock.json | .\emi.exe export-sbom --candidate-version 0.1.0 --nuget-lock-stdin
```

This command writes JSON to stdout, does not scan the machine, and does not discover licenses. See [component evidence](docs/component-evidence.md) for limits and independent schema verification.

## What EMI covers today

| Area | Examples in the current build | Important limits |
| --- | --- | --- |
| Windows and hardware | Execution context, OS and firmware, processor and RAM, fixed-drive capacity and selected filesystem evidence, local time | No promise of full hardware or disk topology; configured time mode does not establish synchronization |
| Local infrastructure | Selected groups, network interfaces and IP configuration, software registrations, services, processes and scheduled tasks | Counts and availability describe the bounded local sample; no network probing or timed process I/O coverage |
| Local supporting metadata | Selected startup, security posture, restart markers, shares, drivers, remote-access configuration, and virtualization evidence | Configured policy does not prove that a service is active, reachable, or secure |
| Certificates, .NET and Windows edition | Public certificate metadata from selected stores; installer-declared runtimes and SDKs; observed edition SKU | No private keys, live trust evaluation, on-disk SDK verification or activation claims |
| Reports and application analysis | Offline dashboard, verified stable-field comparison, and selected fixture-backed dependency, configuration and application analyses | Rule matches are evidence hints, not confirmed exposure or compliance; scoped fixtures are not general IIS or database acceptance |

For all 40 modules and exact evidence, see [Project status](docs/project-status.md). The [60-task Wave H queue](docs/module-completion-wave-h.md) prioritizes unfinished modules and links each task to an open plan criterion; it is not evidence that the tasks shipped. Track reservations, verification, and the difference between synthetic and live Windows coverage in [Development Status](DEVELOPMENT-STATUS.md).

## How a scan becomes a report

1. **Plan.** A named profile or repeated `--module` arguments selects the scope. `plan` and `scan --dry-run` show that selection without reading Windows inventory. Profiles do not grant more permissions.
2. **Collect.** The scanner runs the available read-only collectors using the current Windows identity. A failed, denied or unsupported module is not silently treated as a successful read.
3. **Write.** A fresh report folder contains `index.html`, versioned [`summary.json`](schemas/summary-0.1.0.schema.json), `manifest.json`, and `checksums.sha256`. Open the HTML from that folder; updating EMI does not update old HTML in place.
4. **Explore.** Use the sidebar to select a module or the separate **Files & folders** view (Module 19). **Scan overview** shows recorded execution, not a health score. **Machine inventory**, **Drive capacity**, and **Network & IP** summarize observed CPU/RAM, per-letter capacity and usage, and recorded interface/IP details. Search across all rows within a grid and use its page controls; module evidence and findings also have status filters.

To include file and folder metadata in the same **Full** report, choose the optional data roots by number in the interactive menu (for example `1,3`), or type a full folder path, then confirm the scan. The list shows local fixed-drive candidates and omits the Windows system drive; scan-time validation still rejects Windows volume aliases and out-of-scope roots. The console displays per-root entries examined plus counted files and folders; there is no claimed completion percentage for a tree of unknown size. With no roots selected, Full does not enumerate file and folder trees.
After choosing data roots, select up to four non-overlapping numbered project folders (for example `1,3`) or enter a full path. Type `2` to select folder 2, `+2` to list its children, or `0` to go back. Leave the prompt blank to skip optional project discovery. Review the output location and confirm. Discovery lists eligible project candidates within the selected metadata scope, including subdirectories, but does not open them or run content rules. For content checks, use an explicitly selected input or the exact-file CLI below. Keep reports private.

File counts in a crowded folder prioritize settings and text **metadata** within the bounded candidate window. To attach actual criteria results to the same report, explicitly pipe **one** supported input (up to 32 KiB). PowerShell 7 example:

```powershell
Get-Content -Raw -LiteralPath 'D:\Data\appsettings.json' |
    .\emi.exe scan --profile full --data-root 'D:\Data' --confirm-data-metadata --data-config-stdin json
```

The **Files & folders** view separates metadata discovery from evaluated configuration findings. The separate CLI workflow accepts exact files via repeated `--data-config-folder` and `--data-config-file` with `--confirm-data-config-files`. Use the CLI for individual files. See [coverage and exclusions](docs/data-volume-metadata-inventory.md).

```powershell
.\emi.exe scan --profile full --data-root D:\Data --confirm-data-metadata
```
4. **Review and validate.** Use the offline dashboard to jump to a module, search evidence within it, or filter configuration findings by category and evidence state. Details stay closed until opened. Review, comparison and export can use an existing verified bundle without rescanning the machine.

```powershell
.\emi.exe validate --report C:\Reports\EMI-example
.\emi.exe review --report C:\Reports\EMI-example --format coverage-csv
.\emi.exe review --report C:\Reports\EMI-example --format coverage-xlsx --output C:\Reports\Exports
.\emi.exe compare --baseline C:\Reports\EMI-before --current C:\Reports\EMI-after --confirm-same-machine --summary-only
```

The export parent must already exist. Workbook export writes a separate private folder and leaves its source bundle unchanged. Confirm both inputs describe the same machine before using `compare`; a matching machine-derived ID alone is insufficient. Integrity checks detect changed files but do not authenticate the report's author. See the [export matrix](docs/report-export-matrix.md) for what each format includes and what remains unverified.

## Security and quality

See the [security policy](SECURITY.md) for private vulnerability reporting and the [Security & Quality setup](docs/security-and-quality.md) for verified repository controls.

- Scan and share only systems and reports you are authorized to handle. Local configuration and identifiers may be sensitive, even when the scan is read-only. Retain the report's classification when copying or exporting it.
- A scan does not perform remediation, remote network probing, certificate revocation checks, or credential collection. Scope-specific reads require their own permission boundaries; don't infer that a profile name gives authorization.
- The [CI audit](docs/ci-workflow-audit.md) records Windows package smoke, Linux portable checks, offline Chromium, and Windows/Linux report and release-tool fixtures. [Release evidence](docs/module-validation-evidence.md) distinguishes those tests from the full Windows/privilege matrix, desktop Excel, signing, and operator acceptance.
- Contributors should read [AGENTS.md](AGENTS.md), reserve the owned files before editing, and record precise test evidence in the [development ledger](DEVELOPMENT-STATUS.md).

The [Master Plan](EMI-MASTER-PLAN-v1.0.0.md) defines the product goal and release gates; the [status page](docs/project-status.md) is the evidence-backed view of where the implementation stands.

### Explicit current-user WSL registration metadata

Run `emi scan --module 28 --confirm-wsl-metadata` only when authorized to inventory the current user's local WSL registrations. Ordinary scans and profiles do not read WSL registrations. The report contains bounded registration counts, WSL 1/2 generation declarations, and unknown/denied coverage, not names, registry keys, guest paths or files. It does not start WSL, query guest runtime state, or assume an absent registration store proves WSL is not installed. Use `--dry-run` to preview without reading inventory. Native Windows acceptance is separate.

### Explicit local Hyper-V inventory

Run `emi scan --module 28 --confirm-hyperv-metadata` only when authorized to inventory the local Hyper-V provider. Ordinary scans and profiles do not query Hyper-V VM inventory. The report uses local ordinals, provider VM state, configured virtual processor count, allocated memory, and counts of virtual hard disk and network associations in realized settings. Counts do not establish network connectivity, underlying storage topology, or guest health. Provider failures or incomplete sources remain explicit. No VM names, identifiers, disk paths, network addresses, guest files or VM operations. WSL and Hyper-V scopes are separate. Use `--dry-run` to preview without reading inventory. Native acceptance remains separate. Provider definitions: [Hyper-V WMI V2](https://learn.microsoft.com/en-us/windows/win32/hyperv_v2/virtual-system-classes), [memory blocks](https://learn.microsoft.com/en-us/windows/win32/hyperv_v2/msvm-memory).

### Exact-file content approval

File content inspection requires explicit exact-file selection with `--confirm-data-config-files`; project-folder discovery is metadata-only and does not authorize reading discovered contents. Each validated file receives a two-minute, single-read approval for the normal 100 KiB limit plus one growth-detection byte. File-metadata approval cannot substitute for content approval. Changed length or creation/modification timestamps reject the sample. Existing root restrictions remain in force.

### Reduced metadata budgets

With an explicit `--data-root` and `--confirm-data-metadata`, optionally pass `--data-max-entries` (1–20000), `--data-max-depth` (1–12), and `--data-max-seconds` (1–30). Defaults are the existing ceilings. Each approved root receives its own cumulative item allowance and exact type/depth/time scope; approval is established before traversal. Time limits are cooperative, so an already running native call may return after its deadline; no next read is started. Custom limits cannot be combined with separate interactive project discovery. Exact-file inspection retains its fixed byte allowance and a cooperative 30-second content deadline. No automatic content approval is granted.

### Project metadata scope and budget preview

The optional interactive project picker requires separate confirmation, permits at most 16 bounded listing calls in a cooperative 30-second window, and stays within the selected data roots. Each selected project receives a separate metadata-only approval before scan execution, expiring after three minutes, with the existing default entry/depth/time ceilings. Project discovery does not grant content approval. The dry-run output shows selected metadata and exact-file limits; scoped noninteractive dry runs return a JSON object with `modules`, `metadata`, and `exactFileContent` rather than the unscoped module array. No inventory is opened during dry-run. Windows acceptance remains separate.

### Approved operating-system identity metadata

Run `emi scan --module 02 --confirm-os-identity --os-servicing-channel ga` only with authorization for local domain-membership and product-activation metadata. The operator declares the servicing channel (`ga`, `ltsc`, or `unknown`; omission means unknown). Published dates are assessed only for explicitly matched GA client releases in the pinned offline table. No entitlement, patch readiness, cloud join, domain name, product key, or activation operation is inferred or exported by this optional collector. The domain check uses the local NetGetJoinInformation result and discards the returned name. Use `--dry-run` to preview without reading the providers. Normal profiles and module scans do not enable these optional reads. Native Windows acceptance remains separate.

### Approved operating-system posture metadata

Use `emi scan --module 02 --confirm-os-posture --dry-run` to preview the explicit local posture scope. Removing `--dry-run` reads selected local UAC/Secure Boot indicators, bounded CBS KB inventory and stored WUA update history, and processor virtualization indicators. The history is not proof of installation or patch readiness. The hypervisor bit is process-visible, not a determination of VM topology. Optionally add `--os-recovery-config enabled|disabled` and `--os-recovery-availability available|unavailable` to record independently supplied recovery declarations; omitted values remain uncollected. These are operator declarations, not native WinRE verification. This command can be combined with the separate `--confirm-os-identity` scope. Ordinary scans do not enable these optional reads. No remediation, update search, download, installation, guest inventory or recovery action occurs. Native acceptance remains separate.

### Approved Windows optional-feature inventory

`emi scan --module 08 --confirm-windows-features --dry-run` previews an explicit local read. Removing dry-run collects bounded counts of enabled, disabled, absent and unknown optional-feature states via Win32_OptionalFeature.InstallState, independently of uninstall registrations. A denied or incomplete source does not become an empty inventory. The cap is 8192 rows with a two-minute approval window and the scanner's cooperative module deadline. No feature descriptions, installation, changes, remote queries or other software sources are requested. Windows runtime acceptance is separate.

### Exact file identity and ACL shape (module 19)

Preview with `emi scan --module 19 --identity-folder D:\Project --identity-file D:\Project\a.json --identity-file D:\Project\b.txt --confirm-file-identity --dry-run`. The two eligible files must be distinct immediate children of one explicitly selected non-system
data folder. Removing dry-run authorizes the existing pinned metadata-only file pair provider for
two minutes. Reports contain report-local identity comparison and coarse ACL structure; no raw
file identifiers, ACL principals, file paths or contents. Hidden, system, reparse and multi-link
objects are rejected at the native boundary. No recursive traversal or effective-rights claims.
This exact-file mode is separate from folder metadata or content scans. Add
`--confirm-file-hash` for two bounded SHA-256 reads of each selected file (100 KiB per pass,
30 seconds per file, no digests exported). Observed length, timestamp or digest change suppresses
comparison. This is not a guarantee of immutable contents. Add `--confirm-file-parser` independently
to report only the existing bounded parser's outcome, with separate content consent. Neither flag
is implied by identity approval. Reports contain no raw file paths, hashes or contents.
Native Windows acceptance is separate.

### Local Docker inventory (module 29)

Preview with `emi scan --module 29 --confirm-local-docker --dry-run`. Explicit module 29 approval
enables read-only GET requests over the fixed local Windows Docker engine named pipe. It reports engine
version/access, container and image IDs and state, bounded port numbers and mount types, sampled
resource usage (up to 16 containers), and the engine-default logging driver. It does not retrieve
container inspect data, environment variables, logs, mount paths or endpoint addresses, or invoke
workload actions. No remote endpoint or executable discovery. Each request is limited to five seconds
and 4 MiB; container/image sources are bounded to 256 rows. Unsupported engines and per-container
logging overrides are not assessed. Windows commit and private working set are reported separately
from usage/limit counters; missing limits are not treated as zero and mixed shapes do not overwrite
valid CPU evidence. See [Docker's memory statistics schema](https://docs.docker.com/reference/api/engine/version/v1.57/schemas/ContainerMemoryStats/).
Windows/Docker runtime validation is separate.

To include configuration declarations in the same report, add `--docker-config-evidence-stdin`
and pipe the bounded module 29 snapshot described below, with `engine` set to `Docker`.
The supplied resource-limit and logging counts are labeled separately from live engine
observations. They are not matched to containers or used to infer their effective configuration.
This option does not add any daemon requests, and dry-run does not consume stdin.

### Platform security posture (module 22)

Preview with `emi scan --module 22 --confirm-platform-posture --dry-run`. Explicit local module 22
approval enables read-only Defender provider status, engine version and signature age (provider days);
TPM initial enabled/activated flags, OS-volume BitLocker protection and conversion, VBS state,
and separate fixed Group Policy declarations. WMI singleton sources distinguish unavailable, denied,
unsupported, ambiguous and empty results. These are provider snapshots, not effective policy or
third-party antivirus assessments. No remediation, protection changes, recovery keys, remote
queries or security-provider methods. The two-minute cooperative approval window does not forcibly
interrupt an in-progress native call. Windows acceptance remains separate.

### WinRM metadata (module 27)

Preview with `emi scan --module 27 --confirm-winrm-metadata --dry-run`. Removing dry-run
adds local-only, read-only WSMan listener and authentication configuration to the existing RDP
report, plus built-in Administrators and Remote Management Users group presence. It does not
enumerate group members, report addresses, run remote commands, test reachability, or modify
settings. Local WSMan calls can be denied or unavailable if the service is not accessible; no
service start is requested. Up to 64 listeners, 64 Ki characters per XML response and a two-minute
cooperative approval window apply. An in-progress native operation may outlast the cooperative check.
Configuration and group presence do not prove effective authorization. Windows acceptance is separate.

### Driver packages (module 26)

Preview with `emi scan --module 26 --confirm-driver-packages --present-devices --dry-run`.
Remove `--dry-run` to read local Windows software keys for present devices for up to two minutes
and 1,024 rows. Each report-local ordinal groups a device class GUID with its provider, version
and declared driver date. The date does not establish when the driver was installed.
Ordinals can change across scans. Missing or denied metadata does not prove a driver is absent.
No instance identifiers, binaries or signature checks are requested by default.
Add `--include-device-identifiers` alongside `--present-devices` and explicit package approval
to request restricted local PnP instance identifiers from SetupAPI. They may contain device-specific
identifiers; keep the resulting report private. The instance identifier and class/package metadata
share the same report-local row. Denied, malformed or oversized identity evidence remains unavailable.
The dry-run exposes this additional scope. No device interface paths, remote reads or changes are performed.
Add `--include-driver-signers` with explicit package approval to read up to 1,024 separate local
`Win32_PnPSignedDriver` records: INF basename, provider, version, reported signed flag and signer.
These are WMI declarations, not binary or certificate trust verification, and are not matched to
SCM services by name. No binary reads, network requests or driver changes are made. The same
two-minute cooperative approval window applies; an already-running WMI call is not forcibly interrupted.

Omit `--present-devices` to review class registry records which may include older installations.
Omit both flags for the default service-only view. The optional switch requires explicit package
approval and module 26 alone. Invalid combinations return exit code 2.

### Application event totals (module 18)

Preview with `emi scan --module 18 --confirm-application-events --event-level 2 --dry-run`.
Remove `--dry-run` for a local read. Choose one numeric level (1 critical, 2 error,
3 warning, 4 information, 5 verbose). The fixed Application query covers the 30 UTC days
before approval, start inclusive and end exclusive. No message text or event XML is rendered.
The read stops at 10,000 rows, a ten-second polling budget or approval expiry.
Counts after interruption are lower bounds. Only an exhausted empty cursor reports zero.
Even exhaustion does not establish retention, so a successful read yields partial coverage
(exit 1). Invalid combinations return 2. Profiles and other modules cannot share this approval.

### Explicit application log-source metadata

Preview one explicitly selected local file without accessing it:

```powershell
emi scan --module 16 --log-source-folder 'D:\SyntheticApp' --log-source-file 'synthetic.log' --log-source-kind rolled --confirm-log-source-metadata --dry-run
```

Remove `--dry-run` to request attributes-only inspection on Windows. The source category (configured, framework, or rolled) is operator supplied; this does not verify active logging or discover other files. The report contains restricted aggregate counts, not paths or content. Approval expires after two minutes.

For metadata-only candidate discovery in a specific approved directory, use:

```powershell
emi scan --module 16 --log-source-folder 'D:\SyntheticApp\Logs' --log-source-kind framework --discover-log-sources --confirm-log-source-metadata --dry-run
```

Remove `--dry-run` to enumerate up to 256 immediate entries through the pinned Windows directory boundary. The report distinguishes declared directory category, lexical .log and supported rotated-name candidates, exclusions and bounded coverage. No recursion, file opening, raw names, paths, or log contents are included. Candidate names do not prove active logging.

For optional framework configuration provenance, add `--log-config-stdin json|xml` to an exact-file metadata scan and supply one bounded configuration document on standard input. Supported declaration shapes are Serilog JSON file sinks, NLog XML file targets and log4net XML file appenders. Absolute literal matches are distinct from relative hints. Dynamic paths, external entities and includes are not resolved. No file is opened because of a configuration declaration; only the separately approved metadata source is inspected. Reports contain aggregate declaration counts, not configuration values. Dry-run does not consume input.

The same stdin option can be combined with `--discover-log-sources`. It compares literal declarations with the eligible direct files observed in that one approved directory. Active sinks and archive matches appear separately; same-name relative hints and direct paths not corroborated by the sample are shown separately. Neither proves a file exists or is missing; a relative hint does not establish a base directory. No paths are expanded, followed, or emitted. The report distinguishes full and partial directory samples, and a matching declaration does not prove that the logger is running.

NLog JSON `targets` declarations are also supported. Exact literal matches are counted per framework; unresolved placeholders, conflicting declarations and external configuration references are not treated as verified sources. Archive settings count only recognized intervals or positive size limits.

### Inventory registered MSIX/AppX packages for the current Windows user (module 08)

`emi scan --module 08 --confirm-appx-current-user --dry-run` previews the read scope without starting PowerShell. Remove `--dry-run` on a supported Windows system to add registration counts to the standard module report. Windows PowerShell queries the built-in Appx provider for the current account only; there is no elevation, all-user enumeration, package launch or installation. Main, framework, resource, bundle and optional package records may all contribute, so this is not a count of distinct applications. Unsupported, denied, unavailable, timed-out and over-limit results are not displayed as zero. The query has a 15-second deadline and an 8,192-record reporting ceiling; no package names, publishers or install paths are exported. The same scan can include optional features if separately authorized with `--confirm-windows-features`.

### Check explicitly approved portable-application markers (module 08)

Use `emi scan --module 08 --portable-app-root "D:\Portable" --portable-app-marker tool.exe --confirm-portable-app-markers --dry-run` to preview. Repeat the marker flag for up to 16 distinct direct `.exe` names. Remove `--dry-run` to check only those file attributes on a fixed local Windows drive, without following reparse points. The report shows observed, missing, denied or uncollected counts, without executable names or paths. It does not list directories, read executable bytes or launch anything. Presence is a marker, not proof of installation. To include AppX and optional-feature coverage in the same report, also pass `--confirm-appx-current-user --confirm-windows-features`. Each source retains its own coverage; approving one source does not enable the others.

### Inspect an MSIX/AppX manifest (module 08)

Pipe a single, explicitly selected manifest into `emi inspect-msix-manifest`. The command accepts up to 64 KiB of XML and returns version, architecture and declaration counts in collection JSON on stdout. It reports empty, malformed, unsupported and over-limit input separately. It does not open a package, enumerate installed software, resolve dependencies, or output package names, publishers or executable paths. Exit code 0 means the supplied input was evaluated; an input error or timeout returns 2.

### Check the current-user WinINet manual proxy declaration (module 06)

`emi scan --module 06 --confirm-current-user-proxy --dry-run` previews a read-only query of the current user's `ProxyEnable` DWORD. Remove `--dry-run` to include the boolean declaration and its coverage in the report. An unavailable value is not reported as disabled. This does not read proxy addresses, PAC content, machine policy, VPN settings or remote-access settings, and does not determine the effective route or send traffic. See the [WinINet registry behavior](https://learn.microsoft.com/en-us/windows/desktop/WinInet/enabling-internet-functionality).

### Check local Remote Desktop declarations (module 06)

`emi scan --module 06 --confirm-local-rdp-policy --dry-run` previews two fixed local read-only Registry values. Remove `--dry-run` to report the machine policy and local declaration independently, including whether the two agree when both can be read. An absent or inaccessible setting is not reported as disabled. No listener, service, firewall, remote system or network connection is checked. This option can be combined with the separately approved current-user proxy option. See [Microsoft's documented settings](https://learn.microsoft.com/en-us/troubleshoot/windows-server/remote/remote-desktop-cannot-connect-remote-computer).

### Count configured VPN profiles for the current Windows user (module 06)

`emi scan --module 06 --confirm-current-user-vpn --dry-run` previews a [local VpnClient inventory query](https://learn.microsoft.com/en-us/powershell/module/vpnclient/get-vpnconnection). Remove `--dry-run` to report the count of native Windows VPN profiles for the current user, up to 4,096 profiles and 15 seconds. The command does not query the global phone book, report profile names or endpoints, inspect connection state, or start a connection. An unsupported or denied source is not reported as zero. Separately approve the proxy and Remote Desktop options to include all three in one report.

### Summarize local TCP and UDP owner tables (module 06)

`emi scan --module 06 --confirm-local-endpoint-tables --dry-run` previews four passive local Windows tables: TCP and UDP for IPv4 and IPv6. Remove `--dry-run` to count wildcard, loopback and other bindings, rows with an owner PID, and the kinds of peer addresses recorded in the TCP table. The result reports only aggregates, not raw IPs, ports, PID values or process identities from these tables. Owners are counted distinctly within each table and each binding or TCP peer category. One owner may be counted in multiple categories; do not add category or table totals to estimate distinct processes. A recorded non-loopback peer is not proof of a separate host or reachability. No sockets are opened for this check, no traffic is sent, and absent or malformed tables are not reported as zero. See the [Windows IP Helper table API](https://learn.microsoft.com/en-us/windows/win32/api/iphlpapi/nf-iphlpapi-getextendedtcptable).

### Check one local process instance (module 10)

Use `emi scan --module 10 --process-id N --process-start-utc UTC_TIMESTAMP --confirm-process-identity --dry-run` with the exact `processId` and `startTimeUtc` from the process inventory. Remove `--dry-run` to query only that instance. A mismatched creation time stops the identity query before reading architecture or owner class. The report lists process architecture and a coarse built-in system, built-in service, or other account category when available; it does not guess whether an unclassified account is a person. Neither PID, SID, token contents, account names nor process memory is exported by this mode. Read denial and unsupported architecture stay visible. See the [Windows architecture API](https://learn.microsoft.com/en-us/windows/win32/api/wow64apiset/nf-wow64apiset-iswow64process2).

### Check explicitly approved database-file markers (module 14)

`emi scan --module 14 --db-file-root "D:\DatabaseFixtures" --db-file sample.mdf --db-file sample.ldf --confirm-db-file-metadata --dry-run` previews an exact read-only metadata scope. Remove `--dry-run` on Windows to report the count and aggregate observed size of up to 16 selected direct files. Supported name extensions are `.mdf`, `.ndf`, `.ldf`, `.db`, `.sqlite`, and `.sqlite3`. The report separates absent files, access failures and observed files, without paths or filenames. Roles are filename-extension hints, not proof of an associated database, engine or application. The tool does not read database contents or open any connection. Add `--db-app-associations-stdin` and pipe a bounded JSON array such as `[{"app":1,"file":2,"provider":"SqlServer"}]` to associate declared applications with explicitly selected files by one-based order. Allowed providers are `SqlServer` and `Sqlite`. The report shows only aggregate counts for compatible filename hints, conflicting hints, unknown formats and unavailable observations. A matching hint is not proof of actual application usage. Dry-run does not consume input.

### Count local SQL Server Database Engine registrations (module 14)

`emi scan --module 14 --confirm-local-sql-registrations --dry-run` previews a read-only count in the [documented SQL Server registration key](https://learn.microsoft.com/en-us/sql/sql-server/install/file-locations-for-default-and-named-instances-of-sql-server). Remove `--dry-run` to report separate 32-bit and 64-bit registry view counts. A missing key, access denial, and an observed empty key are distinct; view totals may overlap. The command does not read entry names or values, test service status, connect to SQL Server, or establish which application uses an instance. You can also enable the separately approved database-file scope in the same scan.

### Supplied inventory snapshots

`emi inspect-supplied-inventory --module 06|08|09|10|14|29` (choose one module) accepts one JSON document on redirected stdin and returns the standard collection JSON on stdout. The importer accepts at most 64 KiB, 128 members, a supplied ISO-8601 capture timestamp within the past 24 hours, and only the documented exact categorical fields. It performs no host scan, elevation, daemon inspection, or log retrieval. Capture times and categories are caller assertions, not independently verified. The command returns 0 for an evaluated input (including partial coverage), or 2 for invalid or unavailable input. Generated opaque references are not exported.

Module `10` accepts a supplied traffic window for one anonymous selected process instance. Provide ISO-8601 `startedAt` and `capturedAt` (exclusive end), `durationTicks` in 100 ns units (at most ten minutes), `captureComplete` as a boolean, `droppedEvents` as a nonnegative integer or null, and an `events` array (up to 4,096 entries, subject to the 64 KiB document cap). Each entry requires `association` (`SelectedInstance` or `Unattributed`), `offsetTicks` (relative to the start, excluding the end), `direction` (`Send` or `Receive`), and `bytes` (nonnegative 32-bit unsigned integer). An entry may also set `protocol` to `Tcp`, `Udp` or `Unknown`; omission means unknown. The per-protocol subtotals retain observed bytes without inventing zeroes when protocol or sample coverage is incomplete. No IDs, addresses, endpoints or payloads are accepted. A complete supplied window reports separate send and receive average bytes per second, based on the monotonic sample duration. Incomplete windows report observed subtotals but leave rates unresolved. The importer does not start ETW or validate the operator's process association. Add `--format html` after `--module 10` to emit a standalone offline HTML report to stdout instead of JSON. This format does not create report files or an integrity manifest; redirect stdout yourself if needed.

Module 06 requires `capturedAt`, `proxy`, `vpnProfile`, and `remoteAccessPolicy`. Each channel is null (omitted) or contains `coverage` and `declaration`. Coverage is Observed, AccessDenied, Unsupported, or NotCollected. Observed channels require Declared, NotDeclared, or ExplicitlyDisabled; all other channels require null. At least one channel must be supplied. The command does not query any live network configuration.

Module 09 requires `capturedAt` and `members`. Each member requires `catalog` (Listed, NotListed, AccessDenied, Unsupported, NotCollected), `publisher` (Windows, Other, AccessDenied, Unsupported, NotCollected), and `standard` / `elevated` (Visible, Missing, AccessDenied, Unsupported, NotCollected).

Module 29 requires `capturedAt`, `engine` (Docker or Podman), `defaultLogging` (Unknown, File, System, Disabled, Other), and `members`. Each member requires `state` (Running, Stopped, Paused, Unknown), `coverage` (NotCollected, Unsupported, AccessDenied, Observed), `logging` (Unknown, File, System, Disabled, Other), and `declaration` (Unknown, ExplicitOverride, InheritedDefault). Non-observed logging must use Unknown for both logging and declaration. Unknown default logging does not establish inheritance. Optionally include `resourceLimits` per member with `cpuMillicores` (1–1,024,000) and `memoryBytes` (1–2⁵⁰). Either may be null if the other is supplied. Null or omitted `resourceLimits` means unreported, not unlimited. Output includes counts, not individual resource values; these are limits, not usage measurements.
