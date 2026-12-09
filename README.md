# Enterprise Machine Inspector

EMI is a portable console tool for read-only local Windows inventory. This foundation build implements a first pass at P01 and limited collection from P02–P03 of the [master plan](EMI-MASTER-PLAN-v1.0.0.md). The module catalog lists all 40 planned modules. Reports show coverage for available collectors and mark pending collectors `NotSupported`.

## Build and run

The SDK pin is in [global.json](global.json). Only the build machine needs the .NET SDK.

```powershell
dotnet build EMI.slnx -c Release
dotnet run --project tests/EMI.Tests -c Release --no-build
dotnet publish src/EMI.Console -c Release -r win-x64 --self-contained -p:PublishSingleFile=true -p:DebugType=none -o artifacts/win-x64
```

On Windows x64, copy the contents of the publish directory. Open a console and run `.\emi.exe` without arguments to open the interactive menu. You can also use `.\emi.exe menu`. The menu previews and starts profile or custom scans, lists modules, checks permissions and validates report folders. When output or input is redirected, running without arguments prints help. For scripts, use the commands below to get structured output and exit codes.

```powershell
.\emi.exe modules
.\emi.exe plan --profile quick
.\emi.exe scan --profile quick
.\emi.exe scan --module 01 --module 02 --module 03 --module 04 --module 31 --module 38
```

Use `--output` to select an existing directory on a fixed local drive. By default, the tool uses the current user's Local Application Data directory. It creates a new report directory with a protected ACL for the current identity. Use an output parent controlled by your account. The report includes [a versioned `summary.json`](schemas/summary-0.1.0.schema.json), an offline `index.html`, `manifest.json` and `checksums.sha256`. Reports containing network topology are marked Restricted in the observations, HTML and manifest. Other inventory is Internal unless a collector supplies Restricted observations. The same private report directory ACL applies. The machine ID is derived from the Windows machine name and can collide across machines with the same name.

Exit code 1 means partial coverage and can accompany a successfully written report. Exit codes 2, 4 and 5 indicate invalid arguments, an output failure and unsupported live-collection platform, respectively. Ctrl+C requests cooperative cancellation between collector operations and exits with 130 after writing available results. A second Ctrl+C terminates the process.

Use the validator on an existing EMI 0.1.0 report directory that you control.

```powershell
.\emi.exe validate --report C:\Reports\EMI-example
```

Validation compares the two report artifacts with the sizes and SHA-256 hashes in the manifest and checks the checksum list. It accepts completed or partial reports with intact artifacts. The command returns JSON with a result code. Exit code 0 indicates integrity checks passed, 4 indicates a report could not be validated, and 2 indicates incorrect usage. Integrity checks do not prove who generated a report. Validation is limited to 256 MiB per artifact. CI separately validates a generated synthetic summary against the versioned JSON Schema and checks rejection of malformed reports.

To review an existing report without scanning the machine again, run:

```powershell
.\emi.exe review --report C:\Reports\EMI-example --format coverage-text
```

The text export writes only the supplied module IDs and execution statuses to standard output, sorted by ID. It omits observations and identifiers, does not fill in omitted modules, and does not embed the bundle's classification. Retain the source classification when sharing the export. Exit 0 means the projection succeeded; exit 2 means invalid usage. If verification or projection fails, exit 4 writes a JSON error code to standard error and nothing to standard output. See the [report review guide](docs/report-review.md) for JSON, CSV and NDJSON.

Open the `index.html` in the folder printed by a **new scan** to browse the offline dashboard. It shows module coverage, search and status filters, and a print view. Review and export commands do not update previously generated HTML.

To export only module coverage to Excel, supply an existing export directory:

```powershell
.\emi.exe review --report C:\Reports\EMI-example --format coverage-xlsx --output C:\Reports\Exports
```

The command creates a new private subdirectory for the workbook, manifest and checksums, leaving the source report unchanged. Keep the source classification when moving or sharing the workbook. See the [export matrix](docs/report-export-matrix.md) for format and verification limits.

Compare two report folders you control after independently confirming that both scans describe the same machine.

```powershell
.\emi.exe compare --baseline C:\Reports\EMI-before --current C:\Reports\EMI-after --confirm-same-machine
```

The command verifies both bundles, then checks that the machine identifiers, schema and planned scope match. It reports stable OS and service configuration changes as JSON, with scan IDs and the stricter data classification from both inputs. Insufficient coverage stays unknown, and the output omits raw observation values. Comparison accepts summaries up to 16 MiB. Exit code 0 means the comparison ran, 4 means an input could not be verified or compared, and 2 means the arguments were invalid.

Use `--profile` with `quick`, `standard`, `full`, `deep`, `security`, `iis`, `application`, `database`, `network`, `performance` or `filesystem`. Repeat `--module ID` to create a custom selection. Profiles currently select modules only. `deep` uses the full module set while profile-specific budgets and consent handling are pending. Pending collectors appear in the plan with `NotSupported` availability.

Module `02` reports the firmware boot mode observed by Windows through `GetFirmwareType`. An unavailable or unrecognized result keeps the mode unknown.

Module `06` reports local interface type, operational status, link speed and configured unicast, gateway and DNS addresses. It preserves IP address families and unicast prefix lengths and reports IPv4 interface index, MTU and DHCP state where applicable. It makes no network requests.

Module `08` reads software display names, versions and publishers from the machine and current-user uninstall registry keys. Machine registry views remain separate. The report identifies the source and indicates whether the limit of 1,024 entries per source was reached. It does not invoke uninstall commands or query Windows Installer.

Module `09` enumerates visible Win32 services through the local Service Control Manager. It records display names, current states and PIDs when valid for the reported state. It also queries the configured start mode for up to 256 visible services using read-only SCM access. For automatic services it also reports the SCM delayed-start flag when readable. Service command lines are outside this module's current coverage.

Module `10` records a bounded local process snapshot with PID, name, start time, working set and private memory. Missing or inaccessible fields remain explicit. CPU sampling, I/O and endpoint attribution are pending.

Module `17` reads SHA-256 fingerprints, validity dates and public-key and signature algorithm OIDs and declared Key Usage flags from selected local-machine certificate stores. The date comparison only describes the certificate's validity period. Key Usage is recorded as a bitmask using .NET's `X509KeyUsageFlags` values. Extended Key Usage is recorded as a comma-separated list of declared purpose OIDs. It does not evaluate trust, contact revocation endpoints or read private keys.

Module `01` reports the effective administrator role, elevation, elevation type and integrity label of the token used by EMI. Use `emi permissions --json` to inspect these fields and the local registry, SCM enumeration and machine root store read probes. Results apply only to the named resource and requested access.

Module `22` reports selected UAC settings and the Windows registry's Secure Boot indicator as Restricted evidence. An absent or unreadable indicator leaves Secure Boot status unknown.

Module `23` records selected Windows restart markers from the local registry. It checks whether the Windows Update and servicing keys exist and whether Session Manager lists the pending file rename value. It does not read the file paths or perform an update search. A marker is evidence for review and may persist without an active reboot requirement.

Module `27` reports configured Remote Desktop denial, Network Level Authentication and port values. Local and Group Policy observations are reported separately and marked Restricted. They describe configuration only and do not establish listener state or reachability.

Module `28` reports whether Windows exposes second-level address translation and firmware virtualization support. On x86 and x64 it also reports the hypervisor-present bit from CPUID as seen by the running process. Hypervisor identity, host or guest role, and VM inventory are outside current coverage.

Module `31` reports shared .NET runtime versions recorded by Windows installers. The report identifies the runtime family, architecture and registry view. Unregistered installations and SDKs are outside this module's current coverage.

Module `21` lists the names of machine and current-user `Run` and `RunOnce` registry registrations. It marks this inventory Restricted and records the source view and access status. It reads no command values.

Module `37` reports the numeric Windows edition SKU from the local operating system API. Product keys, activation status and entitlement checks are outside its current coverage.

Module `26` reports visible local driver service names, types and states from the Service Control Manager. PnP devices, driver packages and binaries are outside its current coverage.

## Roadmap status

Track active work, module ownership and validation in [DEVELOPMENT-STATUS.md](DEVELOPMENT-STATUS.md). Contributors follow [AGENTS.md](AGENTS.md).

| Phase | Current scope |
|---|---|
| P01 Foundation | Modular .NET 10 solution, typed collector contract, CLI catalog and planning, synthetic scan-to-report tests, static reports and Windows smoke-test workflow. Plain CLI composition is used to keep the initial build dependency-free. Generic Host, interactive UI, profile-specific budgets and compatibility evidence are pending. |
| P02 Execution and security | Current token elevation and effective administrator check, sanitized collector errors and private output ACL. Capability probes, scoped inputs, consent, audit, encryption policy and permission-matrix evidence are pending. |
| P03 System inventory | OS version, selected registry fields including the reported install date, estimated boot time, process-visible logical CPU count, Windows system-wide active logical CPU and processor-group counts, model and vendor labels for logical processor 0, installed, OS-usable and available RAM, selected system/board/BIOS registry labels, fixed-volume GUID paths, labels and capacity, bounded local Windows group names, current runtime, registered .NET Framework 4 Full release and local clock. Detailed hardware and storage topology, runtime inventory and Windows time synchronization status are pending. |
| P04–P14 | Identity, networking, software, services, processes, IIS, applications, databases, logs, file intelligence, findings and expanded reporting remain pending. |
| P15 Release | Windows version and privilege matrix, performance, security review, SBOM, signing and UAT remain pending. |

Collection uses strict compile-time registrations and local read APIs. It does not read discovered application files, start diagnostics or open connections. The sequential scanner requests cancellation after 30 seconds per collector and marks the result Partial with `CollectorTimeout` if the deadline expires. It waits for the collector to return before starting the next one. Hard interruption of unresponsive native calls remains pending.

Run [WindowsSmoke.ps1](tests/WindowsSmoke.ps1) against a Windows build to check actual observations, report ACLs, and integrity validation before and after modifying an owned test artifact. The Windows CI lane covers a single Server 2022 runner. Release compatibility requires the full matrix in the master plan.
