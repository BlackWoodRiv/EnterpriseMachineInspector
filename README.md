# Enterprise Machine Inspector

Enterprise Machine Inspector (EMI) is a .NET 10 console tool for **read-only inventory of the Windows machine it runs on**. It helps operators see what the scan actually observed, which parts were unavailable, and what changed between two verified reports. The output is a private local report with an HTML dashboard that works offline.

**This is an alpha development build, not a release candidate.** The catalog describes 40 planned modules; a catalog entry does not guarantee a live collector or complete coverage. Start with the [current project status](docs/project-status.md), which lists the implementation percentage, delivered and open criteria, and applicable platform evidence for every module.

The [Wave 100 evidence checkpoint](docs/module-completion-wave-100.md#verified-implementation-slices-and-remaining-acceptance) separates recent supplied-data verification from the Windows or hardware acceptance still needed.

For release decisions, use the [current evidence and open gates](docs/release-verification.md#current-development-evidence). A hosted smoke pass does not replace the Windows edition and privilege matrix, desktop Excel, signing, or operator acceptance.

[Master Plan](EMI-MASTER-PLAN-v1.0.0.md) · [70-task closure queue](docs/remaining-criteria-wave-70.md) · [40-task module closure queue](docs/module-closure-wave-40.md) · [100-task completion queue](docs/module-completion-wave-100.md) · [Task and ownership ledger](DEVELOPMENT-STATUS.md) · [60-task module completion queue](docs/module-completion-wave-h.md) · [Report guide](docs/report-review.md) · [Export formats](docs/report-export-matrix.md) · [CI and quality evidence](docs/ci-workflow-audit.md) · [Wiki](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/wiki)

## Development snapshot

**187 of 232 plan criteria (80.6%)** have evidence, and **16 of 40 modules** meet their implementation rubric. **45 criteria remain open.** See the [generated per-module status](docs/project-status.md) for what is complete; scoped Windows CI does not establish full production support.

- **IIS:** approved physical folders and explicitly selected neighbors can produce bounded, read-only metadata reports. Supplied topology can narrow the approved list. Separate opt-in content checks apply to `web.config` and `appsettings.json` only. [Metadata fixture](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/actions/runs/48527543042/job/149086129976) and [content fixture](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/actions/runs/48528228111/job/149088515483) passed on temporary Windows CI. Automatic discovery from installed IIS and authorized log-source discovery/correlation remain open.
- **Data volumes:** opt-in [aggregate inventory](docs/data-volume-metadata-inventory.md) skips the Windows installation volume, does not open file contents, and reports when its depth or entry budget limits coverage. The [isolated Windows job](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/actions/runs/48531411185/job/149099489998) passed on one disposable virtual disk; this is not acceptance on production data.
- **Configuration findings:** the [50-rule catalog](docs/config-inference-rules.md) covers JSON, XML and explicitly supplied TXT. HTML groups normalized findings and offers independent search, category and evidence filters. Possible sensitive signals, storage declarations and hash-like shapes are not verification. The JSON schema is unchanged.
- **Verification:** the [CI audit](docs/ci-workflow-audit.md#current-development-checkpoint) records the exact source, workflow results, and what they do not prove. Windows edition/privilege coverage, signing, desktop Excel and formal operator acceptance remain release gates.

## Quick start on Windows x64

Build with the .NET SDK version in [global.json](global.json). Only the build machine needs the SDK when publishing the self-contained Windows executable.

```powershell
dotnet build EMI.slnx -c Release
dotnet run --project tests/EMI.Tests -c Release --no-build
dotnet publish src/EMI.Console -c Release -r win-x64 --self-contained -p:PublishSingleFile=true -p:DebugType=none -o artifacts/win-x64
```

Open an interactive terminal in the published directory. The compact menu groups Scan and Tools without changing their option numbers. Cyan identifies the title, green highlights the common scan choices, and yellow is reserved for cautions. Set `NO_COLOR=1` for plain output. Full scan selects all 40 catalog modules but does not expand permissions or enable optional content/data-drive reads. The interactive display shows actual module processing, then a separate report-writing stage; redirected CLI output stays script-friendly. Run `.\emi.exe` or `.\emi.exe menu` to preview a scan, select modules, check permissions, or validate an existing report. Menu option **4** shows per-module delivery progress. Option **7** runs the explicitly scoped [data-drive metadata inspection](docs/data-volume-metadata-inventory.md) for Module 19. Use the scriptable commands below when running unattended.

```powershell
.\emi.exe version --json
.\emi.exe modules
.\emi.exe plan --profile quick
.\emi.exe scan --profile quick
.\emi.exe scan --module 02 --module 03 --module 04 --module 31 --module 38
```

An explicit `--output` must be an existing directory on a fixed local drive that you control; otherwise EMI uses the current user's local application data. A scan creates a new report directory and prints its path. Exit code **1** means partial coverage and can accompany a successfully written report. Use `.\emi.exe --help` for current commands and profiles.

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

To include file and folder metadata in the same **Full** report, choose the optional data roots by number in the interactive menu (for example `1,3`), or type a full folder path, then confirm the scan. The list shows local fixed-drive candidates and omits the Windows system drive; scan-time validation still rejects Windows volume aliases and out-of-scope roots. The console displays per-root entries examined plus counted files and folders; there is no claimed completion percentage for a tree of unknown size. With no roots selected, Full does not enumerate file and folder trees. For a standalone Module 19 scan, choose **7. Files & folders → 1. Inventory a drive or folder**.
After choosing Full data roots, you can select the exact JSON, TXT or CONFIG files in Explorer, use **Copy as path**, and paste the whole list into the console. Parent folders are derived automatically, and only valid paths within the selected roots are offered for confirmation. Answer the per-file prompts and then confirm the scan to include findings from the files you accepted in the same **Files & folders** report. The numbered console preview maps to the report; raw paths and content are not exported. A blank batch leaves Full metadata-only.

File counts in a crowded folder prioritize settings and text **metadata** within the bounded candidate window. To attach actual criteria results to the same report, explicitly pipe **one** supported input (up to 32 KiB). PowerShell 7 example:

```powershell
Get-Content -Raw -LiteralPath 'D:\Data\appsettings.json' |
    .\emi.exe scan --profile full --data-root 'D:\Data' --confirm-data-metadata --data-config-stdin json
```

For actual text criteria, choose **7. Files & folders → 2. Check text file contents** (or shortcut **8**). The HTML **Files & folders** view lists each checked file by selection number and shows matching criteria, reasoning, and skipped outcomes. To do the same via CLI, repeat `--data-config-folder` and `--data-config-file` with `--confirm-data-config-files`. Enter the exact immediate files you authorize (up to 64 across 64 explicitly selected folders, up to 100 KiB per confirmed file); the menu previews that list before reading. Whole drive roots, undeclared subfolders, hidden/system files, links and PDFs are excluded from this content option. The file must be chosen by the operator. This option does not discover or open arbitrary files, does not support PDF, and does not export raw text or secret values.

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
