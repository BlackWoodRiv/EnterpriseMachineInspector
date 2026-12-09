# EMI Development Status and Backlog

This is the living implementation record for the [Master Plan](EMI-MASTER-PLAN-v1.0.0.md). Follow [AGENTS.md](AGENTS.md) when claiming, implementing, reviewing or integrating a task. Module numbers and acceptance criteria come from the plan.

## Baseline

Implementation baseline: `0.1.0`, commit `35be930`.

| Area | Status | Evidence and remaining work |
|---|---|---|
| P01 foundation | Partial | .NET 10 solution, collector contract, sequential scan, 40-module catalog, CLI planning, versioned JSON, offline HTML and integrity manifest. Plain interactive console menu is implemented. Generic Host, profile-specific budgets, and compatibility gates are pending. |
| P02 security and execution | Partial | Token elevation, effective administrator check, sanitized collector errors and private output ACL implemented. Capability probes, scoped I/O, consent, audit, permission matrix and native timeouts are pending. |
| P03 inventory | Partial | Modules 01/02/03/04/31/38 collect limited local metadata. See module completion tasks below. |
| P04–P14 | Planned | Modules 06, 08, 09, 10, 17, 22, 23 and 27 have partial interface, uninstall-registry, SCM, process, certificate, security posture, restart-marker and Remote Desktop coverage. Other modules beyond the initial system collectors remain pending. |
| P15 delivery | Partial | Cross-published a self-contained win-x64 console executable. Release build and 17 synthetic assertions passed in the onboarding Linux workspace. Windows smoke coverage is configured in CI. The smoke test subsequently passed on Windows Server 2022. The broader OS and privilege matrix, performance, signing, SBOM and UAT remain outstanding. |

## Active reservations

| Task | Owner | Started (UTC) | Owned paths and conflict risk | Parallel work |
|---|---|---|---|---|
| WIN-06C | Codex IPv6 link inventory | 2026-12-09 | Module 06 collector, its fixtures and Windows smoke. README is outside this reservation. | Other independent collectors and reporting can proceed. |

## Parallel implementation queue

**Ready** work can begin from the current baseline. A dependency listed in **Gate** applies to the stated integration or live test. Jobs gated for live I/O can still develop pure contracts and synthetic fixtures within their own directories. Each comma-separated module ID is a separate task unless the row names a shared platform task.

Use one module-owned file or directory under `src/EMI.Infrastructure.Windows/Collectors/<ID>/` for Windows sources and `tests/EMI.Tests/Collectors/<ID>/` for corresponding tests. Feature projects for log parsing, scoped file I/O and database providers may be proposed at integration time. Reserve the central registration, CLI grammar, solution, shared schema, CI and this file for coordinated edits.

| Task | Status | Deliverable | Gate |
|---|---|---|---|
| CORE-01 | Verified (portable) | Centralize trusted registration and derive availability from registered collectors. Validate duplicate/unknown IDs, maintain deterministic scan order and add one integration point for each provider. | Existing contract |
| CORE-02A | Verified (Windows CI) | Mark topology observations as Restricted and propagate the maximum sensitivity to generated HTML and manifest artifacts. | Existing private report ACL |
| CORE-02B | Verified (portable) | Evaluate explicit, time-bound consent for an exact scan, module, operation and resource with a bounded request. | Synthetic fixtures and no live I/O |
| CORE-02 | Ready | Add capability results, consent and audit contracts, scoped adapter enforcement and path boundary tests. | Live scoped features depend on this |
| CORE-03A | Verified (portable) | Apply a cooperative deadline per collector, distinguish user cancellation from deadline expiry and preserve sequential isolation. | Synthetic fixtures |
| CORE-03 | Partial | Add isolated hard timeouts for unresponsive synchronous native calls and remaining scheduler budgets. | CORE-03A baseline |
| CORE-04A | Verified (portable) | Add a read-only integrity check for 0.1.0 report folders. Expose `emi validate --report`, check the manifest against artifact sizes and hashes, and test tampering and malformed input. | Existing report fixtures |
| CORE-04B | Verified (portable) | Gate generated synthetic report summaries against the versioned JSON Schema and verify malformed examples are rejected. | Existing fixtures and Linux CI |
| CORE-04 | Partial | Extend report validation beyond the tested schema fixture and Windows output ACL smoke. | CORE-04A and CORE-04B |
| CORE-05A | Verified (portable) | Add named profiles and explicit custom selection from Master Plan §5.2, keeping platform and operation gates intact. | CORE-01 delivered |
| CORE-05B | Verified (Linux terminal and cross-build) | Add interactive console navigation backed by the existing commands and preserve predictable behavior for automation. | CORE-05A |
| CORE-05 | Partial | Add profile-specific budgets and consent integration. | CORE-05A and CORE-02 |
| WIN-01A | Verified (Windows CI) | Separate execution context and report effective token elevation type and integrity label. | Local read APIs |
| WIN-01B | Verified (Windows CI) | Add read-only capability observations for a fixed registry key, SCM enumeration access and the machine root store. | Local read APIs |
| WIN-01 | Partial | Add remaining scoped capability probes and effective privilege details. | CORE-02 and Windows permission matrix |
| WIN-02A | Verified (portable) | Separate OS inventory and add recorded install time and inferred boot time. Preserve version, edition and architecture evidence. | Local APIs |
| WIN-02B | Verified (portable) | Report the currently running Windows firmware boot mode through GetFirmwareType. | Read-only Windows API |
| WIN-02 | Partial | Lifecycle, activation, features and security posture remain pending. | Local APIs |
| WIN-03A | Verified (portable) | Separate hardware inventory and add selected system, board and BIOS metadata with source and coverage. | Local APIs |
| WIN-03B | Verified (Windows CI) | Read processor 0 model and vendor labels from the Windows hardware registry. | Local read APIs |
| WIN-03C | Verified (Windows CI) | Report installed physical RAM separately from OS-usable RAM. | Local Windows API |
| WIN-03 | Partial | CPU topology, DIMM, GPU, sensor and physical disk inventory remain pending. | Local APIs |
| WIN-04A | Verified (portable) | Separate the fixed-volume collector and add volume GUID, label, free/used capacity and provenance. | Local Windows read APIs |
| WIN-04 | Partial | Physical disks, partitions, mount-only volumes and BitLocker coverage remain pending. | Local APIs |
| WIN-31A | Verified (portable) | Separate module 31 and add local .NET Framework 4 Full release evidence with conservative version mapping. | Local registry reads |
| WIN-31 | Partial | SDK/shared runtime inventory and approved environment metadata. | Route environment values through the CORE-02 policy |
| WIN-38A | Verified (portable) | Separate module 38 and collect locally configured Windows Time mode, peers and client settings with source and coverage. | Local registry reads |
| WIN-38 | Partial | Obtain live Windows Time synchronization source and last-sync evidence. Local and Group Policy configuration are collected separately. | Read-only Windows validation |
| WIN-08A | Verified (portable) | Add machine and current-user uninstall registry inventory with source coverage. | Local registry reads |
| WIN-08 | Partial | MSIX/AppX and expanded runtime inventory remain pending. | Local read APIs |
| WIN-09A | Verified (portable) | Enumerate Win32 services and their observed states and process IDs through SCM. | Local read APIs |
| WIN-09B | Verified (Windows CI) | Read bounded per-service start mode through SCM and distinguish configuration from observed runtime state. | Local SERVICE_QUERY_CONFIG access |
| WIN-09C | Verified (Windows CI) | Read the delayed automatic start flag for automatic services through SCM. | Local SERVICE_QUERY_CONFIG access |
| WIN-09 | Partial | Add service types and relationship details. | Local read APIs |
| WIN-06A | Verified (portable) | Read local interface identities and IP configuration, preserving prefixes, address families and per-adapter coverage. | Passive local APIs |
| WIN-06B | Verified (Windows CI) | Read interface index, MTU and IPv4 DHCP state per adapter using local IP properties. | Local read APIs |
| WIN-06C | In progress | Add IPv6 interface index and MTU with independent coverage. | Local read APIs |
| WIN-06 | Partial | Add route, endpoint and additional network metadata after interface inventory. | Local read APIs only |
| WIN-05, WIN-07 | Ready | Separate collectors for users/groups and firewall policy. | Read-only APIs; no network sweep or active probing |
| WIN-10A | Verified (portable) | Add bounded, read-only local process identity and memory snapshots. | Local process APIs |
| WIN-10B | Verified (portable and Windows scan regression) | Add cumulative process CPU time with explicit availability and units. | Local process APIs |
| WIN-10 | Partial | Add timed CPU sampling, process I/O and endpoint correlation. | WIN-10A and authorization for active diagnostics |
| WIN-17A | Verified (portable) | Read selected LocalMachine certificate stores and report public fingerprints and validity metadata. | Local read APIs |
| WIN-17B | Verified (Windows CI) | Report public-key and signature algorithm OIDs without key export or trust evaluation. | Local certificate stores |
| WIN-17C | Verified (portable) | Report the declared X.509 Key Usage extension flags from existing certificate stores. | Local certificate stores and synthetic extensions |
| WIN-17 | Partial | Add store coverage, extended key usage and offline-safe trust or binding analysis in later scopes. | WIN-17A and policy |
| WIN-11, WIN-18 | Ready | IIS topology and authorized event data. | Explicit scope gate for extra event channels or ETW, IIS fixture for live verification |
| WIN-23A | Verified (Windows CI) | Add read-only Windows restart-marker inventory with source-specific results. | Local registry reads |
| WIN-23 | Partial | Add installed KB, update history, support and policy metadata. | Local servicing and history APIs |
| WIN-27A | Verified (Windows CI) | Read local Remote Desktop settings and Group Policy values, retaining distinct sources. | Local registry reads only |
| WIN-27 | Partial | Add local listener evidence, firewall associations and WinRM configuration. | Local read APIs and scoped policy |
| WIN-22A | Verified (Windows CI) | Read selected UAC settings and the Secure Boot registry indicator, preserving source and uncertainty. | Local registry reads only |
| WIN-22 | Partial | Add Defender, TPM, BitLocker, VBS and additional posture evidence. | Local security APIs and scoped policy |
| WIN-28A | Verified (Windows CI) | Report Windows-visible CPU virtualization feature flags. | Local Windows API |
| WIN-28 | Partial | Hypervisor and VM inventory remain pending. | Local read APIs |
| WIN-20, WIN-21, WIN-24, WIN-26, WIN-37 | Ready | Separate collectors for scheduled tasks, startup, shares, drivers and licenses. | Local read APIs; scoped capabilities where required |
| WIN-25, WIN-29, WIN-30 | Gated | NTFS metadata, container metadata and backup evidence. | CORE-02 for scoped paths or privileged local services |
| APP-12, APP-13, APP-14, APP-15, APP-16 | Ready for fixtures | Application discovery, config precedence, passive DB connection metadata, dependencies/SBOM, log parsing and analytics. Develop separately from synthetic roots and inputs. | CORE-02 for live file access; distinct approval for active DB |
| FS-19 | Ready for fixtures | Scoped traversal and inventory with explicit limits. Test junctions, traversal, inaccessible paths and changed files. | CORE-02 for live traversal |
| ANALYSIS-32, ANALYSIS-33, ANALYSIS-34, ANALYSIS-35, ANALYSIS-40 | Ready for fixtures | App health, evidence graph, offline advisory matching, system health and versioned compliance rules. | Use synthetic normalized observations first; live correlation depends only on relevant producers |
| REPORT-39A | Verified (portable) | Check schema compatibility, machine identity evidence and equivalent planned module scope before comparing synthetic snapshots. | In-memory fixtures |
| REPORT-36, REPORT-39 | Ready for fixtures | Drift and comparison with partial coverage, integrity and version compatibility. | CORE-04 for live artifact validation |
| RELEASE-01A | Verified (Windows CI) | Expand the existing portable Windows smoke test across the new collectors and the report integrity CLI. | Windows runner for execution |
| RELEASE-01B | Verified (Windows CI) | Diagnose the Windows smoke failure and make its test failures visible in CI annotations. | GitHub-hosted Windows runner |
| RELEASE-01 | Gated | Clean Windows VM, standard/elevated/denied access, portable package test, performance, SBOM, signing and UAT. | Required roadmap checks and evidence for the claimed release scope |

Ready collectors can land separately. To complete one, validate its own outputs and request one registration entry. Completing all modules in a table row is not a prerequisite for integrating a single module.

## How a collector enters the scan

1. Reuse the catalog ID from the Master Plan and implement `ICollector` in a module-specific file. Keep Windows read APIs in the infrastructure project. Return `Collection` with typed observations, source, UTC time, units and explicit coverage. Do not have a collector invoke another collector.
2. Keep provider creation free of machine I/O. Perform work inside `CollectAsync`, honor cancellation, release native handles and keep intermediate state scoped to the current run. Shared prerequisites should come from immutable inputs or the orchestrator. Run cross-module correlation on normalized observations after collection.
3. Add a synthetic fixture and a failure-path test. When feasible, also prove that another selected collector still runs after the new collector fails. Test actual Windows behavior separately.
4. The integration owner adds one provider entry in `WindowsInventory.CreateCollectors()`. `CollectorRegistry` validates the ID and provides the same registration data to planning and scan execution. New catalog IDs, profile membership and schema changes require separate coordination.
5. Verify `emi modules`, `emi plan --module <ID>` and `emi scan --module <ID>` on Windows. The same renderer handles any module returning the current contract. Verify a combined scan with at least one existing module and report coverage honestly.

## Update after each change

Add a short entry at the end of this table in the same change that integrates a task. Update the status and evidence in the task row. Use **In progress**, **Partial**, **Verified**, or **Blocked** with a reason where applicable. When only synthetic tests pass, record those results and leave real Windows validation pending. Parallel branches should propose their status update in the PR and let the integration owner apply it at merge time if this file is shared.

| Date | Task | Delivered | Verification and next gate |
|---|---|---|---|
| 2026-12-08 | P01–P03 baseline | Portable inventory skeleton and six partial collectors in `35be930` | Linux build and 17 synthetic assertions passed. Windows smoke evidence pending. |
| 2026-12-08 | Development workflow | Added task ownership, integration procedure and development/verification rules | Documentation checked against the current collector contract and CLI. Implementation status remains at the documented baseline. |
| 2026-12-08 | CORE-01 | Shared collector registry now drives CLI availability and execution. Duplicate and unknown IDs are rejected, and scan order follows the plan. | Release build passed with zero warnings, 23 portable assertions passed, and catalog/custom CLI plans were checked. Live Windows verification remains pending. |
| 2026-12-08 | CORE-04A | Added `emi validate --report` for report 0.1.0 manifests, artifact sizes, SHA-256 hashes and checksum lists. | Release build passed with zero warnings, 36 portable assertions passed, CLI exit codes 0/2/4 verified. Live Windows validation and full JSON Schema checks are pending. |
| 2026-12-08 | WIN-38A | Module 38 is an independent collector. It reports local time, UTC offset and configured Windows Time mode, peers and client settings with registry provenance. | Release build passed with zero warnings, 48 portable assertions passed, CLI plan verified. Windows smoke coverage added; actual Windows execution and live synchronization telemetry remain pending. |
| 2026-12-08 | WIN-02A | Added an independent OS collector with the registry-reported install time, inferred boot time, and explicit missing, denied and unresolved registry statuses. | Release build passed with zero warnings, 56 portable assertions passed, CLI plan verified. Windows smoke coverage added; actual Windows execution remains pending. |
| 2026-12-08 | CORE-03A | Added cooperative per-collector deadlines and overrun classification. User cancellation is separate, and the next collector waits for current work to return. | Release build passed with zero warnings and 59 portable assertions passed. Hard timeouts for blocked native calls remain pending. |
| 2026-12-08 | WIN-31A | Module 31 now reports the registered .NET Framework 4 Full release and an inferred minimum version separately from the active EMI runtime. | Release build passed with zero warnings, 68 portable assertions passed, CLI selection verified. Live Windows registry verification remains pending. |
| 2026-12-08 | CORE-05A | Enabled all 11 named plan profiles plus explicit custom module selection. Existing collectors and permission gates determine availability. | Release build passed with zero warnings, 79 portable assertions passed, CLI selection and conflicting flag errors verified. Interactive workflow, profile budgets and consent handling are pending. |
| 2026-12-08 | WIN-04A | Extracted module 04 and added fixed-volume GUID paths, labels, caller-available space and inferred used bytes. | Release build passed with zero warnings, 87 portable assertions passed, CLI selection verified. Added Windows smoke coverage for the system volume; live Windows execution is pending. |
| 2026-12-08 | WIN-03A | Extracted module 03 and added system, board and BIOS metadata from explicit registry values while preserving CPU and RAM collection. | Release build passed with zero warnings, 92 portable assertions passed, CLI selection verified. Live Windows firmware reads are pending verification. |
| 2026-12-08 | WIN-08A | Added bounded machine and current-user uninstall registry display inventory and source coverage. | Release build passed with zero warnings, 97 portable assertions passed, CLI selection verified. Live Windows inventory and MSIX/AppX remain pending. |
| 2026-12-08 | WIN-09A | Added bounded, read-only local SCM service enumeration with documented state and PID semantics. | Release build passed with zero warnings, 102 portable assertions passed, CLI selection verified. Live Windows SCM validation, driver inventory and full service configuration remain pending. |
| 2026-12-08 | WIN-06A | Added bounded, passive local network interface, IPv4/IPv6 prefix, gateway and DNS metadata. | Release build passed with zero warnings, 108 portable assertions passed, CLI network profile verified. Live Windows reads, route tables and endpoint ownership remain pending. |
| 2026-12-08 | WIN-10A | Added bounded local process identity and memory snapshots. Reports preserve missing and inaccessible fields and distinguish working set from private memory. | Release build passed with zero warnings, 113 portable assertions passed, CLI selection verified. Live Windows reads, CPU sampling and I/O remain pending. |
| 2026-12-08 | WIN-17A | Added bounded, read-only public certificate fingerprint and validity inventory for selected machine stores. | Release build passed with zero warnings, 118 portable assertions passed, CLI selection verified. Live Windows store validation and trust/binding analysis remain pending. |
| 2026-12-08 | RELEASE-01A | Expanded Windows smoke checks to all 11 currently registered collectors and report integrity CLI validation before and after changing an owned fixture artifact. | Release build and 118 portable assertions passed, PowerShell parsed the script, and self-contained win-x64 cross-publish succeeded. Actual Windows execution remains pending. |
| 2026-12-08 | RELEASE-01A Windows run | GitHub Actions run 48108382549 built the win-x64 package. | Windows smoke step failed with exit 1. Public job annotations did not include the failing assertion; triage continues in RELEASE-01B. |
| 2026-12-08 | RELEASE-01B | Added CI failure phase diagnostics and corrected PowerShell propagation of expected native exit codes. | Both portable and Windows Server 2022 jobs passed in [GitHub Actions run 48109124909](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/actions/runs/48109124909) at `fbfb4af`. The portable package scanned all 11 registered collectors, verified report ACLs and accepted intact and rejected altered artifacts. |
| 2026-12-08 | WIN-01A | Extracted module 01 and added effective token elevation type and integrity RID with explicit unknown and inaccessible states. | Release build passed with zero warnings, 125 portable assertions passed, and the native Windows token smoke check passed in [GitHub Actions run 48109865249](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/actions/runs/48109865249). The broader permission matrix remains pending. |
| 2026-12-08 | CORE-02A | Classified network topology observations and report bundles that contain them as Restricted. Retained exact values and existing private output ACL. | Release build passed with zero warnings, 130 portable assertions passed, restricted output and ACL verified in [GitHub Actions run 48110551339](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/actions/runs/48110551339). Additional sensitive collectors and conditional encryption policy remain pending. |
| 2026-12-08 | WIN-01B | Added resource-specific read capability probes for the OS registry key, SCM enumeration access and the machine root store, with independent result states. | Release build passed with zero warnings, 132 portable assertions passed, PowerShell syntax checked, and win-x64 cross-publish succeeded. [Windows run 48111328161](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/actions/runs/48111328161) passed the native probes on Windows Server 2022. |
| 2026-12-08 | WIN-23A handoff | Work paused after reservation to prioritize the requested console menu. | No implementation changes were present; restart-marker inventory remains ready. |
| 2026-12-08 | CORE-05B | Added the interactive console menu for profile/custom scans, scope preview, module availability, permissions and report validation. Existing commands retain redirected output and exit codes. | Release build and 132 portable assertions passed, Linux pseudo-terminal integration passed, and the self-contained Windows executable was rebuilt. [GitHub Actions run 48156603572](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/actions/runs/48156603572) passed the terminal test on Linux and scan regression on Windows. The Windows job drove the CLI without opening the menu. |
| 2026-12-08 | WIN-23A | Added registry presence checks for three restart markers and an aggregate that preserves inaccessible results. Pending file rename paths are excluded. | Release build and 136 portable assertions passed, CLI and menu regression checks passed, and the win-x64 package was rebuilt. The direct Windows registry comparison passed on Windows Server 2022 in [GitHub Actions run 48156903296](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/actions/runs/48156903296). |
| 2026-12-08 | WIN-27A | Added passive Remote Desktop configuration with separate local and policy values, explicit unknown states and Restricted classification. | Release build and 141 portable assertions passed, CLI and menu regression checks passed, and the registry smoke check passed on Windows Server 2022 in [GitHub Actions run 48157711342](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/actions/runs/48157711342). Listener and WinRM evidence remain pending. |
| 2026-12-08 | CORE-04B | Added a CI check against Draft 2020-12 for a generated synthetic summary. It rejects bad schema versions, statuses, UUIDs, timestamps and non-scalar observation values. | Release build and 141 portable assertions passed, the actual synthetic report passed schema validation, all five mutations were rejected, and the menu regression passed. [GitHub Actions run 48159744792](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/actions/runs/48159744792) passed. The runtime integrity command retains its existing scope. |
| 2026-12-08 | WIN-22A | Added selected UAC settings and the Windows Secure Boot registry indicator as Restricted evidence. Missing, denied and malformed values remain distinct. | Release build and 146 portable assertions passed, schema and menu regression passed, and the registry smoke check passed on Windows Server 2022 in [GitHub Actions run 48160092437](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/actions/runs/48160092437). Broader posture coverage remains pending. |
| 2026-12-08 | WIN-09B | Added bounded, read-only SCM startup mode queries with independent status and configuration evidence. No service command lines or account data are emitted. | Release build and 149 portable assertions passed, menu regression passed, and the Windows Event Log service start mode matched the native result on Windows Server 2022 in [GitHub Actions run 48162118877](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/actions/runs/48162118877). Delayed start and dependency details remain pending. |
| 2026-12-08 | WIN-28A | Added processor virtualization capability observations from the Windows API. | Release build and 152 portable assertions passed, menu regression passed, and both feature reads were verified on Windows Server 2022 in [GitHub Actions run 48162785633](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/actions/runs/48162785633). Hypervisor and VM inventory remain pending. |
| 2026-12-08 | WIN-03B | Added exact processor model and vendor labels for logical processor 0 with registry provenance. | Release build and 153 portable assertions passed, menu regression passed, and Windows Server 2022 smoke matched the reported model to the registry in [GitHub Actions run 48176839655](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/actions/runs/48176839655). Full CPU topology remains pending. |
| 2026-12-09 | WIN-17B | Added signature and public-key algorithm OIDs without key export or trust evaluation. | Release build and 154 portable assertions passed, and Windows Server 2022 smoke matched both OIDs to the root-store certificate in [GitHub Actions run 48214413731](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/actions/runs/48214413731). Key usage and trust evaluation remain pending. |
| 2026-12-09 | WIN-03C | Added separately sourced installed physical RAM in bytes. An unavailable firmware result remains explicit. | Release build and 155 portable assertions passed. Windows Server 2022 smoke verified the new observation's source, unit and conditional consistency with usable RAM in [GitHub Actions run 48214712036](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/actions/runs/48214712036). Per-DIMM metadata remains pending. |
| 2026-12-09 | WIN-09C | Added the SCM delayed automatic start flag, with explicit unreadable and inapplicable states. | Release build and 156 portable assertions passed. Windows Server 2022 smoke passed in [GitHub Actions run 48215209641](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/actions/runs/48215209641). Service dependencies remain pending. |
| 2026-12-09 | CORE-02B | Added a single-request consent evaluator bound to the exact scan, module, operation, resource, time window and budget unit. | Release build passed with zero warnings and 174 portable assertions passed, alongside schema and CLI menu smoke checks. Trusted approval sources, audit, cumulative limits, resource canonicalization and live enforcement remain in CORE-02. |
| 2026-12-09 | WIN-06B | Added IPv4 interface index, MTU and DHCP state as Restricted local evidence. IPv4 absence and access failure remain distinct. | Release build and 157 portable assertions passed. The Windows Server 2022 smoke check passed in [GitHub Actions run 48215520396](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/actions/runs/48215520396). IPv6 link properties, routes and endpoint ownership remain pending. |
| 2026-12-09 | REPORT-39A | Added an in-memory compatibility check for snapshot schema, independently confirmed machine identity and matching planned scope. | Release build passed with zero warnings and 184 portable assertions passed. Validated input loading, observed-coverage assessment, field deltas and CLI integration remain pending. |
| 2026-12-09 | WIN-02B | Added observed BIOS or UEFI boot mode with explicit unreadable and unresolved states. | Release build passed with zero warnings, 190 portable assertions passed, schema and module planning checks passed, and the win-x64 package cross-published. Live Windows smoke remains pending. |
| 2026-12-09 | WIN-10B | Added cumulative process CPU time in milliseconds with an independent availability status. | Release build and 185 portable assertions passed. The Windows scan regression passed in [GitHub Actions run 48215942435](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/actions/runs/48215942435). The new field's numeric result was checked with fixtures; direct Windows comparison and timed utilization remain pending. |
| 2026-12-09 | WIN-17C | Added the declared X.509 Key Usage bitmask, preserving missing and unresolved extensions. | Release build passed with zero warnings, 193 portable assertions passed, and schema and module planning passed. Live Windows collection of these flags remains unverified. |
