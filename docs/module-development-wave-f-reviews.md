# Module development wave F: source and acceptance reviews

This is the separate thirty-review queue for [wave F](module-development-wave-f.md). Reviews produce evidence and a disposition; they do not count as a code change, release approval, or a completed module criterion. The implementation and review queues are both owned by Dot. Follow the [repository rules](../AGENTS.md) for reservation and delivery.

| ID | Review target |
|---|---|
| REVIEW-F01 | OS version source contracts |
| REVIEW-F02 | OS install-date wording audit |
| REVIEW-F03 | Hardware topology provenance |
| REVIEW-F04 | Hardware absent-evidence wording |
| REVIEW-F05 | Fixed-volume source contracts |
| REVIEW-F06 | Portable Windows-smoke diagnostics |
| REVIEW-F07 | IPv4/IPv6 family reporting semantics |
| REVIEW-F08 | Application inventory provenance |
| REVIEW-F09 | Service source and coverage labeling |
| REVIEW-F10 | Process report accessibility |
| REVIEW-F11 | Certificate metadata presentation |
| REVIEW-F12 | IIS fixture readiness |
| REVIEW-F13 | Configuration report privacy labels |
| REVIEW-F14 | Database synthetic evidence contract |
| REVIEW-F15 | Application-log synthetic fixture coverage |
| REVIEW-F16 | Task Scheduler user-facing descriptions |
| REVIEW-F17 | Startup inventory wording |
| REVIEW-F18 | Update/restart result semantics |
| REVIEW-F19 | Driver display limitations |
| REVIEW-F20 | Virtualization wording |
| REVIEW-F21 | Installed .NET report guidance |
| REVIEW-F22 | Time configuration versus observed sync |
| REVIEW-F23 | HTML keyboard navigation source audit |
| REVIEW-F24 | Module filter empty state review |
| REVIEW-F25 | Offline HTML behavior checklist |
| REVIEW-F26 | Workbook typing interoperability |
| REVIEW-F27 | JSON compatibility review |
| REVIEW-F28 | Comparison coverage documentation |
| REVIEW-F29 | Module rubric arithmetic and traceability |
| REVIEW-F30 | Release and hosted-evidence checklist |

## REVIEW-F01: OS version evidence contract

- Source at `c3dcbf2`: [collector, runtime fields](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/blob/c3dcbf26f864df64fe2c1ec022960e7a4e375200/src/EMI.Infrastructure.Windows/Collectors/02/WindowsOsCollector.cs#L49-L56), [collector, registry and agreement](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/blob/c3dcbf26f864df64fe2c1ec022960e7a4e375200/src/EMI.Infrastructure.Windows/Collectors/02/WindowsOsCollector.cs#L87-L152), and [portable comparison cases](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/blob/c3dcbf26f864df64fe2c1ec022960e7a4e375200/tests/EMI.Tests/Collectors/02/WindowsOsTests.cs#L100-L117).
- Result: observed OS version and architecture remain separate from configured numeric registry build/revision. The inferred agreement is `Match` or `Different` only when both values are comparable; an absent or malformed source leaves it unresolved. The original source status keeps the reason, including denied access.
- Existing acceptance: the portable matrix covers matching, differing, absent and malformed configured values and absent runtime build. [Hosted run 48270442809](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/actions/runs/48270442809) independently compared runtime build and OS bit width against CIM; it did not confirm an exact CPU ISA or lifecycle state.
- Follow-up: add one assertion for access-denied `CurrentBuild`: registry numeric evidence remains `NotAccessible`, derived agreement is `Unresolved`, and observed runtime version survives. No change to production behavior recommended.

## REVIEW-F02: Windows installation timestamp wording

- Source: [collector timestamp and scope](../src/EMI.Infrastructure.Windows/Collectors/02/WindowsOsCollector.cs#L121-L132) ties `registryReportedInstallTimeUtc` and `registryReportedInstallTimeScope` to the same registry value. A usable snapshot says `CurrentRegistryRecordOnly`; unavailable data retains its original status. [HTML rows](../src/EMI.Reporting/ReportWriter.cs#L377-L388) render technical field names rather than OS-specific display labels. [Module 02's status](project-status.md#module-02) correctly leaves original-installation attribution open.
- Finding: the existing schema avoids an unsupported first-installation assertion, but the general HTML row does not explain the timestamp's limited meaning beside the date. A short display-only label should say “Windows registry install time” with a note that an upgrade can change the registry record. Keep the existing JSON keys and do not infer that an upgrade actually happened.
- Acceptance proposal: a synthetic Module 02 report shows the note and known value, and the same bundle with absent or denied evidence shows an unavailable state without inventing a date. Assert the raw JSON field remains unchanged. This source review did not run Chromium or change the report.

## REVIEW-F03: Processor topology provenance

- Source: [collector fields](../src/EMI.Infrastructure.Windows/Collectors/03/WindowsHardwareCollector.cs#L97-L108) separate process-visible count, all-group active count, package rows, and logical masks under core records. [Parser](../src/EMI.Infrastructure.Windows/Collectors/03/WindowsProcessorTopology.cs#L57-L65) does not trust a WOW64 mask as full logical topology. [Windows smoke](../tests/WindowsSmoke.ps1#L165-L193) compares package, enabled core and logical topology against a CIM aggregate.
- Result: [hosted topology run](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/actions/runs/48252724796) establishes agreement on its Windows fixture only. It does not show behavior under deliberately restricted process affinity, multiple processor groups, or WOW64. The legacy cache comparison is not an all-groups proxy.
- Recommendation: keep the three logical-count labels distinct in reports. An isolated future acceptance run with an explicitly restricted child process should compare its process-visible count separately from all-group active counts; an unavailable multi-group fixture must be marked unrun. No additional Windows execution or product change was made for this review.

## REVIEW-F04: Missing hardware evidence and HTML wording

- Source: [hardware collector](../src/EMI.Infrastructure.Windows/Collectors/03/WindowsHardwareCollector.cs#L70-L78) distinguishes a failed installed-memory read from invalid supplied evidence. [Cache rows](../src/EMI.Infrastructure.Windows/Collectors/03/WindowsHardwareCollector.cs#L137-L167) additionally distinguish a partial measured result from an unavailable value. [HTML renderer](../src/EMI.Reporting/ReportWriter.cs#L380-L392) renders the status instead of a null value, but then appends the unit even to status text.
- Finding: a missing byte-valued observation can render as “NotAccessible bytes” or “Unresolved bytes.” This does not invent a numeric zero, but presents the unit as part of the status and makes the evidence harder to understand. Suppress the display unit only for null-valued observations; keep JSON schema, provenance and units intact, and keep the unit on real zero and partial measured results.
- Acceptance proposal: one offline hardware fixture each for missing installed RAM, partial cache total and a comparable zero-byte installed-minus-usable difference; assert text, status, units, and absence of false numeric claims. Source-only review; no browser test executed.

## REVIEW-F05: Fixed-volume metric source contracts

- Source: [volume collector](../src/EMI.Infrastructure.Windows/Collectors/04/WindowsVolumeCollector.cs#L114-L145) derives used bytes from total size and total free, not caller-available space. The native [sampling adapters](../src/EMI.Infrastructure.Windows/Collectors/04/WindowsVolumeCollector.cs#L228-L242) read those three values separately and compute allocation size only from sectors per cluster and bytes per sector. [WIN-04N's synthetic regression](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/commit/fc3c50b4399782edc456aef237b97387c0d48f47) confirms caller space cannot override internal capacity consistency.
- Finding: each raw capacity row is labeled only `System.IO.DriveInfo`, though the downstream usage row is specific. Preserve field identifiers, classification and arithmetic; consider showing the exact property for each raw value in the human-readable provenance. Verify the three labels separately against a synthetic quota case (capacity 1,000 bytes, total free 400, caller available 200, used 600).
- [Hosted fixed-volume run](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/actions/runs/48269404919) compared the system NTFS allocation unit with CIM BlockSize. It does not validate mount-only volumes, other filesystems, quota behavior or physical disk geometry. No new runtime or report changes in this review.

## REVIEW-F06: Windows smoke diagnostic stages and exit codes

- Source: [Windows smoke entry](../tests/WindowsSmoke.ps1#L8-L28) treats application exit 1 as expected partial coverage only when the report and selected modules are valid. The final deliberate integrity mutation expects exit 4; PowerShell explicitly exits 0 after the assertions. [CI invokes the smoke against the self-contained Windows package](../.github/workflows/ci.yml#L30-L40), not the portable fixture suite alone.
- Finding: the catch records the stage, script line and exception type, but the last native exit code can belong to a prior successful command when a later PowerShell-only stage fails. Its label says “Last native,” not “stage exit,” so avoid diagnosing that stage from the code alone. A follow-up should attach the code to a named native operation and distinguish assertion failures with no corresponding native exit.
- Acceptance proposal: in a disposable Windows fixture, simulate successful partial scan plus a later report assertion failure; the diagnostic should identify the assertion stage and not attribute the previous exit 1 to it. Do not publish report contents; preserve the workflow's nonzero failure exit. No workflow change or new execution was performed for this review.

## REVIEW-F07: IPv4 and IPv6 prefix coverage

- Source: [bounded local sampling and family-aware prefix checks](../src/EMI.Infrastructure.Windows/Collectors/06/WindowsNetworkCollector.cs#L90-L115), [four aggregate counters](../src/EMI.Infrastructure.Windows/Collectors/06/WindowsNetworkCollector.cs#L171-L176) and [fixture coverage](../tests/EMI.Tests/Collectors/06/WindowsNetworkTests.cs). No active packets or endpoint verification are part of the counters.
- Finding: the summary excludes invalid prefix lengths, but the per-record row still renders any supplied integer as present. A malformed synthetic prefix can therefore appear present in the detailed report even though it is excluded from known-prefix coverage.
- Recommendation: apply the same family validation to detailed unicast rows and mark invalid input unresolved without retaining the invalid integer; retain a real zero-length prefix and distinguish absent prefixes. Test IPv4 0/32/33 and IPv6 0/128/129 plus absent values; assert detail and aggregation agree, and no new addresses or reads appear. This was source review only.

## REVIEW-F08: Software registration versus deployment provenance

- Source: [Windows uninstall inventory](../src/EMI.Infrastructure.Windows/Collectors/08/WindowsSoftwareCollector.cs) reports named, bounded registry registrations and independent machine/current-user coverage. [Application hosting hints](../src/EMI.Application/Analysis/ApplicationHostingHints.cs) infer evidence from normalized static signals. [Module 12 status](project-status.md#module-12) explicitly leaves approved-root discovery and verified application identity open.
- Finding: identical displayed names, version strings or registry identifiers across views do not establish that observations represent the same unique installation. A hosting hint also does not prove a running application. Keep these records separate in aggregation and display until a distinct, consented relationship source provides evidence.
- Acceptance proposal for identity reconciliation: synthetic rows with the same display name across machine and user views, followed by two distinct approved root observations and a static hosting hint. Verify that neither the counters nor the report silently create a running instance or merge distinct identities. This review did not execute a collector or verify real installed software.

## REVIEW-F09: Service state and configured startup

- Source: [per-service state, process ID and startup configuration](../src/EMI.Infrastructure.Windows/Collectors/09/WindowsServiceCollector.cs#L61-L125) keep observed state and process hosting separate from configured startup mode and delayed-start flag. Automatic services with an unavailable flag are counted separately from explicit false in [coverage](../src/EMI.Infrastructure.Windows/Collectors/09/WindowsServiceCollector.cs#L152-L162).
- Finding: a stopped service may be configured to start automatically; an automatic service whose flag was not read cannot be labeled “immediate.” Do not infer either observed state from configuration or disabled delay from missing evidence. Generic report consumers should provide explicit “Observed state” and “Configured startup” display labels without altering raw field keys.
- Acceptance proposal: one normalized stopped/automatic/delay-denied service, one running/manual service and one automatic service with explicitly false delay. Verify both columns and the aggregate distinguish state, plan and unavailable flags, without matching on localized display names. Review did not perform a new SCM read.

## REVIEW-F10: Accessible process observations

- Source: [process observations](../src/EMI.Infrastructure.Windows/Collectors/10/WindowsProcessCollector.cs#L43-L95) retain a snapshot identity, observed values, unavailable states and units. [Offline HTML](../src/EMI.Reporting/ReportWriter.cs#L361-L393) provides a focusable scroll region, column headers, pagination feedback and generic detail rows. Its entity and field cells are both ordinary data cells, so table navigation has no process-metric row header.
- Recommendation: add accessible row-header association for the metric and clear visible labels for resident memory versus cumulative CPU time, while preserving the original machine-readable keys and report restrictions. Do not treat a process snapshot as a timeline or PID alone as a durable identity.
- Acceptance proposal: use an offline synthetic module with two different snapshots sharing PID, one valid zero and one denied metric. Verify keyboard table focus, row headers and status after pagination in the accessibility tree. No browser run or live process read was performed by this review.

## REVIEW-F11: Public certificate time validity versus trust

- Source: [public certificate observations](../src/EMI.Infrastructure.Windows/Collectors/17/WindowsCertificateCollector.cs#L68-L142) compute time validity from the sampled clock and certificate dates. The [collector coverage summary](../src/EMI.Infrastructure.Windows/Collectors/17/WindowsCertificateCollector.cs#L167-L172) says trust was not evaluated; the [README](../README.md) likewise excludes live trust evaluation and private keys.
- Finding: portable readers that consume only detailed rows see a time-validity status but not an explicit unchecked trust or revocation value. Do not equate time validity, self-signed declarations or membership in a root store with a successful chain verdict. Recommend an explicit report-only scope annotation regardless of time validity, without creating any implied verdict.
- Acceptance proposal: render two synthetic public certificates, one within its dates and one expired, plus a copy in a second store. Check that offline HTML and normalized output distinguish time validity from unevaluated trust and revocation without connecting to network services or accessing private keys. No new runtime or trust test was performed.

## REVIEW-F12: IIS fixture readiness

- Source: [IIS topology coverage](../src/EMI.Application/Analysis/IisTopologyCoverage.cs) and [application pool readiness](../src/EMI.Application/Analysis/IisAppPoolReadiness.cs) interpret normalized inputs. Their [topology fixtures](../tests/EMI.Tests/Analysis/IisTopologyCoverageTests.cs) and [pool fixtures](../tests/EMI.Tests/Analysis/IisAppPoolReadinessTests.cs) do not furnish a live Windows IIS producer. [Module 11 status](project-status.md#module-11) leaves effective configuration, SNI, virtual-directory and worker observations open.
- Finding: portable evidence is enough to test ambiguous ownership and invalid assignments; it cannot establish local IIS permissions, installed roles or configured versus effective binding identity. Do not equate pool configuration with a running worker.
- Acceptance proposal for a separately prepared disposable Windows fixture: two configured sites with distinct virtual-directory roots, one ambiguous or unavailable binding row, and a configured pool with no worker. Verify provenance and permission outcomes from read-only observations, then compare a sanitized fixture manifest before and after to prove no changes. No IIS installation, activation, real site access or live verification was performed.

## REVIEW-F13: Configuration presence and privacy labels

- Source: [presence precedence](../src/EMI.Application/Analysis/ConfigurationPresencePrecedence.cs) accepts only a logical priority and a normalized presence flag. Its bounded summary contains outcome counts only; [synthetic tests](../tests/EMI.Tests/Analysis/ConfigurationPresencePrecedenceTests.cs) cover unavailable higher priorities and malformed outcomes. [Master plan §13](../EMI-MASTER-PLAN-v1.0.0.md#133-effective-configuration-and-provenance) distinguishes configured, inferred and verified values.
- Finding: the model deliberately has no configuration key, raw value, file path or runtime effective value. A consumer must not label a result “effective configuration” or interpret a bare zero as proof of absence when the summary has no evidence or exceeded its scope. An applicable, unexamined high priority should be Unknown, not silently skipped.
- Acceptance proposal: display “Configuration presence (normalized)” for bounded synthetic rows. Include an unexamined higher scope, a known absent scope and exceeded input. Assert no identities or values appear in serialized output and no runtime-effective claim is rendered. This review did not read or parse real configuration.

## REVIEW-F14: Database provider hints and declarations

- Source: [provider catalog](../src/EMI.Application/Analysis/DatabaseProviderCatalog.cs) recognizes exact, supplied invariant or package identifiers; [coverage model](../src/EMI.Application/Analysis/DatabaseProviderCoverage.cs) counts hints and declaration combinations without asserting a detected engine, a version match or connectivity. [Portable fixtures](../tests/EMI.Tests/Analysis/DatabaseProviderCoverageTests.cs) operate on synthetic normalized inputs.
- Finding: several matching hints may describe one integration; a different family in an independent group is not a conflict. An aggregate provider hint match must not be presented as a count of databases or as verification of any endpoint. `LimitExceeded` is a no-result signal, not observed zero coverage.
- Acceptance proposal: supply synthetic duplicated exact hints in one group, exact hints from two families in separate groups, and an over-budget list. Verify identities are not inferred, distinct group semantics hold, and no raw connection material leaves the normalized output. This review did not use any database or read its settings.

## REVIEW-F15: Application-log synthetic fixture coverage

- Source: [window analysis](../src/EMI.Application/Analysis/DiagnosticTimeWindow.cs) distinguishes an explicit observed zero, unsupplied severities and unmapped rows. [Bucket coverage](../src/EMI.Application/Analysis/DiagnosticBucketCoverage.cs) requires caller-confirmed observation before calling a timestamp-free UTC hour empty. [Fixtures](../tests/EMI.Tests/Analysis/DiagnosticBucketCoverageTests.cs) operate on timestamps, not parsed messages.
- Finding: complete normalized severity coverage cannot be promoted to proof of one source's retention or entire historical log coverage. The observed interval union expresses only evidence supplied by the caller. Clarify that independent readiness and coverage signals are not independent confirmation of the same upstream source.
- Acceptance proposal: normalized data for a window with one explicitly observed empty hour, a genuine zero for a required severity, a timestamp at the exclusive boundary, and a distinct unobserved hour. Verify the report does not call the unobserved hour empty or claim to have read retained logs. No real log, parser or message payload was accessed in this review.

## REVIEW-F16: Task Scheduler user-facing descriptions

- Source: [Task Scheduler collector](../src/EMI.Infrastructure.Windows/Collectors/20/WindowsScheduledTaskCollector.cs) reports bounded root, Defrag and Time Synchronization samples. It preserves current state, configured enabled flag and distinct folder availability. [Fixtures](../tests/EMI.Tests/Collectors/20/WindowsScheduledTaskTests.cs) model absent and denied folders, truncated counts, individual row failures and an unresolved state.
- Finding: “Observed Task Count” is the count of visible sampled rows from a selected folder, not the number of tasks configured on the machine. An enabled task need not be running, and a complete readable folder does not prove trigger, history, action or principal coverage. Recommend a visible “Sampled tasks” label alongside explicit folder coverage and independent enabled/state labels.
- Acceptance proposal: synthetic evidence for an enabled/queued task, a disabled task, an empty readable folder and a truncated folder. Verify HTML shows count semantics and does not infer a last-run time, triggers, an action or a principal. This was source review only; no tasks were run or modified.

## REVIEW-F17: Startup registration inventory wording

- Source: [startup collector](../src/EMI.Infrastructure.Windows/Collectors/21/WindowsStartupCollector.cs) enumerates names only from fixed Run and RunOnce registry views. It ignores the unnamed/default entry, never reads command data, and keeps machine versus current-user scope and view coverage distinct. [Synthetic tests](../tests/EMI.Tests/Collectors/21/WindowsStartupTests.cs) establish empty, missing, denied and capped cases.
- Finding: an “empty view” in this collector means no sampled **named** registrations, not an empty registry key, an absent Startup folder or proof that no application starts automatically. Prefer “No named Run/RunOnce entries observed” for the empty state, without reporting the unnamed value or command.
- Acceptance proposal: supply one synthetic view containing only an unnamed entry, one empty readable view and one missing view. Verify the first two are described as no named registrations, the missing view stays unavailable, and a separate sampled machine registration is not described as executed. No live startup item or command was read.

## REVIEW-F18: Windows Update and restart marker semantics

- Source: [restart-marker collector](../src/EMI.Infrastructure.Windows/Collectors/23/WindowsUpdateCollector.cs) samples three documented registry marker locations and returns evidence of presence only, never the pending file-operation value. [Synthetic tests](../tests/EMI.Tests/Collectors/23/WindowsUpdateTests.cs) establish known absent, observed present, mixed and completely unreadable cases.
- Finding: no sampled marker is not a Windows-wide “no restart required” verdict. A marker observed amid a denied source establishes only that at least one sampled marker was present; it does not identify a complete set or establish that a specific update caused it. Scope text should remain visible beside status, rather than only in a technical coverage row.
- Acceptance proposal: render an all-negative readable sample, a mixed positive/denied sample and a fully denied sample. Verify the three user-facing descriptions avoid update history, final reboot requirements and uncollected file payload. This review did not interact with Windows Update.

## REVIEW-F19: Driver inventory scope and labeling

- Source: [driver collector](../src/EMI.Infrastructure.Windows/Collectors/26/WindowsDriverCollector.cs) reports visible local SCM driver services, their observed states and type codes. It does not enumerate PnP devices, driver packages or binaries; [portable fixtures](../tests/EMI.Tests/Collectors/26/WindowsDriverTests.cs) model truncation and unresolved state and type.
- Finding: the report's “Drivers” title should not be read as a device or loaded-binary census, nor establish signer or package coverage. A sampled running SCM entry is an observation about that entry. Preserve type code and readiness separately without assigning a process identifier or interpreting an unknown code as a supported type.
- Acceptance proposal: synthetic kernel-running, filesystem-stopped and unmapped rows plus a truncated empty sample. Assert the visible label says “Sampled SCM driver services,” the partial evidence stays explicit and no device, signer, package or binary claim appears. No live driver data or binaries were read.

## REVIEW-F20: Virtualization observation wording

- Source: [virtualization collector](../src/EMI.Infrastructure.Windows/Collectors/28/WindowsVirtualizationCollector.cs) collects two Windows feature flags and the x86/x64 process-visible hypervisor bit. It keeps a missing observation distinct from a clear bit. [Module 28 status](project-status.md#module-28) leaves Hyper-V and WSL inventory unresolved.
- Finding: neither a clear hypervisor bit nor a negative firmware feature flag establishes “no virtual machine” or “virtualization disabled on the physical host.” A set bit does not identify a vendor, a VM, or a root versus guest partition. Use wording tied to the exact observed feature and architecture.
- Acceptance proposal: normalized samples with bit set, bit clear and unsupported probe while an independent Windows feature flag is present. Verify text preserves those three outcomes and does not infer a vendor or an inventory. This source review did not make a new CPU, host or VM query.

## REVIEW-F21: .NET registrations versus usable installations

- Source: [runtime collector](../src/EMI.Infrastructure.Windows/Collectors/31/WindowsRuntimeCollector.cs) reports the actual EMI process runtime and process architecture separately from Framework, shared-runtime and SDK registry declarations. [Fixtures](../tests/EMI.Tests/Collectors/31/WindowsRuntimeTests.cs) model registry scopes and classification. [Module 31 status](project-status.md#module-31) does not claim unregistered runtime paths or approved tool coverage.
- Finding: installer-registered X64 or ARM64 is not the architecture of the running EMI process; a registered version does not prove a usable on-disk installation. Registry availability and aggregate count availability should remain visible next to “SDK versions registered,” not an unqualified “installed SDKs” label.
- Acceptance proposal: offline fixture with two declared architectures, an unavailable installer scope and an independently known EMI process architecture. Verify the three categories remain separate and no file/system search, tool execution, or on-disk assertion is implied. No runtime was launched for the review.

## REVIEW-F22: Windows Time configuration versus observed synchronization

- Source: [Windows Time collector](../src/EMI.Infrastructure.Windows/Collectors/38/WindowsTimeCollector.cs) reports a local clock sample separately from service and policy registry declarations. [Module 38 status](project-status.md#module-38) leaves actual synchronization, source and last successful sync open.
- Finding: a configured peer, declared mode or observed UTC offset cannot establish a live peer, correct clock, policy application, or time of last synchronization. Keep service and policy declarations side by side and label each configured. Report live sync as unverified, independently of local clock conversion.
- Acceptance proposal: synthetic local and policy declarations disagree, with an observed UTC offset and no live synchronization evidence. Render both declarations without picking a winner, and assert no “last synced” date appears. Review used no network call or time-service mutation.

## REVIEW-F23: Offline HTML keyboard navigation

- Source: [offline report renderer](../src/EMI.Reporting/ReportWriter.cs) uses real links and disclosure summaries. Its [Chromium fixture](../tests/ReportDashboardBrowserSmoke.cjs#L223-L252) exercises 40 keyboard-accessible module targets, keeps the target collapsed after a jump, and checks return focus plus forward Tab movement. Separate tests check named regions and coverage descriptions.
- Finding: existing assertions of active element and URL position do not by themselves establish that the keyboard focus indicator stays visibly on screen at narrow viewport widths or zoom. Returning to a module link should preserve a visible focus ring and not jump past the expected reverse navigation target.
- Acceptance proposal: synthetic 40-module narrow-viewport fixture using keyboard only. Check the focused summary's visible bounds and a discernible focus style, then return to the index and assert neighboring forward and reverse Tab order without automatically opening a section. No fresh Chromium test was run as part of this source review.

## REVIEW-F24: Empty module filter versus an empty scan

- Source: [offline module navigator](../src/EMI.Reporting/ReportWriter.cs) has two different empty paths: rendering a scan with no module results, and filtering a populated scan to zero matches. For populated reports the client-side text includes the unchanged total; clearing query and exact status restores the cards. The [Chromium test](../tests/ReportDashboardBrowserSmoke.cjs) asserts filtered counts and recovery guidance.
- Finding: no search matches does not mean the scan recorded no modules. Keep the true-empty message separate, do not render a dead Clear button for an empty scan, and make the original result count available to assistive technology while filters are active.
- Acceptance proposal: use two independent synthetic fixtures, one with no runs and one populated then filtered to zero. Verify the true-empty report has no filter controls, while the filtered report announces zero of the original total and offers a working reset. No new browser test was executed for this source review; keyboard recovery is tracked separately.

## REVIEW-F25: Offline report checklist and integrity boundaries

- Source: [markup policy test](../tests/test_report_html_policy.py) checks allowed document structure and emitted inline-policy hashes. [Chromium fixture](../tests/ReportDashboardBrowserSmoke.cjs) asserts that only the supplied local fixture may be requested, validates the no-JavaScript fallback, and checks print without active filtering. [README](../README.md) separately describes manifest integrity, private output and the lack of report-author authentication.
- Finding: these are separate claims. A page may render offline while its bundle fails validation; a valid bundle still does not establish author identity. A disabled-JavaScript environment should retain native module disclosure and print, without promising enhanced filters.
- Acceptance proposal: for a synthetic local bundle, validate before review, render with networking disabled and scripts disabled, confirm native disclosure and readable print, and separately verify that a harmless modified copy is rejected by the validator. Present each result independently, never label the report authenticated. No new browser or bundle validation was run for this review.

## REVIEW-F26: Workbook typing and spreadsheet interoperability

- Source: [workbook writer](../src/EMI.Reporting/ModuleCoverageWorkbook.cs#L224-L248) writes small byte counts as explicitly numeric cells, and stores values over the supported precision threshold as exact text. [Hardware-sheet fixtures](../tests/EMI.Tests/Reporting/WorkbookHardwareSheetTests.cs) inspect OOXML and check the numeric/text boundary and absence of unsafe or unrelated content. The [export matrix](report-export-matrix.md) keeps desktop application acceptance separate.
- Finding: an intentionally textual large integer should not be normalized to a number by a consumer, or it may lose precision. A missing measurement should remain absent rather than become a typed zero. Preserve the unit and distinguish exact stored text from numeric arithmetic convenience.
- Acceptance proposal: a minimal synthetic workbook with an observed zero, a missing measurement, a largest supported numeric integer and a larger exact-text integer. Test underlying OOXML and verify the resulting display and reopening in desktop Excel or explicitly mark that part unrun. This source review did not open Excel or export user data.

## REVIEW-F27: JSON compatibility boundaries

- Source: the [published summary schema](../schemas/summary-0.1.0.schema.json) identifies the expected schema version and closes the envelope, run and observation object shapes. [Schema smoke](../tests/ReportSchemaSmoke.py) independently verifies emitted JSON and rejects the wrong schema version, undefined status, invalid IDs/timestamps and object-valued scalar observations.
- Finding: adding a valid observation under an existing module is different from adding a new structural JSON property or changing version. A consumer should enforce supported version and required metadata without hard-coding the complete list of observation field strings. Missing values retain their status, not a coerced zero or a new guessed type.
- Acceptance proposal: compare a synthetic report with one additional valid labeled observation to copies with unknown structural keys and unsupported versions. Only the valid observation addition should pass the published schema. This review did not execute a schema migration or alter the writer.

## REVIEW-F28: Comparison coverage and result wording

- Source: [review guide](report-review.md) requests independent machine-identity confirmation, and [snapshot compatibility](../src/EMI.Reporting/SnapshotCompatibility.cs) checks schema and planned scope. [Field comparison](../src/EMI.Reporting/SnapshotFields.cs) limits automatic comparison to selected stable fields and treats evidence quality separately. [Portable identity regression](../tests/SnapshotIdentitySmoke.py) checks two distinct synthetic scans with equal evidence.
- Finding: zero confirmed changes has two different meanings: matching comparable fields, or insufficient comparable evidence. The summary distinguishes these with `hasComparableFields` and `hasUncertainFields`. Documentation should explain these flags next to the no-change result so a missing observation is not interpreted as stable.
- Acceptance proposal: compare one known pair with no changes and two incomplete pairs with no confirmed changes; label only the first “comparable fields unchanged” and retain uncertainty for the others. No live machine reports were compared as part of this source review.

## REVIEW-F29: Module rubric arithmetic and traceability

- Source: [the module ledgers](../src/EMI.Application), [status generator](../tools/generate_project_status.py) and [published matrix](project-status.md). Rebuilt the status from main at [`6a0da33`](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/commit/6a0da33d38367486152391e5f760858dfe89c75e). The generated markdown matched the published content exactly after excluding the evidence snapshot header.
- Independently summed 40 distinct module rows: 96 evidenced of 232 criteria (41.4%), leaving 136. There were 35 partially implemented modules and five not started. Checked every displayed per-module percentage against the console's integer truncation rule; the aggregate uses the weighted numerator and denominator, not a mean of rounded module percentages.
- Findings: queued work, curated source reviews and partial synthetic slices must not promote a criterion until its complete intended deliverable is reproducibly verified. Platform acceptance is a separate column. No rubric row, release status or module percentage was changed in this audit.

## REVIEW-F30: Release evidence and hosted limits

- Source: [release verification](release-verification.md) requires exact candidate identity, artifact digest and explicit scenarios by Windows build and privilege. Recent scoped results include [hosted SDK registry coverage](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/actions/runs/48279992539) and [offline Chromium keyboard behavior](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/actions/runs/48282512926). The [security and quality overview](security-and-quality.md) keeps scanning separate from absence-of-vulnerabilities claims.
- Findings: portable fixture counts, disposable Windows smoke and a LibreOffice round trip establish three independent kinds of evidence. They do not prove all Windows configurations, Desktop Excel, signed artifacts, completed release security review or operator acceptance. IIS/log verification is still synthetic; see [handoff](iis-log-handoff.md) for missing authorized fixtures.
- Acceptance proposal: for a separately approved candidate, record exact SHA and package digest, run the applicable Windows privilege and compatibility matrix, verify Desktop Excel with a synthetic workbook, and track signing/SBOM and operator approval separately. No release, signing or owner acceptance was performed in this review.
