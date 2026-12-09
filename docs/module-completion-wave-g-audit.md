# Wave G remaining-task module audit

At the audit, **57 of the 60 wave G tasks remain**. MOD-G04, MOD-G12 and MOD-G13 were delivered; only MOD-G04 has sufficient evidence for complete criterion credit. The overall queue is **63/120** and the published implementation ledger is **97/232 (41.8%)**, independently of task counts.

| State | Count | Execution rule |
|---|---:|---|
| Candidate | 15 | Start with real implementation and exact criterion acceptance. Credit only when actual output and scoped checks prove the whole criterion. |
| Partial | 23 | Work on the useful module capability, then close the verification/provenance gaps. A synthetic slice alone does not close the row. |
| Gate | 13 | Record the missing approved fixture, schema or dependency. Do not substitute a count-only task or active access. |
| Verify | 6 | Acceptance only: closes a gate when actual allowed fixture runs, not additional implementation credit. |

Immediate implementation order: **MOD-G50** (application deployment evidence), **MOD-G32** (normalized application health), **MOD-G47** (installed software duplicates) and **MOD-G10** (process identity/window correctness), after checking availability and existing ownership. IIS and application-log work stays with the maintainer, governed by [the direct handoff](iis-log-handoff.md); safely continue independent fixtures, but keep real installed IIS, SNI and locked-file acceptance pending until disposable evidence exists. Preserve all [active reservations](../DEVELOPMENT-STATUS.md#active-reservations).

All rows below retain their exact criterion mapping in [the queue](module-completion-wave-g.md). For completion require an actual result at the intended entry point, evidence for missing and denied cases when applicable, compatible output, and a recorded confirmation. Never infer module, Windows or release completion from the queue count.

| Task | Module criterion | State | Next acceptance or explicit gate |
|---|---|---|---|
| MOD-G01 | 01.1 | Gate | Run a disposable Windows standard/elevated/service-account matrix; verify no auto-elevation and record evidence per identity. |
| MOD-G02 | 02.2 | Partial | Build dated lifecycle mapping first; complete with explicit activation and join evidence or record supported-OS prerequisites. |
| MOD-G03 | 03.1 | Partial | Add measurable DIMM and clock evidence under hardware; confirm the topology/cache/clock/memory-module contract on a representative fixture. |
| MOD-G05 | 05.4 | Partial | Add allowlisted read-only account-policy observations and separate denial; complete with an authorized local policy fixture. |
| MOD-G06 | 06.1 | Partial | Implement normalized passive route evidence; complete only when additional interface, protocol, route and neighbor evidence is scoped and verified. |
| MOD-G07 | 07.1 | Partial | Implement read-only profile provenance over normalized safe evidence; verify the effective local profiles on authorized disposable Windows to close. |
| MOD-G08 | 08.1 | Partial | Implement offline MSIX/AppX declaration analysis, then separately verify feature and approved portable-application sources. |
| MOD-G09 | 09.2 | Candidate | Expose a host-sharing observation and ensure report/analysis never attributes host CPU or RAM to an individual service; test shared, own and unknown cases. |
| MOD-G10 | 10.1 | Candidate | Build explicit monotonic process identity/window handling and test PID reuse, short-lived observations and unavailable samples through the analysis entry point. |
| MOD-G11 | 11.1 | Gate | Keep IIS synthetic development useful but complete installed/effective configuration only on a properly prepared read-only IIS fixture. |
| MOD-G14 | 14.1 | Partial | Implement allowlisted normalized provider connection-metadata shapes without values or credentials; verify agreed provider cases before closing. |
| MOD-G15 | 15.1 | Candidate | Add read-only metadata parsing over supplied approved bytes, split package and assembly versions and test invalid/unsupported/success outputs. |
| MOD-G16 | 16.1 | Gate | Continue independent log source/provenance work; complete discovery only with explicitly approved synthetic configured, framework and rolled files, no real payloads. |
| MOD-G17 | 17.1 | Partial | Implement public certificate store associations; verify approved stores independently including the same certificate in more than one store. |
| MOD-G18 | 18.3 | Partial | Add time-range and retention-coverage contract; verify the actual/denied/retained semantics using sanitized disposable event fixtures. |
| MOD-G19 | 19.1 | Gate | Coordinate active filesystem ownership and wire consent end-to-end before a criterion is credited; no overlapping work. |
| MOD-G20 | 20.2 | Partial | Implement normalized trigger, last/next run and result evidence with explicit unknowns; verify actual disposable task fixtures. |
| MOD-G21 | 21.1 | Gate | Require approved disposable Startup paths and consent; distinguish machine/current user without executing entries or exposing command data. |
| MOD-G22 | 22.1 | Partial | Build normalized defensive provider version/status/age domain and bind only to a validated local fixture; no remediation, live scanning or coverage claim. |
| MOD-G23 | 23.1 | Gate | Use authorized disposable update fixtures and distinguish installed KB inventory from separately observed history. |
| MOD-G24 | 24.1 | Gate | Paths/descriptions require explicit per-share approval in a disposable local fixture; do not broaden existing share enumeration. |
| MOD-G25 | 25.1 | Gate | Verify approved disposable path owner/group reads and no ACL changes before promoting the NTFS criterion. |
| MOD-G26 | 26.2 | Partial | Build read-only normalized driver version/provider/date evidence; close only on a representative locally approved fixture. |
| MOD-G27 | 27.3 | Candidate | Report configured, observed-local-listening and unverified reachability as distinct outcomes and test that no probing occurs. |
| MOD-G28 | 28.2 | Gate | Use an approved disposable WSL fixture to verify safe metadata without starting a distribution or reading contents. |
| MOD-G29 | 29.1 | Partial | Implement typed version/access status of an explicitly approved local container engine; keep no-live-destination scope until disposable engine evidence exists. |
| MOD-G30 | 30.1 | Partial | Model backup software/service evidence and verify an approved fixture; never start backup or infer restore readiness. |
| MOD-G31 | 31.2 | Partial | Extend approved SDK/tool evidence beyond installer registration, then separately verify scope and unregistered runtime evidence on a fixture. |
| MOD-G32 | 32.1 | Candidate | Expose normalized app health across site, pool, service and process sources; prove explicit unknown on missing evidence through the analysis entry point. |
| MOD-G33 | 33.1 | Candidate | Build deterministic provenance-bearing correlation across normalized application, host, process and configuration producers; test missing and ambiguous links. |
| MOD-G34 | 34.1 | Partial | Implement defensive version-range evaluation with synthetic data; complete only after an approved bounded advisory dataset and input/version contract are verified. |
| MOD-G35 | 35.1 | Partial | Normalize timing and rate units first; verify CPU, RAM and disk performance or saturation across supported Windows sample windows to close. |
| MOD-G36 | 36.1 | Candidate | Add canonical comparison for an explicit approved additional entity/configuration type and verify end-to-end stable, changed and unavailable cases. |
| MOD-G37 | 37.1 | Partial | Add activation-versus-edition contract without product keys; verify against an approved synthetic or disposable activation fixture. |
| MOD-G38 | 38.1 | Gate | Verify local/UTC/timezone correspondence for representative Windows zones and DST; a UTC-only hosted result is not enough. |
| MOD-G39 | 39.1 | Gate | Specify the exact supported starting and target schema versions before enabling migration; preserve strict rejection for unsupported versions. |
| MOD-G40 | 40.1 | Candidate | Implement a bounded organization-defined rule input with applicability and uncertainty, then verify the analysis entry point and fail-closed cases. |
| MOD-G41 | 01.4 | Candidate | Expose and test denied, unavailable-platform and needs-consent outcomes via supported CLI and boundary fixtures, without bypassing consent. |
| MOD-G42 | 02.3 | Partial | Implement regional settings as a residual; close only with applicable runtime, feature/role and system-setting coverage in the full criterion. |
| MOD-G43 | 03.2 | Gate | Require representative Windows device fixtures and scope each GPU, display, battery, sensor and TPM subcase; no claims from one absent probe. |
| MOD-G44 | 04.4 | Partial | Normalize encryption/filesystem/online-state metadata first; no BitLocker detail promoted without representative local evidence. |
| MOD-G45 | 06.3 | Partial | Implement an approved normalized proxy/VPN/remote-access contract with no endpoints or active requests; live coverage remains permission- and fixture-gated. |
| MOD-G46 | 07.5 | Verify | Verify no-modification semantics of the delivered firewall fixture on disposable Windows; this is acceptance, not another feature. |
| MOD-G47 | 08.3 | Candidate | Preserve unresolved duplicate uninstall registrations and unavailable dates through reporting; never present registration as observed execution. |
| MOD-G48 | 09.3 | Partial | Add documented SCM origin provenance and distinct unknown origin; finish across authorized standard, elevated and denied fixtures. |
| MOD-G49 | 11.4 | Verify | Run shared configuration, virtual-directory and SNI checks on a disposable IIS fixture; portable pieces already pass and must not be recounted. |
| MOD-G50 | 12.2 | Candidate | Implement static publish/source evidence classification with an explicit unknown and test export/analysis contract, without executing application artifacts. |
| MOD-G51 | 13.3 | Partial | Build allowlisted synthetic substitution outcomes; finish configured/inferred/verified/unavailable traceability while preserving the no-secret boundary. |
| MOD-G52 | 14.4 | Candidate | Implement normalized backup/health windows including cancellation, uncovered samples and nonzero/observed-zero separation; no live database connection. |
| MOD-G53 | 15.4 | Gate | Choose and approve exact SBOM format/schema and bounded relationship/license inputs before shipping a validator/exporter. |
| MOD-G54 | 16.3 | Verify | Verify the existing synthetic outcome precedence independently and run actual locked/denied/unsupported cases only on approved sanitized disposable files. Do not duplicate APP-16J/L. |
| MOD-G55 | 17.2 | Candidate | Expose time validity independently from explicit unchecked trust/revocation in offline report/normalized evidence and verify without key or network access. |
| MOD-G56 | 18.5 | Verify | Use a disposable authorized event fixture for level exclusion, UTC boundary, permission and non-mutation checks. No real events are needed. |
| MOD-G57 | 20.4 | Verify | Use the delivered Task Scheduler evidence with a disposable disabled/hidden fixture to validate localization-independent numeric results. |
| MOD-G58 | 29.4 | Verify | Check supported denial/unsupported behavior in a synthetic or disposable engine fixture; no daemon mutations, env reads or secret output. |
| MOD-G59 | 38.3 | Candidate | Expose existing time offset observations with units and uncertainty in normalized evidence; verify no update or synchronization request is sent. |
| MOD-G60 | 40.2 | Candidate | Report supplied scoped policy evidence and explicit exceptions with no remediation or certification, tested through the result contract. |
