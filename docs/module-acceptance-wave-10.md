# Ten module acceptance tasks

Baseline: [51911c3](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/commit/51911c347792bafd31dac901d079390f248c456b), 184 of 232 criteria verified. These are ten unverified criteria, not ten points of progress. Record the exact implementation and passing acceptance job before touching the rubric. A one-shot approval is specific to its fixture and cannot be reused.

| ID | Criterion | Module | Evidence required to close | Start condition |
| --- | --- | --- | --- | --- |
| M10B-01 | 13.3 | Configuration source discovery | Verify owned root discovery, detected family, distinct attributable and ambiguous sources, and rejection of foreign evidence through the scanner. | Prepare isolated fixture without registering a workflow. New one-time Windows approval required; previous approval consumed. |
| M10B-02 | 20.2 | Task Scheduler folder coverage | Demonstrate bounded traversal of owned folders and independent hidden, denied and empty outcomes without reading task objects. | Requires a newly scoped disposable Windows setup; old empty-folder run was consumed. |
| M10B-03 | 23.2 | Windows Update installed inventory versus history | Verify two independent read-only sources, with history unavailable while installed evidence survives, without checking for or installing updates. | A separately defined disposable Windows fixture, not default runner inventory. |
| M10B-04 | 17.8 | Certificate store membership | Verify membership across explicitly owned public-only stores and independent denied and unsupported statuses. No trust conclusion. | Requires an approved temporary store fixture; no installed stores or private keys. |
| M10B-05 | 09.9 | Windows service origin | Verify independently observed catalog membership, publisher status and permission outcomes; unknown is not third-party. | Requires approved disposable read-only Windows service fixture; no start, stop or service change. |
| M10B-06 | 11.3 | Local IIS configuration provenance | Verify role observation, configured declaration and effective local settings independently, including missing/denied evidence. | Requires fresh isolated alternate-configuration scope. Prior one-shot consumed. |
| M10B-07 | 11.6 | IIS shared configuration, directory and SNI declarations | Verify independent states for shared configuration declaration, conflicting virtual directory and valid SNI under one isolated fixture. | Requires scoped inert IIS setup, no shared-store access, endpoint or TLS call. |
| M10B-08 | 12.2 | Approved application roots | Verify deduplicated metadata from exactly two synthetic app markers in an owned root without opening either file. | Previously requested H39 approval still pending. Do not duplicate or expand it. |
| M10B-09 | 15.6 | Dependency SBOM | Render and validate the approved schema, bounded components and relationship/license provenance from synthetic evidence. | Existing H19 exact CycloneDX schema decision pending. No new approval inferred. |
| M10B-10 | 16.4 | Application log source manifest | After APP-16K handoff, integrate source consent and verify configured, framework and rotation categories plus exclusions with synthetic manifests. | Blocked by APP-16K ownership. No live logs, directories or contents. |

## M10B-01 acceptance boundary

The prepared fixture is not registered in any workflow. It requires a separately authorized, fresh Windows CI execution. It creates one new temporary root and precisely two empty files. The probe enumerates that root only (no recursion), validates the exact two entries before reading size and timestamp metadata, and does not open either file for reading. A foreign-root claim is tested in memory without probing any other path.

The scanner must report the .NET source as owned and the Java source as ambiguous under two synthetic owner claims, retain the observed root status, and omit paths, filenames and opaque identifiers. The success marker may appear only after both files and their root are removed. A clean build or an out-of-scope rejection alone grants no criterion credit.

## Verified result

**M10B-01 closed criterion 13.3.** [The exact, one-time Windows job](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/actions/runs/48508842493/job/149021578311) emitted `EMI_APPROVED_CONFIGURATION_DISCOVERY_PASSED` after removing both empty files and their root. Module 13 is now 6/6. This is scoped Windows evidence for the approved provider path, not default host-wide discovery or full Windows acceptance. Nine tasks in this wave remain open.

**M10B-06 closed criterion 11.3.** [Exact Windows job](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/actions/runs/48522651028/job/149069122355) confirmed installed role, the inherited effective setting and the explicit effective setting in the one approved unregistered configuration. The scanner retained each observation and the job confirmed that the fixture stayed unchanged and was removed. IIS is now 5/7 with scoped Windows evidence; shared configuration/SNI acceptance and runtime/log correlation remain open. Eight tasks in this wave remain open.

**M10B-07 closed criterion 11.6.** The [exact Windows job](https://github.com/BlackWoodRiv/EnterpriseMachineInspector/actions/runs/48524226104/job/149074595674) verified two virtual directory declarations and SNI against an unregistered IIS configuration. The product scanner retained that evidence independently from the inert shared-redirection declaration and a synthetic directory conflict. The fixtures were unchanged and removed. IIS is now 6/7; runtime/log correlation (11.7) and full Windows validation remain open. Seven tasks in this wave remain open.
